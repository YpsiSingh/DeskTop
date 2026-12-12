using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PowerGuard.Core.Ipc;

namespace PowerGuard.Cli;

/// <summary>A parsed `pg` invocation: the IPC command to send plus local-only options.</summary>
public sealed record ParsedCommand(string Command, JsonObject? Args, string? OutputPath = null, string? ConfigFile = null);

public sealed class CliUsageException : Exception
{
    public CliUsageException(string message) : base(message) { }
}

/// <summary>Turns `pg` arguments into IPC requests. Pure, so it is unit-tested directly.</summary>
public static partial class CliParser
{
    public const string Usage = """
        PowerGuard command line

          pg status                              Service, owner and pending action
          pg sessions                            Signed-in sessions
          pg shutdown|restart|sleep|hibernate|lock [--in 10m] [--force]
          pg logoff --me | --user <name> | --all [--in 5m] [--force]
          pg cancel                              Cancel the pending action
          pg pause --for 2h                      Pause automatic triggers (--for 0 resumes)
          pg set-owner <DOMAIN\user>             Transfer ownership (elevated prompt)
          pg config get                          Print config.json
          pg config set --file <path>            Validate and apply a config file
          pg limits                              Session limits and daily allowances now
          pg limits extend <sessionId> <minutes> Give a session more time
          pg limits cancel <sessionId>           Stop the limit for that session
          pg usage today
          pg usage --from 2026-12-01 --to 2026-12-12 [--user <name>] [--active-only]
          pg usage export --format csv|pdf --out <path> [--from ..] [--to ..] [--user ..]
          pg usage verify                        Check the usage log hash chain
          pg audit [--max 50] [--days 90] [--category X] [--severity Warning] [--text t]
        """;

    public static ParsedCommand Parse(IReadOnlyList<string> argv, int currentSessionId = 0)
    {
        if (argv.Count == 0 || argv[0] is "-h" or "--help" or "help")
            throw new CliUsageException(Usage);

        var verb = argv[0].ToLowerInvariant();
        var opts = new Options(argv.Skip(1).ToList());

        ParsedCommand result = verb switch
        {
            "status" => new(Commands.Status, null),
            "ping" => new(Commands.Ping, null),
            "sessions" => new(Commands.SessionsList, null),
            "shutdown" or "restart" or "sleep" or "hibernate" or "lock" => ParseAction(verb, opts),
            "logoff" => ParseLogoff(opts, currentSessionId),
            "cancel" => new(Commands.ActionCancel, null),
            "pause" => new(Commands.PauseSet, new JsonObject
            {
                ["minutes"] = (int)ParseDuration(opts.Required("--for")).TotalMinutes,
            }),
            "set-owner" => new(Commands.OwnerSet, new JsonObject { ["account"] = opts.Positional(0, "account") }),
            "config" => ParseConfig(opts),
            "usage" => ParseUsage(opts),
            "limits" => ParseLimits(opts),
            "audit" => ParseAudit(opts),
            _ => throw new CliUsageException($"Unknown command '{argv[0]}'.\n\n{Usage}"),
        };
        opts.EnsureAllConsumed();
        return result;
    }

    private static ParsedCommand ParseAction(string verb, Options o)
    {
        var action = verb switch
        {
            "shutdown" => "Shutdown",
            "restart" => "Restart",
            "sleep" => "Sleep",
            "hibernate" => "Hibernate",
            _ => "Lock",
        };
        return new(Commands.ActionSchedule, new JsonObject
        {
            ["action"] = action,
            ["delaySeconds"] = DelaySeconds(o),
            ["force"] = o.Flag("--force"),
        });
    }

    private static ParsedCommand ParseLogoff(Options o, int currentSessionId)
    {
        bool me = o.Flag("--me"), all = o.Flag("--all");
        var user = o.Optional("--user");
        if ((me ? 1 : 0) + (all ? 1 : 0) + (user is null ? 0 : 1) != 1)
            throw new CliUsageException("pg logoff needs exactly one of --me, --user <name> or --all.");

        JsonObject target = me ? new JsonObject { ["sessionId"] = currentSessionId }
            : all ? new JsonObject { ["all"] = true }
            : new JsonObject { ["userName"] = user };

        return new(Commands.ActionSchedule, new JsonObject
        {
            ["action"] = all ? "LogoffAll" : "LogoffUser",
            ["delaySeconds"] = DelaySeconds(o),
            ["force"] = o.Flag("--force"),
            ["target"] = target,
        });
    }

    private static ParsedCommand ParseConfig(Options o)
    {
        var sub = o.Positional(0, "get|set");
        return sub switch
        {
            "get" => new(Commands.ConfigGet, null),
            "set" => new(Commands.ConfigSet, null, ConfigFile: o.Required("--file")),
            _ => throw new CliUsageException("Use 'pg config get' or 'pg config set --file <path>'."),
        };
    }

    private static ParsedCommand ParseLimits(Options o)
    {
        switch (o.PeekPositional())
        {
            case null:
                return new(Commands.LimitsStatus, null);
            case "extend":
            {
                o.Positional(0, "extend");
                var id = Int(o.Positional(0, "sessionId"), "sessionId");
                var minutes = Int(o.Positional(0, "minutes"), "minutes");
                return new(Commands.ActionExtend, new JsonObject { ["sessionId"] = id, ["minutes"] = minutes });
            }
            case "cancel":
                o.Positional(0, "cancel");
                return new(Commands.LimitsCancel, new JsonObject { ["sessionId"] = Int(o.Positional(0, "sessionId"), "sessionId") });
            default:
                throw new CliUsageException("Use 'pg limits', 'pg limits extend <sessionId> <minutes>' or 'pg limits cancel <sessionId>'.");
        }
    }

    private static int Int(string s, string name) =>
        int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : throw new CliUsageException($"{name} must be a number.");

    private static ParsedCommand ParseAudit(Options o)
    {
        var args = new JsonObject { ["max"] = ParseInt(o.Optional("--max") ?? "50", "--max", 1, 500) };
        if (o.Optional("--days") is { } days) args["days"] = ParseInt(days, "--days", 1, 400);
        if (o.Optional("--category") is { } category) args["category"] = category;
        if (o.Optional("--severity") is { } severity)
        {
            if (severity.ToLowerInvariant() is not ("info" or "warning" or "error"))
                throw new CliUsageException("--severity must be info, warning or error.");
            args["severity"] = severity;
        }
        if (o.Optional("--text") is { } text) args["text"] = text;
        return new(Commands.AuditList, args);
    }

    private static int ParseInt(string value, string name, int min, int max) =>
        int.TryParse(value, out var n) && n >= min && n <= max
            ? n
            : throw new CliUsageException($"{name} must be a number from {min} to {max}.");

    private static ParsedCommand ParseUsage(Options o)
    {
        var sub = o.PeekPositional();
        switch (sub)
        {
            case "today":
                o.Positional(0, "today");
                return new(Commands.UsageToday, null);
            case "verify":
                o.Positional(0, "verify");
                return new(Commands.UsageVerify, null);
            case "export":
            {
                o.Positional(0, "export");
                var format = (o.Optional("--format") ?? "csv").ToLowerInvariant();
                if (format is not ("csv" or "pdf")) throw new CliUsageException("--format must be csv or pdf.");
                var outPath = o.Required("--out");
                var args = RangeArgs(o);
                args["format"] = format;
                return new(Commands.UsageExport, args, OutputPath: outPath);
            }
            case null:
                return new(Commands.UsageQuery, RangeArgs(o, requireRange: true));
            default:
                throw new CliUsageException($"Unknown usage command '{sub}'.");
        }
    }

    private static JsonObject RangeArgs(Options o, bool requireRange = false)
    {
        var from = o.Optional("--from");
        var to = o.Optional("--to");
        if (requireRange && from is null) throw new CliUsageException("pg usage needs --from <yyyy-MM-dd> (or use 'pg usage today').");
        var args = new JsonObject();
        if (from is not null) args["fromDate"] = ParseDate(from, "--from").ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (to is not null) args["toDate"] = ParseDate(to, "--to").ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        else if (from is not null) args["toDate"] = args["fromDate"]!.GetValue<string>();
        if (from is not null && to is not null && ParseDate(to, "--to") < ParseDate(from, "--from"))
            throw new CliUsageException("--to must not be before --from.");
        if (o.Optional("--user") is { } user) args["user"] = user;
        if (o.Flag("--active-only")) args["activeOnly"] = true;
        return args;
    }

    private static DateOnly ParseDate(string s, string name) =>
        DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? d
            : throw new CliUsageException($"{name} must be a date like 2026-12-01.");

    private static int DelaySeconds(Options o) =>
        o.Optional("--in") is { } s ? (int)ParseDuration(s).TotalSeconds : 0;

    /// <summary>Parses 30s, 10m, 2h, 1h30m, or a bare number of minutes.</summary>
    public static TimeSpan ParseDuration(string text) =>
        PowerGuard.Core.Config.DurationParser.TryParse(text, out var t)
            ? t
            : throw new CliUsageException($"'{text}' is not a duration of up to 7 days (examples: 30s, 10m, 2h, 1h30m).");

    /// <summary>Minimal option bag: --name value, --flag, positionals. Tracks what was consumed.</summary>
    private sealed class Options
    {
        private readonly List<string> _args;
        private readonly bool[] _used;

        public Options(List<string> args)
        {
            _args = args;
            _used = new bool[args.Count];
        }

        public bool Flag(string name)
        {
            var i = _args.FindIndex(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
            if (i < 0) return false;
            _used[i] = true;
            return true;
        }

        public string? Optional(string name)
        {
            var i = _args.FindIndex(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
            if (i < 0) return null;
            if (i + 1 >= _args.Count || _args[i + 1].StartsWith("--", StringComparison.Ordinal))
                throw new CliUsageException($"{name} needs a value.");
            _used[i] = _used[i + 1] = true;
            return _args[i + 1];
        }

        public string Required(string name) => Optional(name) ?? throw new CliUsageException($"{name} is required.");

        /// <summary>The sub-command, if the first argument is one (not an option).</summary>
        public string? PeekPositional() =>
            _args.Count > 0 && !_used[0] && !_args[0].StartsWith("--", StringComparison.Ordinal) ? _args[0] : null;

        public string Positional(int _, string what)
        {
            for (int i = 0; i < _args.Count; i++)
            {
                if (_used[i] || _args[i].StartsWith("--", StringComparison.Ordinal)) continue;
                _used[i] = true;
                return _args[i];
            }
            throw new CliUsageException($"Missing {what}.");
        }

        public void EnsureAllConsumed()
        {
            for (int i = 0; i < _args.Count; i++)
                if (!_used[i]) throw new CliUsageException($"Unexpected argument '{_args[i]}'.");
        }
    }
}
