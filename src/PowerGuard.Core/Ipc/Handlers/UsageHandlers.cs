using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Usage;

namespace PowerGuard.Core.Ipc.Handlers;

public sealed class UsageTodayHandler : IRequestHandler
{
    private readonly UsageQueryService _usage;
    public UsageTodayHandler(UsageQueryService usage) => _usage = usage;
    public string Command => Commands.UsageToday;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var r = await _usage.QueryAsync(_usage.Today, _usage.Today, ct: ct).ConfigureAwait(false);
        return new JsonObject
        {
            ["day"] = _usage.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            ["users"] = IpcJson.ToNode(r.Users),
            ["machine"] = IpcJson.ToNode(r.Machine.FirstOrDefault()),
            ["text"] = _usage.FormatTable(r),
        };
    }
}

/// <summary>usage.query: { fromDate, toDate, user?, activeOnly?, includeSessions? }</summary>
public sealed class UsageQueryHandler : IRequestHandler
{
    public const int MaxDays = 400;
    private readonly UsageQueryService _usage;
    public UsageQueryHandler(UsageQueryService usage) => _usage = usage;
    public string Command => Commands.UsageQuery;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var (from, to, user, activeOnly) = UsageArgs.Parse(context.Request.Args, _usage.Today);
        var r = await _usage.QueryAsync(from, to, user, activeOnly, ct).ConfigureAwait(false);
        var result = new JsonObject
        {
            ["days"] = IpcJson.ToNode(r.Users),
            ["machine"] = IpcJson.ToNode(r.Machine),
            ["text"] = _usage.FormatTable(r),
        };
        if (context.Request.Args?["includeSessions"]?.GetValue<bool>() == true)
            result["sessions"] = IpcJson.ToNode(r.Sessions);
        return result;
    }
}

public sealed class UsageVerifyHandler : IRequestHandler
{
    private readonly IUsageStore _store;
    public UsageVerifyHandler(IUsageStore store) => _store = store;
    public string Command => Commands.UsageVerify;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var r = await _store.VerifyAsync(ct).ConfigureAwait(false);
        return new JsonObject
        {
            ["verified"] = r.Verified,
            ["rowCount"] = r.RowCount,
            ["brokenAtRow"] = r.BrokenAtRow,
            ["reason"] = r.Reason,
            ["text"] = r.Verified ? $"Integrity verified ({r.RowCount} rows)." : $"Integrity broken at row {r.BrokenAtRow}: {r.Reason}",
        };
    }
}

/// <summary>
/// usage.export: { format: csv|pdf, fromDate?, toDate?, user? }. Returns the file content so the
/// client writes it with its own rights (the service never writes to caller-chosen paths).
/// </summary>
public sealed class UsageExportHandler : IRequestHandler
{
    private readonly UsageQueryService _usage;
    private readonly Func<UsageReport, string, DateOnly, DateOnly, byte[]>? _pdf;

    public UsageExportHandler(UsageQueryService usage, Func<UsageReport, string, DateOnly, DateOnly, byte[]>? pdfRenderer = null)
    {
        _usage = usage;
        _pdf = pdfRenderer;
    }

    public string Command => Commands.UsageExport;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var args = context.Request.Args;
        var format = args?["format"]?.GetValue<string>()?.ToLowerInvariant() ?? "csv";
        var defaultFrom = _usage.Today.AddDays(-29);
        var (from, to, user, activeOnly) = UsageArgs.Parse(args, _usage.Today, defaultFrom);
        var r = await _usage.QueryAsync(from, to, user, activeOnly, ct).ConfigureAwait(false);

        byte[] bytes;
        switch (format)
        {
            case "csv":
                bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true).GetPreamble()
                    .Concat(Encoding.UTF8.GetBytes(UsageReconstructor.ToCsv(r, _usage.TimeZone))).ToArray();
                break;
            case "pdf" when _pdf is not null:
                bytes = _pdf(r, user ?? "All users", from, to);
                break;
            case "pdf":
                throw new IpcCommandException(IpcErrorCodes.BadRequest, "PDF export is not available in this build.");
            default:
                throw new IpcCommandException(IpcErrorCodes.BadRequest, "format must be csv or pdf.");
        }

        return new JsonObject
        {
            ["fileName"] = $"powerguard-usage-{from:yyyyMMdd}-{to:yyyyMMdd}.{format}",
            ["contentBase64"] = Convert.ToBase64String(bytes),
        };
    }
}

internal static class UsageArgs
{
    public static (DateOnly From, DateOnly To, string? User, bool ActiveOnly) Parse(JsonObject? args, DateOnly today, DateOnly? defaultFrom = null)
    {
        DateOnly D(string key, DateOnly fallback)
        {
            var s = args?[key]?.GetValue<string>();
            if (s is null) return fallback;
            return DateOnly.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
                ? d : throw new IpcCommandException(IpcErrorCodes.BadRequest, $"args.{key} must be yyyy-MM-dd.");
        }
        var from = D("fromDate", defaultFrom ?? today);
        var to = D("toDate", today);
        if (to < from) throw new IpcCommandException(IpcErrorCodes.BadRequest, "toDate is before fromDate.");
        if (to.DayNumber - from.DayNumber > UsageQueryHandler.MaxDays)
            throw new IpcCommandException(IpcErrorCodes.BadRequest, $"Ranges are limited to {UsageQueryHandler.MaxDays} days.");
        return (from, to, args?["user"]?.GetValue<string>(), args?["activeOnly"]?.GetValue<bool>() ?? false);
    }
}
