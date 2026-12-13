using System.Globalization;
using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Models;
using PowerGuard.Core.Usage;

namespace PowerGuard.Core.Ipc.Handlers;

/// <summary>
/// audit.list: { max? (1..500, default 500), days? (1..400, default 90), category?, severity?, text? }.
/// Reads the hash-chained Audit and Warning rows from usage.db (so entries survive restarts) and falls
/// back to the in-memory buffer when the store can't be read. Newest first.
/// </summary>
public sealed class AuditListHandler : IRequestHandler
{
    public const int MaxEntries = 500;
    private readonly IUsageStore _store;
    private readonly IAuditLog _memory;
    private readonly IAccountResolver _accounts;
    private readonly IClock _clock;

    public AuditListHandler(IUsageStore store, IAuditLog memory, IAccountResolver accounts, IClock clock)
    {
        _store = store;
        _memory = memory;
        _accounts = accounts;
        _clock = clock;
    }

    public string Command => Commands.AuditList;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var args = context.Request.Args;
        var max = args?["max"]?.GetValue<int>() ?? MaxEntries;
        var days = args?["days"]?.GetValue<int>() ?? 90;
        if (max is < 1 or > MaxEntries) throw new IpcCommandException(IpcErrorCodes.BadRequest, $"args.max must be 1..{MaxEntries}.");
        if (days is < 1 or > 400) throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.days must be 1..400.");
        var category = args?["category"]?.GetValue<string>();
        var text = args?["text"]?.GetValue<string>();
        AuditSeverity? severity = null;
        if (args?["severity"]?.GetValue<string>() is { Length: > 0 } sevText)
        {
            if (!Enum.TryParse<AuditSeverity>(sevText, true, out var sev))
                throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.severity must be Info, Warning or Error.");
            severity = sev;
        }

        IEnumerable<AuditEntry> entries;
        string source;
        try
        {
            var now = _clock.UtcNow;
            var rows = await _store.ReadEventsAsync(now.AddDays(-days), now.AddMinutes(1), ct).ConfigureAwait(false);
            entries = rows.Where(r => r.Type is UsageEventTypes.Audit or UsageEventTypes.Warning)
                .OrderByDescending(r => r.Id).Select(AuditDetail.Parse);
            source = "usage.db";
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            entries = _memory.Recent(MaxEntries);
            source = "memory";
        }

        var filtered = entries.Where(e =>
                (category is null || e.Category.Equals(category, StringComparison.OrdinalIgnoreCase)) &&
                (severity is null || e.Severity >= severity) &&
                (string.IsNullOrEmpty(text) || e.Message.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                 e.Category.Contains(text, StringComparison.OrdinalIgnoreCase)))
            .Take(max).ToList();

        var names = new Dictionary<string, string?>();
        var list = new JsonArray();
        foreach (var e in filtered)
        {
            string? user = null;
            if (e.CallerSid is { } sid && !names.TryGetValue(sid, out user))
                names[sid] = user = _accounts.TryGetName(sid);
            list.Add(new JsonObject
            {
                ["timeUtc"] = e.TimestampUtc.ToString("O", CultureInfo.InvariantCulture),
                ["category"] = e.Category,
                ["severity"] = e.Severity.ToString(),
                ["message"] = e.Message,
                ["userSid"] = e.CallerSid,
                ["user"] = user ?? e.CallerSid,
                ["command"] = e.Command,
            });
        }
        return new JsonObject { ["source"] = source, ["count"] = list.Count, ["entries"] = list };
    }
}
