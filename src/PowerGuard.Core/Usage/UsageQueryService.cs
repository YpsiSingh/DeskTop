using System.Globalization;
using System.Text;
using PowerGuard.Core.Abstractions;

namespace PowerGuard.Core.Usage;

/// <summary>Builds usage reports from the store for IPC queries, exports and the nightly summary.</summary>
public sealed class UsageQueryService
{
    /// <summary>Sessions longer than this before the range start are cut at the window edge.</summary>
    public static readonly TimeSpan Lookback = TimeSpan.FromDays(7);

    private readonly IUsageStore _store;
    private readonly IClock _clock;
    private readonly TimeZoneInfo _tz;

    public UsageQueryService(IUsageStore store, IClock clock, TimeZoneInfo? tz = null)
    {
        _store = store;
        _clock = clock;
        _tz = tz ?? TimeZoneInfo.Local;
    }

    public TimeZoneInfo TimeZone => _tz;

    public DateOnly Today => DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(_clock.UtcNow, _tz).DateTime);

    public async Task<UsageReport> QueryAsync(DateOnly from, DateOnly to, string? user = null, bool activeOnly = false, CancellationToken ct = default)
    {
        var start = Limits.ScheduleCalculator.ToUtc(from.ToDateTime(TimeOnly.MinValue), _tz) - Lookback;
        var end = Limits.ScheduleCalculator.ToUtc(to.AddDays(1).ToDateTime(TimeOnly.MinValue), _tz);
        var now = _clock.UtcNow;
        var events = await _store.ReadEventsAsync(start, end < now ? end : now + TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
        var report = UsageReconstructor.Build(events, now < end ? now : end, _tz, from, to);
        return Filter(report, user, activeOnly);
    }

    public static UsageReport Filter(UsageReport r, string? user, bool activeOnly)
    {
        bool Match(string? sid, string? name) => user is null
            || string.Equals(sid, user, StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, user, StringComparison.OrdinalIgnoreCase)
            || (user.Contains('\\') && string.Equals(name, user[(user.IndexOf('\\') + 1)..], StringComparison.OrdinalIgnoreCase));

        var users = r.Users.Where(u => Match(u.UserSid, u.UserName) && (!activeOnly || u.ActiveMinutes > 0)).ToList();
        var sessions = r.Sessions.Where(s => Match(s.UserSid, s.UserName)).ToList();
        return new UsageReport(sessions, users, r.Machine);
    }

    /// <summary>Plain-text table for the CLI and the tray's "Usage today".</summary>
    public string FormatTable(UsageReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{"Day",-10}  {"User",-18} {"First",-5}  {"Last",-5}  {"Signed in",9} {"Active",8} {"Idle",8} {"Locked",8} {"Sess",4}");
        foreach (var u in r.Users)
        {
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                $"{u.Day:yyyy-MM-dd}  {Trunc(u.UserName, 18),-18} {Time(u.FirstLogonUtc),-5}  {(u.LastLogoffUtc is null ? "now" : Time(u.LastLogoffUtc)),-5}  {Hm(u.LoggedInMinutes),9} {Hm(u.ActiveMinutes),8} {Hm(u.IdleMinutes),8} {Hm(u.LockedMinutes),8} {u.Sessions,4}{(u.HasEstimatedEnd ? " *" : "")}"));
        }
        if (r.Machine.Count > 0)
        {
            sb.AppendLine();
            foreach (var m in r.Machine)
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                    $"{m.Day:yyyy-MM-dd}  machine: powered on {Hm(m.PoweredOnMinutes)}, someone active {Hm(m.AnyUserActiveMinutes)}{(m.HasEstimatedEnd ? " *" : "")}"));
        }
        if (r.Users.Any(u => u.HasEstimatedEnd) || r.Machine.Any(m => m.HasEstimatedEnd))
            sb.AppendLine("* estimated end (crash or power loss; closed at the last heartbeat)");
        return sb.ToString();
    }

    private string Time(DateTimeOffset? utc) => utc is null ? "" : TimeZoneInfo.ConvertTime(utc.Value, _tz).ToString("HH:mm", CultureInfo.InvariantCulture);
    public static string Hm(double minutes) => $"{(int)(minutes / 60)}h{(int)Math.Round(minutes % 60):00}";
    private static string Trunc(string? s, int n) => s is null ? "" : s.Length <= n ? s : s[..(n - 1)] + "…";
}
