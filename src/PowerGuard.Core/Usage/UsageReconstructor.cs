using System.Globalization;
using PowerGuard.Core.Limits;
using static PowerGuard.Core.Usage.UsageEventTypes;

namespace PowerGuard.Core.Usage;

/// <summary>
/// Rebuilds logon sessions, per-user daily usage and per-machine daily usage from RawEvents.
/// Pure function of its inputs, so it is fully unit-tested.
/// <list type="bullet">
/// <item>Sleep/hibernate pauses every open session; it never counts as use or powered-on time.</item>
/// <item>Shutdown/restart closes everything; an UnexpectedShutdown (crash, power loss) closes
/// everything at the last heartbeat and flags it "estimated end".</item>
/// <item>Days are local calendar days in <c>tz</c>, so DST days are 23 or 25 hours long, and
/// anything crossing midnight is split.</item>
/// </list>
/// </summary>
public static class UsageReconstructor
{
    public static UsageReport Build(IEnumerable<RawEventRow> events, DateTimeOffset nowUtc, TimeZoneInfo tz, DateOnly fromDay, DateOnly toDay)
    {
        var ordered = events.OrderBy(e => e.TimestampUtc).ThenBy(e => e.Id).ToList();
        var (sessions, power) = Replay(ordered, nowUtc);
        return Summarize(sessions, power, nowUtc, tz, fromDay, toDay);
    }

    private sealed class Open
    {
        public required string? Sid;
        public required string? Name;
        public required int SessionId;
        public required DateTimeOffset Start;
        public SegmentState State = SegmentState.Active;
        public DateTimeOffset StateSince;
        public bool Asleep;
        public List<UsageSegment> Segments = new();

        public void Cut(DateTimeOffset at)
        {
            if (!Asleep && at > StateSince) Segments.Add(new UsageSegment(StateSince, at, State));
            StateSince = at;
        }

        public void Become(SegmentState s, DateTimeOffset at)
        {
            if (s == State) return;
            Cut(at);
            State = s;
        }
    }

    internal sealed record PowerInterval(DateTimeOffset Start, DateTimeOffset End, bool EstimatedEnd);

    private static (List<UsageSession>, List<PowerInterval>) Replay(List<RawEventRow> events, DateTimeOffset now)
    {
        var open = new Dictionary<int, Open>();
        var done = new List<UsageSession>();
        var power = new List<PowerInterval>();
        DateTimeOffset? onSince = null;

        void Close(Open o, DateTimeOffset at, bool estimated)
        {
            if (at < o.StateSince) at = o.StateSince;
            o.Cut(at);
            done.Add(new UsageSession(o.Sid, o.Name, o.SessionId, o.Start, at, estimated, false, o.Segments));
            open.Remove(o.SessionId);
        }

        void CloseAll(DateTimeOffset at, bool estimated)
        {
            foreach (var o in open.Values.ToList()) Close(o, at, estimated);
        }

        void PowerOff(DateTimeOffset at, bool estimated)
        {
            if (onSince is { } s && at > s) power.Add(new PowerInterval(s, at, estimated));
            onSince = null;
        }

        foreach (var e in events)
        {
            var t = e.TimestampUtc;
            // A machine we hear from is a machine that is on.
            if (onSince is null && e.Type is not (Shutdown or Restart or Sleep or Hibernate or UnexpectedShutdown))
                onSince = t;

            switch (e.Type)
            {
                case Logon:
                {
                    if (e.SessionId is not { } id) break;
                    if (open.TryGetValue(id, out var existing))
                    {
                        if (string.Equals(existing.Sid, e.UserSid, StringComparison.OrdinalIgnoreCase)) break; // re-observed
                        Close(existing, t, estimated: true); // missed logoff
                    }
                    open[id] = new Open { Sid = e.UserSid, Name = e.UserName, SessionId = id, Start = t, StateSince = t };
                    break;
                }
                case Logoff:
                    if (e.SessionId is { } lo && open.TryGetValue(lo, out var lgo)) Close(lgo, t, false);
                    break;
                case UsageEventTypes.Lock:
                    WithSession(e, o => o.Become(SegmentState.Locked, t));
                    break;
                case Unlock:
                case RemoteConnect:
                case ConsoleConnect:
                    WithSession(e, o => o.Become(SegmentState.Active, t));
                    break;
                case RemoteDisconnect:
                case ConsoleDisconnect:
                    WithSession(e, o => o.Become(SegmentState.Disconnected, t));
                    break;
                case IdleStart:
                    WithSession(e, o => { if (o.State == SegmentState.Active) o.Become(SegmentState.Idle, t); });
                    break;
                case ActiveStart:
                    WithSession(e, o => { if (o.State == SegmentState.Idle) o.Become(SegmentState.Active, t); });
                    break;
                case Sleep:
                case Hibernate:
                    foreach (var o in open.Values) { o.Cut(t); o.Asleep = true; }
                    PowerOff(t, false);
                    break;
                case Resume:
                    foreach (var o in open.Values) { o.Asleep = false; o.StateSince = t; }
                    onSince ??= t;
                    break;
                case Shutdown:
                case Restart:
                    CloseAll(t, false);
                    PowerOff(t, false);
                    break;
                case UnexpectedShutdown:
                {
                    // The row's timestamp is the last heartbeat before the crash.
                    foreach (var o in open.Values.ToList()) Close(o, o.Asleep ? o.StateSince : t, estimated: true);
                    PowerOff(t, estimated: true);
                    break;
                }
                case Boot:
                    // A boot with sessions still open means we missed the shutdown; close them here.
                    if (open.Count > 0) CloseAll(t, estimated: true);
                    onSince ??= t;
                    break;
            }

            void WithSession(RawEventRow ev, Action<Open> act)
            {
                if (ev.SessionId is { } sid && open.TryGetValue(sid, out var o)) act(o);
            }
        }

        foreach (var o in open.Values)
        {
            o.Cut(now);
            done.Add(new UsageSession(o.Sid, o.Name, o.SessionId, o.Start, null, false, true, o.Segments));
        }
        if (onSince is { } on && now > on) power.Add(new PowerInterval(on, now, false));
        return (done.OrderBy(s => s.StartUtc).ToList(), power);
    }

    private static UsageReport Summarize(List<UsageSession> sessions, List<PowerInterval> power, DateTimeOffset now,
        TimeZoneInfo tz, DateOnly fromDay, DateOnly toDay)
    {
        var users = new List<UserDaySummary>();
        var machine = new List<MachineDaySummary>();

        for (var day = fromDay; day <= toDay; day = day.AddDays(1))
        {
            var dayStart = ScheduleCalculator.ToUtc(day.ToDateTime(TimeOnly.MinValue), tz);
            var dayEnd = ScheduleCalculator.ToUtc(day.AddDays(1).ToDateTime(TimeOnly.MinValue), tz);
            if (dayStart > now) break;

            var inDay = sessions.Where(s => s.StartUtc < dayEnd && (s.EndUtc ?? now) > dayStart).ToList();

            foreach (var g in inDay.GroupBy(s => s.UserSid ?? s.UserName ?? "?"))
            {
                double Sum(SegmentState? st) => g.SelectMany(s => s.Segments)
                    .Where(x => st is null || x.State == st)
                    .Sum(x => Overlap(x.StartUtc, x.EndUtc, dayStart, dayEnd).TotalMinutes);

                var starts = g.Select(s => s.StartUtc < dayStart ? dayStart : s.StartUtc).ToList();
                var ends = g.Where(s => !s.Ongoing || (s.EndUtc ?? now) < dayEnd)
                    .Select(s => (s.EndUtc ?? now) > dayEnd ? dayEnd : s.EndUtc ?? now).ToList();
                var longest = g.Max(s => s.Segments.Sum(x => Overlap(x.StartUtc, x.EndUtc, dayStart, dayEnd).TotalMinutes));
                var lastOngoing = g.Any(s => s.Ongoing && (s.EndUtc ?? now) >= now && now < dayEnd);

                users.Add(new UserDaySummary(day, g.First().UserSid, g.First().UserName,
                    starts.Min(),
                    lastOngoing || ends.Count == 0 ? null : ends.Max(),
                    Round(Sum(null)), Round(Sum(SegmentState.Active)), Round(Sum(SegmentState.Idle)), Round(Sum(SegmentState.Locked)),
                    g.Count(), Round(longest), g.Any(s => s.EstimatedEnd && s.EndUtc >= dayStart && s.EndUtc <= dayEnd)));
            }

            var poweredOn = power.Sum(p => Overlap(p.Start, p.End, dayStart, dayEnd).TotalMinutes);
            var anyActive = UnionMinutes(sessions.SelectMany(s => s.Segments).Where(x => x.State == SegmentState.Active)
                .Select(x => (x.StartUtc, x.EndUtc)), dayStart, dayEnd);
            machine.Add(new MachineDaySummary(day, Round(poweredOn), Round(anyActive),
                power.Any(p => p.EstimatedEnd && p.End >= dayStart && p.End <= dayEnd)));
        }

        return new UsageReport(sessions, users.OrderBy(u => u.Day).ThenBy(u => u.UserName, StringComparer.OrdinalIgnoreCase).ToList(), machine);
    }

    private static TimeSpan Overlap(DateTimeOffset a0, DateTimeOffset a1, DateTimeOffset b0, DateTimeOffset b1)
    {
        var s = a0 > b0 ? a0 : b0;
        var e = a1 < b1 ? a1 : b1;
        return e > s ? e - s : TimeSpan.Zero;
    }

    private static double UnionMinutes(IEnumerable<(DateTimeOffset S, DateTimeOffset E)> intervals, DateTimeOffset d0, DateTimeOffset d1)
    {
        double total = 0;
        DateTimeOffset? curS = null, curE = null;
        foreach (var (s0, e0) in intervals.Select(i => (S: i.S < d0 ? d0 : i.S, E: i.E > d1 ? d1 : i.E)).Where(i => i.E > i.S).OrderBy(i => i.S))
        {
            if (curE is null || s0 > curE) { if (curE is not null) total += (curE.Value - curS!.Value).TotalMinutes; curS = s0; curE = e0; }
            else if (e0 > curE) curE = e0;
        }
        if (curE is not null) total += (curE.Value - curS!.Value).TotalMinutes;
        return total;
    }

    private static double Round(double v) => Math.Round(v, 1);

    /// <summary>CSV of daily per-user rows (used by exports, archives and `pg usage export`).</summary>
    public static string ToCsv(UsageReport report, TimeZoneInfo tz)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("Day,User,UserSid,FirstLogon,LastLogoff,LoggedInMinutes,ActiveMinutes,IdleMinutes,LockedMinutes,Sessions,LongestSessionMinutes,EstimatedEnd");
        foreach (var u in report.Users)
        {
            sb.Append(u.Day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).Append(',')
              .Append(Csv(u.UserName)).Append(',').Append(Csv(u.UserSid)).Append(',')
              .Append(Local(u.FirstLogonUtc, tz)).Append(',').Append(Local(u.LastLogoffUtc, tz)).Append(',')
              .Append(F(u.LoggedInMinutes)).Append(',').Append(F(u.ActiveMinutes)).Append(',').Append(F(u.IdleMinutes)).Append(',')
              .Append(F(u.LockedMinutes)).Append(',').Append(u.Sessions).Append(',').Append(F(u.LongestSessionMinutes)).Append(',')
              .Append(u.HasEstimatedEnd ? "yes" : "no").AppendLine();
        }
        return sb.ToString();

        static string F(double d) => d.ToString("0.0", CultureInfo.InvariantCulture);
    }

    internal static string Local(DateTimeOffset? utc, TimeZoneInfo tz) =>
        utc is null ? "" : TimeZoneInfo.ConvertTime(utc.Value, tz).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    public static string Csv(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        // Neutralise spreadsheet formula injection and quote when needed.
        if (s[0] is '=' or '+' or '-' or '@') s = "'" + s;
        return s.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }
}
