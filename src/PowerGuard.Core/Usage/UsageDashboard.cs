using System.Globalization;

namespace PowerGuard.Core.Usage;

/// <summary>One coloured stretch on a timeline lane, in hours from local midnight (0..24).</summary>
public sealed record TimelineBlock(double StartHour, double EndHour, SegmentState State, string Tooltip);

/// <summary>One row of the timeline: one user on one local day.</summary>
public sealed record TimelineLane(DateOnly Day, string User, IReadOnlyList<TimelineBlock> Blocks)
{
    public string Label => $"{Day:ddd dd MMM}  {User}";
}

public sealed record HeatmapCell(DateOnly Day, double Minutes, double Intensity)
{
    public string Tooltip => $"{Day:ddd d MMM yyyy}: {UsageQueryService.Hm(Minutes)}";
}

public sealed record UsageCards(
    double TodayMinutes, double WeekMinutes, double MonthMinutes,
    double AverageSessionMinutes, double LongestSessionMinutes, int SessionCount, bool ActiveOnly);

/// <summary>
/// Turns usage.query results into what the Usage tab draws: summary cards, timeline lanes split at local
/// midnight, and a calendar heatmap. Pure functions so they can be tested without WPF.
/// </summary>
public static class UsageDashboard
{
    /// <summary>Monday-based week start.</summary>
    public static DateOnly WeekStart(DateOnly d) => d.AddDays(-(((int)d.DayOfWeek + 6) % 7));

    public static DateOnly MonthStart(DateOnly d) => new(d.Year, d.Month, 1);

    /// <summary>The range to request so the cards (today / week / month) and the chosen range are covered.</summary>
    public static (DateOnly From, DateOnly To) QueryRange(DateOnly from, DateOnly to, DateOnly today)
    {
        var start = new[] { from, WeekStart(today), MonthStart(today) }.Min();
        var end = to > today ? to : today;
        return (start, end);
    }

    public static UsageCards Cards(IReadOnlyList<UserDaySummary> days, IReadOnlyList<UsageSession> sessions,
        DateOnly from, DateOnly to, DateOnly today, bool activeOnly)
    {
        double Sum(DateOnly a, DateOnly b) => days.Where(d => d.Day >= a && d.Day <= b)
            .Sum(d => activeOnly ? d.ActiveMinutes : d.LoggedInMinutes);

        var inRange = days.Where(d => d.Day >= from && d.Day <= to).ToList();
        var sessionCount = inRange.Sum(d => d.Sessions);
        var total = inRange.Sum(d => activeOnly ? d.ActiveMinutes : d.LoggedInMinutes);
        return new UsageCards(
            Sum(today, today),
            Sum(WeekStart(today), today),
            Sum(MonthStart(today), today),
            sessionCount == 0 ? 0 : total / sessionCount,
            inRange.Count == 0 ? 0 : inRange.Max(d => d.LongestSessionMinutes),
            sessionCount,
            activeOnly);
    }

    public static IReadOnlyList<TimelineLane> Lanes(IEnumerable<UsageSession> sessions, DateOnly from, DateOnly to, TimeZoneInfo tz)
    {
        var lanes = new SortedDictionary<(DateOnly Day, string User), List<TimelineBlock>>();
        foreach (var s in sessions)
        {
            var user = s.UserName ?? s.UserSid ?? $"session {s.SessionId}";
            foreach (var seg in s.Segments)
            {
                var start = TimeZoneInfo.ConvertTime(seg.StartUtc, tz);
                var end = TimeZoneInfo.ConvertTime(seg.EndUtc, tz);
                var day = DateOnly.FromDateTime(start.DateTime);
                while (start < end)
                {
                    var midnight = Limits.ScheduleCalculator.ToUtc(day.AddDays(1).ToDateTime(TimeOnly.MinValue), tz);
                    var pieceEnd = end.UtcDateTime < midnight.UtcDateTime ? end : TimeZoneInfo.ConvertTime(midnight, tz);
                    if (day >= from && day <= to)
                    {
                        var startHour = Hours(start, day, tz);
                        var endHour = pieceEnd >= TimeZoneInfo.ConvertTime(midnight, tz) ? 24 : Hours(pieceEnd, day, tz);
                        if (endHour > startHour)
                        {
                            var tip = string.Create(CultureInfo.CurrentCulture,
                                $"{user}: {seg.State} {start:HH:mm}–{pieceEnd:HH:mm} ({UsageQueryService.Hm((pieceEnd - start).TotalMinutes)})");
                            var key = (day, user);
                            if (!lanes.TryGetValue(key, out var list)) lanes[key] = list = new();
                            list.Add(new TimelineBlock(startHour, endHour, seg.State, tip));
                        }
                    }
                    start = pieceEnd;
                    day = day.AddDays(1);
                }
            }
        }
        return lanes.Reverse() // newest day first
            .Select(kv => new TimelineLane(kv.Key.Day, kv.Key.User, kv.Value.OrderBy(b => b.StartHour).ToList()))
            .ToList();
    }

    /// <summary>Hours since local midnight of <paramref name="day"/> (wall clock, so DST days still span 0..24).</summary>
    private static double Hours(DateTimeOffset local, DateOnly day, TimeZoneInfo tz) =>
        Math.Clamp((local.DateTime - day.ToDateTime(TimeOnly.MinValue)).TotalHours, 0, 24);

    /// <summary>One cell per day in [from, to]; intensity 0..1 relative to the busiest day.</summary>
    public static IReadOnlyList<HeatmapCell> Heatmap(IReadOnlyList<UserDaySummary> days, DateOnly from, DateOnly to, bool activeOnly)
    {
        var totals = days.Where(d => d.Day >= from && d.Day <= to)
            .GroupBy(d => d.Day)
            .ToDictionary(g => g.Key, g => g.Sum(d => activeOnly ? d.ActiveMinutes : d.LoggedInMinutes));
        var max = totals.Count == 0 ? 0 : totals.Values.Max();
        var cells = new List<HeatmapCell>();
        for (var d = from; d <= to; d = d.AddDays(1))
        {
            var m = totals.GetValueOrDefault(d);
            cells.Add(new HeatmapCell(d, m, max <= 0 ? 0 : m / max));
        }
        return cells;
    }
}
