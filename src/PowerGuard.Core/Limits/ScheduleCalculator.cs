using System.Globalization;
using PowerGuard.Core.Config;

namespace PowerGuard.Core.Limits;

/// <summary>Next occurrence of a wall-clock schedule, DST-aware.</summary>
public static class ScheduleCalculator
{
    /// <summary>
    /// The first occurrence strictly after <paramref name="afterUtc"/>, or null (one-off in the past,
    /// or no matching day). On a spring-forward day a time inside the gap runs at the first valid
    /// minute after it; on a fall-back day an ambiguous time runs at its first occurrence.
    /// </summary>
    public static DateTimeOffset? Next(ScheduleConfig schedule, DateTimeOffset afterUtc, TimeZoneInfo tz)
    {
        if (!TimeOnly.TryParseExact(schedule.Time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time))
            return null;

        if (schedule.OnceOn is not null)
        {
            if (!DateOnly.TryParseExact(schedule.OnceOn, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
                return null;
            var once = ToUtc(date.ToDateTime(time), tz);
            return once > afterUtc ? once : null;
        }

        var startDay = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(afterUtc, tz).DateTime);
        for (int i = 0; i <= 7; i++)
        {
            var day = startDay.AddDays(i);
            if (schedule.Days.Count > 0 && !schedule.Days.Contains(day.DayOfWeek)) continue;
            var candidate = ToUtc(day.ToDateTime(time), tz);
            if (candidate > afterUtc) return candidate;
        }
        return null;
    }

    public static DateTimeOffset ToUtc(DateTime local, TimeZoneInfo tz)
    {
        local = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        while (tz.IsInvalidTime(local)) local = local.AddMinutes(1);
        if (tz.IsAmbiguousTime(local))
        {
            // Earlier instant = the larger (daylight) offset.
            var offset = tz.GetAmbiguousTimeOffsets(local).Max();
            return new DateTimeOffset(local, offset).ToUniversalTime();
        }
        return new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(local, tz), TimeSpan.Zero);
    }
}
