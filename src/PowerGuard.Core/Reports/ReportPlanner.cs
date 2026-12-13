using System.Globalization;
using PowerGuard.Core.Config;
using PowerGuard.Core.Usage;

namespace PowerGuard.Core.Reports;

public sealed record PlannedReport(string Kind, DateOnly From, DateOnly To, string FileName);

/// <summary>Decides which scheduled reports are due and which old ones to delete. File names are the state.</summary>
public static class ReportPlanner
{
    public static string FileName(string kind, DateOnly from, DateOnly to, string format) =>
        string.Create(CultureInfo.InvariantCulture, $"powerguard-{kind}-{from:yyyyMMdd}-{to:yyyyMMdd}.{format}");

    /// <summary>Reports for the last completed day / week that don't exist yet.</summary>
    public static IReadOnlyList<PlannedReport> Due(ScheduledReportsConfig cfg, DateOnly today, ISet<string> existingFiles)
    {
        var due = new List<PlannedReport>();
        if (cfg.Daily)
        {
            var day = today.AddDays(-1);
            var name = FileName("daily", day, day, cfg.Format);
            if (!existingFiles.Contains(name)) due.Add(new("daily", day, day, name));
        }
        if (cfg.Weekly)
        {
            var monday = UsageDashboard.WeekStart(today).AddDays(-7);
            var sunday = monday.AddDays(6);
            var name = FileName("weekly", monday, sunday, cfg.Format);
            if (!existingFiles.Contains(name)) due.Add(new("weekly", monday, sunday, name));
        }
        return due;
    }

    /// <summary>Report files whose end date is older than keepDays.</summary>
    public static IEnumerable<string> Expired(IEnumerable<string> files, DateOnly today, int keepDays)
    {
        foreach (var f in files)
        {
            var parts = Path.GetFileNameWithoutExtension(f).Split('-');
            if (parts.Length == 4 && parts[0] == "powerguard"
                && DateOnly.TryParseExact(parts[3], "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)
                && end < today.AddDays(-keepDays))
                yield return f;
        }
    }
}
