using System.Globalization;
using PowerGuard.Core.Usage;

namespace PowerGuard.Core.Reports;

/// <summary>Renders a usage report: header, totals per user, daily table and a bar per day.</summary>
public static class UsagePdfReport
{
    private static readonly (double, double, double) Active = (0.06, 0.48, 0.06);
    private static readonly (double, double, double) Idle = (0.85, 0.6, 0.1);
    private static readonly (double, double, double) Locked = (0.6, 0.6, 0.6);
    private static readonly (double, double, double) Grey = (0.4, 0.4, 0.4);

    public static byte[] Render(UsageReport report, string scope, DateOnly from, DateOnly to, TimeZoneInfo tz, DateTimeOffset generatedUtc)
    {
        var pdf = new PdfWriter();
        double y = 50;
        const double left = 40, right = PdfWriter.PageWidth - 40;

        void Header()
        {
            pdf.Text(left, y, "PowerGuard usage report", 18, bold: true);
            y += 18;
            pdf.Text(left, y, $"{scope} - {from:yyyy-MM-dd} to {to:yyyy-MM-dd} - generated {TimeZoneInfo.ConvertTime(generatedUtc, tz):yyyy-MM-dd HH:mm}", 9, color: Grey);
            y += 20;
        }

        void Ensure(double needed)
        {
            if (y + needed <= PdfWriter.PageHeight - 40) return;
            pdf.NewPage();
            y = 50;
            Header();
        }

        Header();

        // Totals per user
        pdf.Text(left, y, "Totals", 12, bold: true);
        y += 16;
        foreach (var g in report.Users.GroupBy(u => u.UserName ?? u.UserSid ?? "?"))
        {
            Ensure(14);
            var days = g.Count();
            pdf.Text(left, y, g.Key, 10, bold: true);
            pdf.Text(left + 150, y, Inv($"signed in {UsageQueryService.Hm(g.Sum(u => u.LoggedInMinutes))}, active {UsageQueryService.Hm(g.Sum(u => u.ActiveMinutes))}, average active/day {UsageQueryService.Hm(g.Sum(u => u.ActiveMinutes) / Math.Max(1, days))}, longest session {UsageQueryService.Hm(g.Max(u => u.LongestSessionMinutes))}"), 9);
            y += 14;
        }
        y += 10;

        // Daily table with a stacked bar (active / idle / locked) scaled to 12 h.
        Ensure(40);
        pdf.Text(left, y, "Daily detail", 12, bold: true);
        y += 16;
        string[] heads = { "Day", "User", "First", "Last", "Signed in", "Active", "Idle", "Locked" };
        double[] cols = { left, left + 62, left + 160, left + 200, left + 240, left + 290, left + 335, left + 375 };
        for (int i = 0; i < heads.Length; i++) pdf.Text(cols[i], y, heads[i], 8, bold: true, color: Grey);
        y += 4;
        pdf.Line(left, y, right, y);
        y += 11;
        double barX = left + 420, barW = right - barX, scale = barW / (12 * 60);
        foreach (var u in report.Users)
        {
            Ensure(14);
            string T(DateTimeOffset? t) => t is null ? "" : TimeZoneInfo.ConvertTime(t.Value, tz).ToString("HH:mm", CultureInfo.InvariantCulture);
            string[] cells =
            {
                u.Day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), Trunc(u.UserName, 18), T(u.FirstLogonUtc),
                u.LastLogoffUtc is null ? "-" : T(u.LastLogoffUtc) + (u.HasEstimatedEnd ? "*" : ""),
                UsageQueryService.Hm(u.LoggedInMinutes), UsageQueryService.Hm(u.ActiveMinutes),
                UsageQueryService.Hm(u.IdleMinutes), UsageQueryService.Hm(u.LockedMinutes),
            };
            for (int i = 0; i < cells.Length; i++) pdf.Text(cols[i], y, cells[i], 8);
            double x = barX;
            foreach (var (minutes, color) in new[] { (u.ActiveMinutes, Active), (u.IdleMinutes, Idle), (u.LockedMinutes, Locked) })
            {
                var w = Math.Min(minutes * scale, barX + barW - x);
                if (w > 0) pdf.Rect(x, y - 7, w, 7, color);
                x += Math.Max(0, w);
            }
            y += 13;
        }

        y += 8;
        Ensure(40);
        pdf.Text(left, y, "Machine", 12, bold: true);
        y += 16;
        foreach (var m in report.Machine)
        {
            Ensure(13);
            pdf.Text(left, y, Inv($"{m.Day:yyyy-MM-dd}   powered on {UsageQueryService.Hm(m.PoweredOnMinutes)}   someone active {UsageQueryService.Hm(m.AnyUserActiveMinutes)}{(m.HasEstimatedEnd ? "   *" : "")}"), 8);
            y += 12;
        }
        y += 8;
        Ensure(20);
        pdf.Rect(left, y - 7, 8, 7, Active); pdf.Text(left + 12, y, "active", 8);
        pdf.Rect(left + 50, y - 7, 8, 7, Idle); pdf.Text(left + 62, y, "idle", 8);
        pdf.Rect(left + 90, y - 7, 8, 7, Locked); pdf.Text(left + 102, y, "locked   (bar = 12 hours)   * estimated end after a crash or power loss", 8);
        return pdf.ToBytes();
    }

    private static string Trunc(string? s, int n) => s is null ? "" : s.Length <= n ? s : s[..(n - 1)] + ".";
    private static string Inv(FormattableString f) => f.ToString(CultureInfo.InvariantCulture);
}
