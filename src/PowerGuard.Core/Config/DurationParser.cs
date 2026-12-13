using System.Globalization;
using System.Text.RegularExpressions;

namespace PowerGuard.Core.Config;

/// <summary>Parses "30s", "10m", "2h", "1h30m" or a bare number of minutes (shared by CLI and tray).</summary>
public static partial class DurationParser
{
    [GeneratedRegex(@"^(?:(?<h>\d+)h)?(?:(?<m>\d+)m)?(?:(?<s>\d+)s)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();

    public static bool TryParse(string? text, out TimeSpan value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        text = text.Trim();
        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var minutes))
        {
            value = TimeSpan.FromMinutes(minutes);
            return value <= TimeSpan.FromDays(7);
        }
        var m = Pattern().Match(text);
        if (!m.Success) return false;
        int Get(string g) => m.Groups[g].Success ? int.Parse(m.Groups[g].Value, CultureInfo.InvariantCulture) : 0;
        value = new TimeSpan(Get("h"), Get("m"), Get("s"));
        return value <= TimeSpan.FromDays(7);
    }
}
