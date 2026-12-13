using System.Globalization;
using System.Text.RegularExpressions;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Config;

/// <summary>Validates a configuration; returns every problem found, not just the first.</summary>
public static partial class ConfigValidator
{
    public const int MinSessionMinutes = 1;
    public const int MaxSessionMinutes = 1440;

    // S-1-5-21-... style SIDs and well-known ones like S-1-5-18.
    [GeneratedRegex(@"^S-1-\d+(-\d+)+$", RegexOptions.CultureInvariant)]
    private static partial Regex SidRegex();

    public static bool IsValidSid(string? sid) => !string.IsNullOrWhiteSpace(sid) && SidRegex().IsMatch(sid);

    public static IReadOnlyList<string> Validate(PowerGuardConfig c)
    {
        var errors = new List<string>();

        if (c.SchemaVersion != PowerGuardConfig.CurrentSchemaVersion)
            errors.Add($"schemaVersion must be {PowerGuardConfig.CurrentSchemaVersion}.");

        if (!IsValidSid(c.OwnerSid))
            errors.Add("ownerSid must be a Windows SID (S-1-...).");

        CheckMinutes(errors, "defaultSessionLimitMinutes", c.DefaultSessionLimitMinutes);

        var seenUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < c.PerUserLimits.Count; i++)
        {
            var p = c.PerUserLimits[i];
            if (!IsValidSid(p.Sid)) errors.Add($"perUserLimits[{i}].sid is not a valid SID.");
            else if (!seenUsers.Add(p.Sid)) errors.Add($"perUserLimits[{i}].sid is listed more than once.");
            CheckMinutes(errors, $"perUserLimits[{i}].minutes", p.Minutes);
        }

        var seenAllowances = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < c.DailyAllowances.Count; i++)
        {
            var a = c.DailyAllowances[i];
            if (!IsValidSid(a.Sid)) errors.Add($"dailyAllowances[{i}].sid is not a valid SID.");
            else if (!seenAllowances.Add(a.Sid)) errors.Add($"dailyAllowances[{i}].sid is listed more than once.");
            CheckMinutes(errors, $"dailyAllowances[{i}].minutes", a.Minutes);
        }

        if (!Enum.IsDefined(c.LimitBasis)) errors.Add("limitBasis must be LoggedIn or Active.");

        if (c.WarningMinutes.Count > 10) errors.Add("warningMinutes may have at most 10 entries.");
        foreach (var w in c.WarningMinutes)
            if (w < 1 || w > 120) errors.Add($"warningMinutes value {w} must be between 1 and 120.");
        if (c.WarningMinutes.Distinct().Count() != c.WarningMinutes.Count)
            errors.Add("warningMinutes must not contain duplicates.");

        if (c.GracePeriodSeconds < 0 || c.GracePeriodSeconds > 600)
            errors.Add("gracePeriodSeconds must be between 0 and 600.");

        var triggerIds = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < c.Triggers.Count; i++)
        {
            var t = c.Triggers[i];
            if (string.IsNullOrWhiteSpace(t.Id)) errors.Add($"triggers[{i}].id is required.");
            else if (!triggerIds.Add(t.Id)) errors.Add($"triggers[{i}].id '{t.Id}' is duplicated.");
            if (!Enum.IsDefined(t.Type)) errors.Add($"triggers[{i}].type is unknown.");
            if (!Enum.IsDefined(t.Action)) errors.Add($"triggers[{i}].action is unknown.");
            errors.AddRange(Triggers.TriggerParameters.Validate(t, i));
            if (t.Action == PowerAction.LogoffUser && string.IsNullOrWhiteSpace(t.Target)
                && t.Type is not (TriggerType.RemoteDisconnected or TriggerType.WorkstationLocked
                    or TriggerType.SessionDuration or TriggerType.DailyAllowance))
                errors.Add($"triggers[{i}] with action LogoffUser needs a target.");
        }

        for (int i = 0; i < c.Schedules.Count; i++)
        {
            var s = c.Schedules[i];
            if (!TimeOnly.TryParseExact(s.Time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                errors.Add($"schedules[{i}].time must be HH:mm (24-hour).");
            if (s.OnceOn is not null &&
                !DateOnly.TryParseExact(s.OnceOn, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                errors.Add($"schedules[{i}].onceOn must be yyyy-MM-dd.");
            if (!Enum.IsDefined(s.Action)) errors.Add($"schedules[{i}].action is unknown.");
            if (s.Action is PowerAction.LogoffUser or PowerAction.Lock && string.IsNullOrWhiteSpace(s.Target))
                errors.Add($"schedules[{i}] with action {s.Action} needs a target user.");
        }

        if (c.Hotkeys.Enabled && !HotkeyGesture.TryParse(c.Hotkeys.QuickMenu, out _))
            errors.Add("hotkeys.quickMenu is not a valid gesture (e.g. Ctrl+Alt+Shift+S).");

        var u = c.UsageLogging;
        if (u.IdleThresholdMinutes < 1 || u.IdleThresholdMinutes > 240)
            errors.Add("usageLogging.idleThresholdMinutes must be between 1 and 240.");
        if (u.RetentionDays < 7 || u.RetentionDays > 3650)
            errors.Add("usageLogging.retentionDays must be between 7 and 3650.");
        if (u.Reports is null)
            errors.Add("usageLogging.reports is required.");
        else
        {
            if (u.Reports.Format is not ("pdf" or "csv"))
                errors.Add("usageLogging.reports.format must be \"pdf\" or \"csv\".");
            if (u.Reports.KeepDays is < 7 or > 3650)
                errors.Add("usageLogging.reports.keepDays must be between 7 and 3650.");
        }

        return errors;
    }

    private static void CheckMinutes(List<string> errors, string name, int value)
    {
        if (value < MinSessionMinutes || value > MaxSessionMinutes)
            errors.Add($"{name} must be between {MinSessionMinutes} and {MaxSessionMinutes}.");
    }
}

/// <summary>Parsed keyboard gesture such as "Ctrl+Alt+Shift+S".</summary>
public readonly record struct HotkeyGesture(bool Ctrl, bool Alt, bool Shift, bool Win, string Key)
{
    public static bool TryParse(string? text, out HotkeyGesture gesture)
    {
        gesture = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        bool ctrl = false, alt = false, shift = false, win = false;
        string? key = null;
        foreach (var raw in text.Split('+', StringSplitOptions.TrimEntries))
        {
            switch (raw.ToUpperInvariant())
            {
                case "CTRL" or "CONTROL": ctrl = true; break;
                case "ALT": alt = true; break;
                case "SHIFT": shift = true; break;
                case "WIN" or "WINDOWS": win = true; break;
                default:
                    if (key is not null || !IsKeyName(raw)) return false;
                    key = raw.ToUpperInvariant();
                    break;
            }
        }
        // Require at least one modifier other than Shift so the gesture can't steal normal typing.
        if (key is null || !(ctrl || alt || win)) return false;
        gesture = new HotkeyGesture(ctrl, alt, shift, win, key);
        return true;
    }

    private static bool IsKeyName(string k) =>
        (k.Length == 1 && char.IsLetterOrDigit(k[0])) ||
        (k.Length is 2 or 3 && (k[0] is 'F' or 'f') && int.TryParse(k.AsSpan(1), out var n) && n is >= 1 and <= 24);
}
