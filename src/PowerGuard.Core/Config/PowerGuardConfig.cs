using System.Text.Json;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Config;

/// <summary>
/// Root of %ProgramData%\PowerGuard\config.json. Every property has a safe default so a
/// missing or partial file still produces a valid configuration.
/// </summary>
public sealed class PowerGuardConfig
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; set; } = CurrentSchemaVersion;

    /// <summary>SID of the single authorised user. Empty until the installer/bootstrapper sets it.</summary>
    public string OwnerSid { get; set; } = "";

    public int DefaultSessionLimitMinutes { get; set; } = 60;

    /// <summary>Whether the default session limit applies at all (per-user overrides still apply).</summary>
    public bool SessionLimitEnabled { get; set; } = false;

    public List<PerUserLimit> PerUserLimits { get; set; } = new();

    public List<DailyAllowance> DailyAllowances { get; set; } = new();

    public LimitBasis LimitBasis { get; set; } = LimitBasis.LoggedIn;

    public bool ExcludeOwnerFromAutoLogoff { get; set; } = true;

    public List<int> WarningMinutes { get; set; } = new() { 10, 5, 1 };

    public bool ForceMode { get; set; } = false;

    public int GracePeriodSeconds { get; set; } = 60;

    /// <summary>Ask for Windows credentials before "Log off ALL" and ownership change.</summary>
    public bool RequireCredentialPrompt { get; set; } = false;

    public List<TriggerConfig> Triggers { get; set; } = new();

    public List<ScheduleConfig> Schedules { get; set; } = new();

    public HotkeyConfig Hotkeys { get; set; } = new();

    public UsageLoggingConfig UsageLogging { get; set; } = new();

    public PowerGuardConfig Clone() =>
        JsonSerializer.Deserialize<PowerGuardConfig>(
            JsonSerializer.Serialize(this, ConfigSerializer.Options), ConfigSerializer.Options)!;
}

public sealed class PerUserLimit
{
    public string Sid { get; set; } = "";
    public int Minutes { get; set; } = 60;
    public bool Enabled { get; set; } = true;
}

public sealed class DailyAllowance
{
    public string Sid { get; set; } = "";
    public int Minutes { get; set; } = 180;
}

public sealed class TriggerConfig
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public TriggerType Type { get; set; }
    public bool Enabled { get; set; } = true;
    /// <summary>Trigger-specific parameters (e.g. "minutes", "percent", "processName").</summary>
    public Dictionary<string, JsonElement> Parameters { get; set; } = new();
    public PowerAction Action { get; set; } = PowerAction.Shutdown;
    /// <summary>Optional target: user SID, user name, session id, or "all".</summary>
    public string? Target { get; set; }
    /// <summary>When true the action may run without a visible warning.</summary>
    public bool Silent { get; set; } = false;
}

public sealed class ScheduleConfig
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public bool Enabled { get; set; } = true;
    public PowerAction Action { get; set; } = PowerAction.LogoffAll;
    /// <summary>Local wall-clock time, "HH:mm".</summary>
    public string Time { get; set; } = "22:30";
    /// <summary>Weekdays the schedule runs on. Empty = every day. Ignored when <see cref="OnceOn"/> is set.</summary>
    public List<DayOfWeek> Days { get; set; } = new();
    /// <summary>One-off date ("yyyy-MM-dd"); null for recurring.</summary>
    public string? OnceOn { get; set; }
    public string? Target { get; set; }
}

public sealed class HotkeyConfig
{
    public bool Enabled { get; set; } = true;
    /// <summary>Gesture for the quick shutdown menu.</summary>
    public string QuickMenu { get; set; } = "Ctrl+Alt+Shift+S";
}

public sealed class UsageLoggingConfig
{
    public bool Enabled { get; set; } = true;
    public int IdleThresholdMinutes { get; set; } = 5;
    public bool TrackForegroundApps { get; set; } = false;
    public int RetentionDays { get; set; } = 365;
    public ScheduledReportsConfig Reports { get; set; } = new();
}

/// <summary>
/// Reports saved automatically to %ProgramData%\PowerGuard\Reports (readable by SYSTEM and the owner only).
/// Email delivery is out of scope.
/// </summary>
public sealed class ScheduledReportsConfig
{
    /// <summary>Save yesterday's report shortly after midnight.</summary>
    public bool Daily { get; set; } = false;
    /// <summary>Save last week's (Monday–Sunday) report on Monday.</summary>
    public bool Weekly { get; set; } = false;
    /// <summary>"pdf" or "csv".</summary>
    public string Format { get; set; } = "pdf";
    /// <summary>Reports older than this are deleted.</summary>
    public int KeepDays { get; set; } = 90;
}
