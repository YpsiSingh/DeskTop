using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json.Nodes;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Models;
using PowerGuard.Tray.Services;

namespace PowerGuard.Tray.ViewModels;

/// <summary>
/// Settings window state. Loads config.json through the service, edits a typed copy, and sends
/// the whole object back with config.set (the service validates and reports every error).
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly ServiceConnection _service;
    private PowerGuardConfig _config = new();

    public SettingsViewModel(ServiceConnection service)
    {
        _service = service;
        Usage = new UsageViewModel(service);
        Audit = new AuditViewModel(service);
    }

    public UsageViewModel Usage { get; }
    public AuditViewModel Audit { get; }

    public IReadOnlyList<LimitBasis> LimitBases { get; } = Enum.GetValues<LimitBasis>();
    public IReadOnlyList<PowerAction> Actions { get; } = Enum.GetValues<PowerAction>();
    public ObservableCollection<UserMinutesRow> PerUserLimits { get; } = new();
    public ObservableCollection<UserMinutesRow> DailyAllowances { get; } = new();
    public ObservableCollection<ScheduleRow> Schedules { get; } = new();
    public ObservableCollection<TriggerRow> Triggers { get; } = new();
    public IReadOnlyList<TriggerType> TriggerTypes { get; } = Enum.GetValues<TriggerType>().Where(t => t != TriggerType.Manual).ToList();
    public ObservableCollection<string> Errors { get; } = new();

    // General
    [ObservableProperty] private bool _forceMode;
    [ObservableProperty] private int _gracePeriodSeconds;
    [ObservableProperty] private string _warningMinutes = "";
    [ObservableProperty] private bool _hotkeyEnabled;
    [ObservableProperty] private string _hotkey = "";
    [ObservableProperty] private bool _requireCredentialPrompt;

    // Users & session limits
    [ObservableProperty] private bool _sessionLimitEnabled;
    [ObservableProperty] private int _defaultSessionLimitMinutes;
    [ObservableProperty] private LimitBasis _limitBasis;
    [ObservableProperty] private bool _excludeOwnerFromAutoLogoff;

    // Notifications / usage logging
    [ObservableProperty] private bool _usageLoggingEnabled;
    [ObservableProperty] private int _idleThresholdMinutes;
    [ObservableProperty] private bool _trackForegroundApps;
    [ObservableProperty] private int _retentionDays;
    [ObservableProperty] private bool _reportsDaily;
    [ObservableProperty] private bool _reportsWeekly;
    [ObservableProperty] private string _reportsFormat = "pdf";
    public IReadOnlyList<string> ReportFormats { get; } = new[] { "pdf", "csv" };

    // About
    [ObservableProperty] private string _version = "";
    [ObservableProperty] private string _owner = "";
    [ObservableProperty] private string _statusText = "";
    [ObservableProperty] private bool _isBusy;

    [RelayCommand]
    public async Task LoadAsync()
    {
        IsBusy = true;
        Errors.Clear();
        try
        {
            var status = await _service.CallAsync(Commands.Status);
            Version = status?["version"]?.GetValue<string>() ?? "";
            Owner = status?["ownerName"]?.GetValue<string>() ?? status?["ownerSid"]?.GetValue<string>() ?? "";

            var json = await _service.CallAsync(Commands.ConfigGet);
            _config = ConfigSerializer.Deserialize(json!.ToJsonString());
            FromConfig(_config);
            StatusText = "";
        }
        catch (Exception ex)
        {
            StatusText = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task SaveAsync()
    {
        Errors.Clear();
        if (!TryToConfig(out var next)) return;
        IsBusy = true;
        try
        {
            await _service.CallAsync(Commands.ConfigSet,
                new JsonObject { ["config"] = JsonNode.Parse(ConfigSerializer.Serialize(next)) });
            _config = next;
            StatusText = "Saved.";
        }
        catch (ServiceCommandException ex)
        {
            foreach (var line in ex.Message.Split('\n', StringSplitOptions.RemoveEmptyEntries)) Errors.Add(line.TrimStart('•', ' '));
            StatusText = "Not saved.";
        }
        catch (Exception ex)
        {
            StatusText = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void FromConfig(PowerGuardConfig c)
    {
        ForceMode = c.ForceMode;
        GracePeriodSeconds = c.GracePeriodSeconds;
        WarningMinutes = string.Join(", ", c.WarningMinutes);
        HotkeyEnabled = c.Hotkeys.Enabled;
        Hotkey = c.Hotkeys.QuickMenu;
        RequireCredentialPrompt = c.RequireCredentialPrompt;
        SessionLimitEnabled = c.SessionLimitEnabled;
        DefaultSessionLimitMinutes = c.DefaultSessionLimitMinutes;
        LimitBasis = c.LimitBasis;
        ExcludeOwnerFromAutoLogoff = c.ExcludeOwnerFromAutoLogoff;
        UsageLoggingEnabled = c.UsageLogging.Enabled;
        IdleThresholdMinutes = c.UsageLogging.IdleThresholdMinutes;
        TrackForegroundApps = c.UsageLogging.TrackForegroundApps;
        RetentionDays = c.UsageLogging.RetentionDays;
        ReportsDaily = c.UsageLogging.Reports.Daily;
        ReportsWeekly = c.UsageLogging.Reports.Weekly;
        ReportsFormat = c.UsageLogging.Reports.Format;

        PerUserLimits.Clear();
        foreach (var p in c.PerUserLimits)
            PerUserLimits.Add(new UserMinutesRow { Account = UserMinutesRow.Display(p.Sid), Minutes = p.Minutes, Enabled = p.Enabled });
        DailyAllowances.Clear();
        foreach (var a in c.DailyAllowances)
            DailyAllowances.Add(new UserMinutesRow { Account = UserMinutesRow.Display(a.Sid), Minutes = a.Minutes });
        Schedules.Clear();
        foreach (var s in c.Schedules) Schedules.Add(ScheduleRow.From(s));
        Triggers.Clear();
        foreach (var t in c.Triggers) Triggers.Add(TriggerRow.From(t));
    }

    private bool TryToConfig(out PowerGuardConfig next)
    {
        next = _config.Clone();
        var warnings = new List<int>();
        foreach (var part in WarningMinutes.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!int.TryParse(part, NumberStyles.Integer, CultureInfo.CurrentCulture, out var m))
            {
                Errors.Add($"Warning minutes: '{part}' is not a number.");
                return false;
            }
            warnings.Add(m);
        }
        next.ForceMode = ForceMode;
        next.GracePeriodSeconds = GracePeriodSeconds;
        next.WarningMinutes = warnings;
        next.Hotkeys.Enabled = HotkeyEnabled;
        next.Hotkeys.QuickMenu = Hotkey;
        next.RequireCredentialPrompt = RequireCredentialPrompt;
        next.SessionLimitEnabled = SessionLimitEnabled;
        next.DefaultSessionLimitMinutes = DefaultSessionLimitMinutes;
        next.LimitBasis = LimitBasis;
        next.ExcludeOwnerFromAutoLogoff = ExcludeOwnerFromAutoLogoff;
        next.UsageLogging.Enabled = UsageLoggingEnabled;
        next.UsageLogging.IdleThresholdMinutes = IdleThresholdMinutes;
        next.UsageLogging.TrackForegroundApps = TrackForegroundApps;
        next.UsageLogging.RetentionDays = RetentionDays;
        next.UsageLogging.Reports.Daily = ReportsDaily;
        next.UsageLogging.Reports.Weekly = ReportsWeekly;
        next.UsageLogging.Reports.Format = ReportsFormat;

        next.PerUserLimits = new();
        foreach (var r in PerUserLimits.Where(r => !string.IsNullOrWhiteSpace(r.Account)))
        {
            var sid = r.ResolveSid();
            if (sid is null) Errors.Add($"Per-user limit: '{r.Account}' is not a known account.");
            else next.PerUserLimits.Add(new PerUserLimit { Sid = sid, Minutes = r.Minutes, Enabled = r.Enabled });
        }
        next.DailyAllowances = new();
        foreach (var r in DailyAllowances.Where(r => !string.IsNullOrWhiteSpace(r.Account)))
        {
            var sid = r.ResolveSid();
            if (sid is null) Errors.Add($"Daily allowance: '{r.Account}' is not a known account.");
            else next.DailyAllowances.Add(new DailyAllowance { Sid = sid, Minutes = r.Minutes });
        }
        next.Schedules = new();
        foreach (var r in Schedules)
        {
            if (r.TryToConfig(out var sc, out var err)) next.Schedules.Add(sc);
            else Errors.Add($"Schedule at {r.Time}: {err}");
        }
        next.Triggers = new();
        foreach (var r in Triggers)
        {
            if (r.TryToConfig(out var tc, out var err)) next.Triggers.Add(tc);
            else Errors.Add($"Trigger {r.Type}: {err}");
        }
        if (Errors.Count > 0) return false;

        // Same rules as the service, so most mistakes show before a round trip.
        foreach (var e in ConfigValidator.Validate(next)) Errors.Add(e);
        return Errors.Count == 0;
    }
}
