using System.Globalization;
using System.Security.Principal;
using CommunityToolkit.Mvvm.ComponentModel;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Tray.ViewModels;

/// <summary>Editable per-user limit / allowance row. Users type an account name; config stores the SID.</summary>
public sealed partial class UserMinutesRow : ObservableObject
{
    [ObservableProperty] private string _account = "";
    [ObservableProperty] private int _minutes = 60;
    [ObservableProperty] private bool _enabled = true;

    public static string Display(string sid)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch (Exception) { return sid; }
    }

    /// <summary>SID for the typed account (DOMAIN\user, user, or a SID), or null if unknown.</summary>
    public string? ResolveSid()
    {
        var a = Account.Trim();
        if (ConfigValidator.IsValidSid(a)) return a;
        try { return ((SecurityIdentifier)new NTAccount(a).Translate(typeof(SecurityIdentifier))).Value; }
        catch (Exception) { return null; }
    }
}

public sealed partial class ScheduleRow : ObservableObject
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    [ObservableProperty] private bool _enabled = true;
    [ObservableProperty] private PowerAction _action = PowerAction.LogoffAll;
    [ObservableProperty] private string _time = "22:30";
    /// <summary>"Mon,Tue,Fri" or empty for every day.</summary>
    [ObservableProperty] private string _days = "";
    [ObservableProperty] private string _onceOn = "";
    [ObservableProperty] private string _target = "";

    public static ScheduleRow From(ScheduleConfig s) => new()
    {
        Id = s.Id,
        Enabled = s.Enabled,
        Action = s.Action,
        Time = s.Time,
        Days = string.Join(",", s.Days.Select(d => d.ToString()[..3])),
        OnceOn = s.OnceOn ?? "",
        Target = s.Target ?? "",
    };

    public bool TryToConfig(out ScheduleConfig config, out string? error)
    {
        error = null;
        var days = new List<DayOfWeek>();
        foreach (var part in Days.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var match = Enum.GetValues<DayOfWeek>().FirstOrDefault(d =>
                d.ToString().StartsWith(part, StringComparison.OrdinalIgnoreCase) && part.Length >= 2, (DayOfWeek)(-1));
            if ((int)match < 0)
            {
                error = $"'{part}' is not a weekday (use Mon, Tue, ...).";
                break;
            }
            days.Add(match);
        }
        config = new ScheduleConfig
        {
            Id = Id,
            Enabled = Enabled,
            Action = Action,
            Time = Time.Trim(),
            Days = days,
            OnceOn = string.IsNullOrWhiteSpace(OnceOn) ? null : OnceOn.Trim(),
            Target = string.IsNullOrWhiteSpace(Target) ? null : Target.Trim(),
        };
        return error is null;
    }
}

/// <summary>Editable trigger row. Parameters are typed as "minutes=30; percent=20".</summary>
public sealed partial class TriggerRow : ObservableObject
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..8];
    [ObservableProperty] private bool _enabled = true;
    [ObservableProperty] private TriggerType _type = TriggerType.SystemIdle;
    [ObservableProperty] private PowerAction _action = PowerAction.Shutdown;
    [ObservableProperty] private string _target = "";
    [ObservableProperty] private string _parameters = "minutes=30";
    [ObservableProperty] private bool _silent;

    public static TriggerRow From(TriggerConfig t) => new()
    {
        Id = t.Id,
        Enabled = t.Enabled,
        Type = t.Type,
        Action = t.Action,
        Target = t.Target ?? "",
        Silent = t.Silent,
        Parameters = string.Join("; ", t.Parameters.Select(kv => $"{kv.Key}={(kv.Value.ValueKind == System.Text.Json.JsonValueKind.String ? kv.Value.GetString() : kv.Value.ToString())}")),
    };

    public bool TryToConfig(out TriggerConfig config, out string? error)
    {
        error = null;
        var parameters = new Dictionary<string, System.Text.Json.JsonElement>();
        foreach (var pair in Parameters.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) { error = $"'{pair}' should look like name=value."; break; }
            var key = pair[..eq].Trim();
            var value = pair[(eq + 1)..].Trim();
            parameters[key] = double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var n)
                ? System.Text.Json.JsonSerializer.SerializeToElement(n)
                : System.Text.Json.JsonSerializer.SerializeToElement(value);
        }
        config = new TriggerConfig
        {
            Id = Id, Enabled = Enabled, Type = Type, Action = Action, Silent = Silent,
            Target = string.IsNullOrWhiteSpace(Target) ? null : Target.Trim(),
            Parameters = parameters,
        };
        return error is null;
    }
}
