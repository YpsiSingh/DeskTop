using System.Globalization;
using System.Text.Json;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Triggers;

/// <summary>Machine state probes used by triggers (Win32 on Windows, fakes in tests).</summary>
public interface ISystemProbe
{
    /// <summary>(on battery, charge percent 0-100) or null when there is no battery.</summary>
    (bool OnBattery, int Percent)? GetBattery();
    /// <summary>Cumulative (idle, kernel, user) CPU time; utilisation comes from deltas.</summary>
    (TimeSpan Idle, TimeSpan Kernel, TimeSpan User) GetCpuTimes();
    bool IsNetworkAvailable();
    /// <summary>Total bytes received on all operational interfaces.</summary>
    long GetBytesReceived();
    bool IsProcessRunning(string name);
}

/// <summary>"pg pause --for 2h": suspends triggers, schedules and automatic logoffs.</summary>
public sealed class PauseState
{
    private readonly IClock _clock;
    private DateTimeOffset? _until;
    public PauseState(IClock clock) => _clock = clock;
    public DateTimeOffset? PausedUntil => _until is { } u && u > _clock.UtcNow ? u : null;
    public bool IsPaused => PausedUntil is not null;
    public void Pause(TimeSpan duration) => _until = duration <= TimeSpan.Zero ? null : _clock.UtcNow + duration;
}

/// <summary>Everything a trigger may look at during one evaluation.</summary>
public sealed class TriggerContext
{
    public required DateTimeOffset Now { get; init; }
    public required PowerGuardConfig Config { get; init; }
    public required IReadOnlyList<SessionInfo> Sessions { get; init; }
    public required IIdleMonitor Idle { get; init; }
    public required ISystemProbe Probe { get; init; }
    public required TimeZoneInfo TimeZone { get; init; }
    /// <summary>Lock start per session (from SERVICE_CONTROL_SESSIONCHANGE).</summary>
    public required IReadOnlyDictionary<int, DateTimeOffset> LockedSince { get; init; }
    /// <summary>Usage counters per session from the session-limit tracker.</summary>
    public required IReadOnlyList<Limits.LimitStatus> Limits { get; init; }

    public IEnumerable<SessionInfo> UserSessions => Sessions.Where(s => s.SessionId != 0 && !string.IsNullOrEmpty(s.UserName));
}

/// <summary>Raised when a trigger's condition is met.</summary>
public sealed record TriggerFiredEventArgs(TriggerConfig Trigger, string Reason, int? SessionId = null);

/// <summary>A pluggable automatic trigger.</summary>
public interface ITrigger
{
    TriggerConfig Config { get; }
    event EventHandler<TriggerFiredEventArgs>? TriggerFired;
    void Start(DateTimeOffset now);
    void Stop();
    /// <summary>Checks the condition; raises <see cref="TriggerFired"/> when met.</summary>
    void Evaluate(TriggerContext context);
}

/// <summary>Parameter helpers and "condition held for N minutes" tracking.</summary>
public abstract class TriggerBase : ITrigger
{
    private readonly Dictionary<string, DateTimeOffset> _heldSince = new();

    protected TriggerBase(TriggerConfig config) => Config = config;

    public TriggerConfig Config { get; }
    public event EventHandler<TriggerFiredEventArgs>? TriggerFired;
    protected DateTimeOffset StartedAt { get; private set; }
    public bool Running { get; private set; }

    public virtual void Start(DateTimeOffset now)
    {
        StartedAt = now;
        Running = true;
        _heldSince.Clear();
    }

    public virtual void Stop() => Running = false;

    public void Evaluate(TriggerContext context)
    {
        if (Running) EvaluateCore(context);
    }

    protected abstract void EvaluateCore(TriggerContext context);

    protected void Fire(string reason, int? sessionId = null) =>
        TriggerFired?.Invoke(this, new TriggerFiredEventArgs(Config, reason, sessionId));

    /// <summary>True once <paramref name="condition"/> has been continuously true for <paramref name="duration"/>.</summary>
    protected bool Held(string key, bool condition, TimeSpan duration, DateTimeOffset now)
    {
        if (!condition)
        {
            _heldSince.Remove(key);
            return false;
        }
        if (!_heldSince.TryGetValue(key, out var since)) _heldSince[key] = since = now;
        return now - since >= duration;
    }

    protected double Num(string name, double fallback = double.NaN) => TriggerParameters.Num(Config, name, fallback);
    protected string? Str(string name) => TriggerParameters.Str(Config, name);
    protected TimeSpan Minutes(string name = "minutes") => TimeSpan.FromMinutes(Num(name));
}

/// <summary>Required parameters per trigger type, with ranges, for validation and the settings UI.</summary>
public static class TriggerParameters
{
    public sealed record Spec(string Name, double Min, double Max, bool IsText = false);

    public static readonly IReadOnlyDictionary<TriggerType, Spec[]> Required = new Dictionary<TriggerType, Spec[]>
    {
        [TriggerType.Manual] = Array.Empty<Spec>(),
        [TriggerType.Countdown] = new[] { new Spec("minutes", 1, 10080) },
        [TriggerType.Scheduled] = new[] { new Spec("time", 0, 0, IsText: true) },
        [TriggerType.SessionDuration] = new[] { new Spec("minutes", 1, 1440) },
        [TriggerType.DailyAllowance] = new[] { new Spec("minutes", 1, 1440) },
        [TriggerType.SystemIdle] = new[] { new Spec("minutes", 1, 1440) },
        [TriggerType.BatteryLow] = new[] { new Spec("percent", 1, 99) },
        [TriggerType.CpuLow] = new[] { new Spec("percent", 1, 99), new Spec("minutes", 1, 1440) },
        [TriggerType.ProcessExit] = new[] { new Spec("process", 0, 0, IsText: true) },
        [TriggerType.NetworkDisconnected] = new[] { new Spec("minutes", 1, 1440) },
        [TriggerType.NetworkSlow] = new[] { new Spec("kbps", 1, 1_000_000), new Spec("minutes", 1, 1440) },
        [TriggerType.RemoteDisconnected] = new[] { new Spec("minutes", 1, 1440) },
        [TriggerType.WorkstationLocked] = new[] { new Spec("minutes", 1, 1440) },
    };

    /// <summary>Optional on every trigger: warning countdown before the action, and re-fire debounce.</summary>
    public const double DefaultWarnSeconds = 60;
    public const double DefaultDebounceMinutes = 5;

    public static IEnumerable<string> Validate(TriggerConfig t, int index)
    {
        if (!Required.TryGetValue(t.Type, out var specs)) yield break;
        foreach (var s in specs)
        {
            if (s.IsText)
            {
                if (string.IsNullOrWhiteSpace(Str(t, s.Name))) yield return $"triggers[{index}] ({t.Type}) needs parameter '{s.Name}'.";
                continue;
            }
            var v = Num(t, s.Name);
            if (double.IsNaN(v)) yield return $"triggers[{index}] ({t.Type}) needs a number for '{s.Name}'.";
            else if (v < s.Min || v > s.Max) yield return $"triggers[{index}] '{s.Name}' must be between {s.Min} and {s.Max}.";
        }
        if (t.Type == TriggerType.Scheduled && Str(t, "time") is { } time &&
            !TimeOnly.TryParseExact(time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            yield return $"triggers[{index}] time must be HH:mm.";
        var warn = Num(t, "warnSeconds", DefaultWarnSeconds);
        if (double.IsNaN(warn) || warn < 0 || warn > 3600) yield return $"triggers[{index}] warnSeconds must be between 0 and 3600.";
        var debounce = Num(t, "debounceMinutes", DefaultDebounceMinutes);
        if (double.IsNaN(debounce) || debounce < 0 || debounce > 1440) yield return $"triggers[{index}] debounceMinutes must be between 0 and 1440.";
    }

    public static double Num(TriggerConfig t, string name, double fallback = double.NaN)
    {
        if (!t.Parameters.TryGetValue(name, out var e)) return fallback;
        return e.ValueKind switch
        {
            JsonValueKind.Number => e.GetDouble(),
            JsonValueKind.String when double.TryParse(e.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d,
            _ => double.NaN,
        };
    }

    public static string? Str(TriggerConfig t, string name) =>
        t.Parameters.TryGetValue(name, out var e) ? e.ValueKind == JsonValueKind.String ? e.GetString() : e.ToString() : null;
}
