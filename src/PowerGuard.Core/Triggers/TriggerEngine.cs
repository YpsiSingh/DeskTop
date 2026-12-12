using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Limits;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Triggers;

/// <summary>
/// Runs the configured triggers. Safety rules: triggers are debounced (per trigger and session),
/// only one system action can be pending (the coordinator refuses a second), a pause suspends
/// everything, and every action gets a visible warning countdown unless the trigger is "silent".
/// </summary>
public sealed class TriggerEngine
{
    private readonly ActionCoordinator _actions;
    private readonly ISessionManager _sessions;
    private readonly IIdleMonitor _idle;
    private readonly ISystemProbe _probe;
    private readonly SessionLimitTracker? _limits;
    private readonly PauseState _pause;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly Func<PowerGuardConfig> _config;
    private readonly TimeZoneInfo _tz;
    private readonly object _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _lastFired = new();
    private readonly Dictionary<int, DateTimeOffset> _lockedSince = new();
    private readonly List<TriggerFiredEventArgs> _fired = new();
    private List<ITrigger> _triggers = new();

    public TriggerEngine(ActionCoordinator actions, ISessionManager sessions, IIdleMonitor idle, ISystemProbe probe,
        SessionLimitTracker? limits, PauseState pause, IAuditLog audit, IClock clock, Func<PowerGuardConfig> config, TimeZoneInfo? tz = null)
    {
        _actions = actions;
        _sessions = sessions;
        _idle = idle;
        _probe = probe;
        _limits = limits;
        _pause = pause;
        _audit = audit;
        _clock = clock;
        _config = config;
        _tz = tz ?? TimeZoneInfo.Local;
        Reload(config());
    }

    public IReadOnlyList<ITrigger> Triggers
    {
        get { lock (_gate) return _triggers.ToList(); }
    }

    /// <summary>Rebuilds triggers from configuration (call on config change).</summary>
    public void Reload(PowerGuardConfig cfg)
    {
        lock (_gate)
        {
            foreach (var t in _triggers) t.Stop();
            _triggers = cfg.Triggers.Where(t => t.Enabled && t.Type != TriggerType.Manual).Select(TriggerFactory.Create).ToList();
            var now = _clock.UtcNow;
            foreach (var t in _triggers)
            {
                t.TriggerFired += (_, e) => _fired.Add(e);
                t.Start(now);
            }
        }
    }

    public void OnSessionChange(SessionChangeKind kind, int sessionId)
    {
        lock (_gate)
        {
            if (kind == SessionChangeKind.SessionLock) _lockedSince[sessionId] = _clock.UtcNow;
            else if (kind is SessionChangeKind.SessionUnlock or SessionChangeKind.SessionLogoff) _lockedSince.Remove(sessionId);
        }
    }

    public async Task EvaluateAsync(CancellationToken ct = default)
    {
        if (_pause.IsPaused) return;
        var cfg = _config();
        var sessions = await _sessions.GetSessionsAsync(ct).ConfigureAwait(false);
        var now = _clock.UtcNow;

        List<TriggerFiredEventArgs> fired;
        lock (_gate)
        {
            var ctx = new TriggerContext
            {
                Now = now,
                Config = cfg,
                Sessions = sessions,
                Idle = _idle,
                Probe = _probe,
                TimeZone = _tz,
                LockedSince = new Dictionary<int, DateTimeOffset>(_lockedSince),
                Limits = _limits?.GetStatus() ?? Array.Empty<LimitStatus>(),
            };
            _fired.Clear();
            foreach (var t in _triggers)
            {
                try { t.Evaluate(ctx); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _audit.Write(new AuditEntry(now, "TriggerError", $"Trigger {t.Config.Id} ({t.Config.Type}) failed: {ex.Message}", AuditSeverity.Error));
                }
            }
            fired = _fired.ToList();

            // Debounce: a trigger (per session) fires at most once per debounce window.
            fired = fired.Where(f =>
            {
                var key = $"{f.Trigger.Id}/{f.SessionId}";
                var window = TimeSpan.FromMinutes(TriggerParameters.Num(f.Trigger, "debounceMinutes", TriggerParameters.DefaultDebounceMinutes));
                if (_lastFired.TryGetValue(key, out var last) && now - last < window) return false;
                _lastFired[key] = now;
                return true;
            }).ToList();
        }

        foreach (var f in fired)
        {
            var t = f.Trigger;
            var warn = t.Silent ? TimeSpan.Zero
                : TimeSpan.FromSeconds(TriggerParameters.Num(t, "warnSeconds", TriggerParameters.DefaultWarnSeconds));
            var source = $"Trigger {t.Type} '{t.Id}': {f.Reason}";
            try
            {
                await _actions.ScheduleAsync(new ActionRequest(t.Action, warn, cfg.ForceMode, Target(t, f), source, null, t.Silent), ct)
                    .ConfigureAwait(false);
                _audit.Write(new AuditEntry(now, "TriggerFired", source, AuditSeverity.Warning));
            }
            catch (Exception ex) when (ex is ActionConflictException or ActionTargetException)
            {
                _audit.Write(new AuditEntry(now, "TriggerSkipped", $"{source}; not run: {ex.Message}", AuditSeverity.Info));
            }
        }
    }

    private static ActionTarget? Target(TriggerConfig t, TriggerFiredEventArgs f)
    {
        if (t.Action == PowerAction.LogoffAll || string.Equals(t.Target, "all", StringComparison.OrdinalIgnoreCase))
            return new ActionTarget(All: true);
        if (t.Action is PowerAction.LogoffUser or PowerAction.Lock)
        {
            if (!string.IsNullOrWhiteSpace(t.Target))
                return ConfigValidator.IsValidSid(t.Target) ? new ActionTarget(UserSid: t.Target) : new ActionTarget(UserName: t.Target);
            if (f.SessionId is { } id) return new ActionTarget(SessionId: id);
        }
        return null;
    }
}
