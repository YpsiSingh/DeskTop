using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Limits;

/// <summary>Usage counted towards a daily allowance, keyed by user SID and local date.</summary>
public sealed record DailyUsageKey(string UserSid, DateOnly Day);

public sealed class DailyUsage
{
    public TimeSpan LoggedIn { get; set; }
    public TimeSpan Active { get; set; }
}

/// <summary>Persists daily usage so a reboot or service restart can't reset an allowance.</summary>
public interface ILimitStateStore
{
    Dictionary<DailyUsageKey, DailyUsage> Load();
    void Save(IReadOnlyDictionary<DailyUsageKey, DailyUsage> state);
}

public sealed record LimitStatus(
    int SessionId,
    string? UserSid,
    string? UserName,
    LimitBasis Basis,
    double UsedMinutes,
    double? SessionLimitMinutes,
    double? DailyUsedMinutes,
    double? DailyAllowanceMinutes,
    double? RemainingMinutes,
    string? Reason,
    bool Exempt,
    bool Cancelled);

public sealed record LimitWarning(int SessionId, string? UserName, double RemainingMinutes, string Reason);

/// <summary>
/// Enforces per-session limits and daily allowances. Call <see cref="TickAsync"/> regularly
/// (every 15 s). Time between ticks counts only when the gap is short: a long gap means the
/// machine slept or the service was down, and that time is not usage.
/// </summary>
public sealed class SessionLimitTracker
{
    public static readonly TimeSpan MaxCountableGap = TimeSpan.FromMinutes(2);

    private readonly ISessionManager _sessions;
    private readonly IIdleMonitor _idle;
    private readonly INotifier _notifier;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly Func<PowerGuardConfig> _config;
    private readonly ILimitStateStore? _store;
    private readonly TimeZoneInfo _tz;
    private readonly object _gate = new();
    private readonly Dictionary<int, SessionState> _state = new();
    private readonly Dictionary<DailyUsageKey, DailyUsage> _daily;
    private DateTimeOffset? _lastTick;
    private readonly Triggers.PauseState? _pause;

    public SessionLimitTracker(ISessionManager sessions, IIdleMonitor idle, INotifier notifier, IAuditLog audit,
        IClock clock, Func<PowerGuardConfig> config, ILimitStateStore? store = null, TimeZoneInfo? timeZone = null,
        Triggers.PauseState? pause = null)
    {
        _pause = pause;
        _sessions = sessions;
        _idle = idle;
        _notifier = notifier;
        _audit = audit;
        _clock = clock;
        _config = config;
        _store = store;
        _tz = timeZone ?? TimeZoneInfo.Local;
        _daily = store?.Load() ?? new();
    }

    public event Action<LimitWarning>? Warning;

    private sealed class SessionState
    {
        public required int SessionId { get; init; }
        public string? UserSid { get; set; }
        public string? UserName { get; set; }
        public TimeSpan LoggedIn { get; set; }
        public TimeSpan Active { get; set; }
        public TimeSpan Extra { get; set; }
        public bool Locked { get; set; }
        public bool Cancelled { get; set; }
        public bool LoggedOff { get; set; }
        public HashSet<int> Warned { get; } = new();
    }

    public void OnSessionChange(SessionChangeKind kind, int sessionId)
    {
        lock (_gate)
        {
            if (!_state.TryGetValue(sessionId, out var s)) return;
            switch (kind)
            {
                case SessionChangeKind.SessionLock: s.Locked = true; break;
                case SessionChangeKind.SessionUnlock: s.Locked = false; break;
                case SessionChangeKind.SessionLogoff: _state.Remove(sessionId); break;
            }
        }
    }

    public async Task TickAsync(CancellationToken ct = default)
    {
        var cfg = _config();
        var now = _clock.UtcNow;
        var sessions = (await _sessions.GetSessionsAsync(ct).ConfigureAwait(false))
            .Where(s => s.SessionId != 0 && !string.IsNullOrEmpty(s.UserName))
            .ToList();

        var toLogoff = new List<(SessionState S, string Reason)>();
        var toWarn = new List<(SessionState S, double Remaining, string Reason)>();

        lock (_gate)
        {
            var gap = _lastTick is { } last ? now - last : (TimeSpan?)null;
            bool counting = gap is { } g && g > TimeSpan.Zero && g <= MaxCountableGap;

            foreach (var info in sessions)
            {
                if (!_state.TryGetValue(info.SessionId, out var s))
                {
                    s = new SessionState { SessionId = info.SessionId };
                    // Picked up mid-session (service start): credit time since logon, same day only.
                    if (info.LogonTimeUtc is { } logon && logon <= now && LocalDay(logon) == LocalDay(now))
                        s.LoggedIn = now - logon;
                    _state[info.SessionId] = s;
                }
                s.UserSid = info.UserSid;
                s.UserName = info.UserName;

                if (counting && !s.LoggedOff)
                {
                    var idle = _idle.GetIdleTime(info.SessionId);
                    bool active = !s.Locked && info.State == "Active"
                                  && (idle is null || idle < TimeSpan.FromMinutes(cfg.UsageLogging.IdleThresholdMinutes));
                    s.LoggedIn += gap!.Value;
                    if (active) s.Active += gap.Value;
                    if (s.UserSid is not null) AddDaily(s.UserSid, now - gap.Value, now, active);
                }

                // Paused: keep counting, but don't warn or sign anyone out.
                if (_pause?.IsPaused == true) continue;
                var status = Evaluate(s, cfg, now);
                if (status.RemainingMinutes is not { } remaining || status.Exempt || s.Cancelled || s.LoggedOff) continue;

                if (remaining <= 0)
                {
                    s.LoggedOff = true;
                    toLogoff.Add((s, status.Reason!));
                    continue;
                }
                foreach (var w in cfg.WarningMinutes.OrderByDescending(x => x))
                {
                    if (remaining <= w && s.Warned.Add(w))
                    {
                        // One message for all thresholds crossed at once.
                        s.Warned.UnionWith(cfg.WarningMinutes.Where(x => x >= remaining));
                        toWarn.Add((s, remaining, status.Reason!));
                        break;
                    }
                }
            }

            foreach (var gone in _state.Keys.Except(sessions.Select(x => x.SessionId)).ToList())
                _state.Remove(gone);

            PruneDaily(now);
            _lastTick = now;
            _store?.Save(_daily);
        }

        foreach (var (s, remaining, reason) in toWarn)
        {
            var minutes = Math.Max(1, (int)Math.Ceiling(remaining));
            await _notifier.NotifyAsync(s.SessionId, "PowerGuard",
                $"You will be signed out in {minutes} minute{(minutes == 1 ? "" : "s")} ({reason}). Save your work.", ct)
                .ConfigureAwait(false);
            Warning?.Invoke(new LimitWarning(s.SessionId, s.UserName, remaining, reason));
        }

        foreach (var (s, reason) in toLogoff)
        {
            _audit.Write(new AuditEntry(now, "LimitLogoff",
                $"Signing out {s.UserName} (session {s.SessionId}): {reason} used up.", AuditSeverity.Warning, s.UserSid));
            try
            {
                await _sessions.LogoffAsync(s.SessionId, wait: false, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lock (_gate) s.LoggedOff = false; // retry next tick
                _audit.Write(new AuditEntry(now, "ActionFailed", $"Logoff of session {s.SessionId} failed: {ex.Message}",
                    AuditSeverity.Error, s.UserSid));
            }
        }
    }

    /// <summary>Gives a session more time. Returns the new estimated logoff time, or null if no limit applies.</summary>
    public DateTimeOffset? Extend(int sessionId, TimeSpan by, string? bySid)
    {
        lock (_gate)
        {
            if (!_state.TryGetValue(sessionId, out var s)) return null;
            var cfg = _config();
            var before = Evaluate(s, cfg, _clock.UtcNow);
            if (before.RemainingMinutes is null) return null;
            s.Extra += by;
            s.LoggedOff = false;
            var after = Evaluate(s, cfg, _clock.UtcNow);
            s.Warned.RemoveWhere(w => w < after.RemainingMinutes);
            _audit.Write(new AuditEntry(_clock.UtcNow, "LimitExtended",
                $"Session {sessionId} ({s.UserName}) given {by.TotalMinutes:0} more minutes.", AuditSeverity.Info, bySid, Command: "action.extend"));
            return _clock.UtcNow + TimeSpan.FromMinutes(after.RemainingMinutes!.Value);
        }
    }

    /// <summary>Stops limit enforcement for this session until it signs out.</summary>
    public bool Cancel(int sessionId, string? bySid)
    {
        lock (_gate)
        {
            if (!_state.TryGetValue(sessionId, out var s)) return false;
            s.Cancelled = true;
            _audit.Write(new AuditEntry(_clock.UtcNow, "LimitCancelled",
                $"Session limit for session {sessionId} ({s.UserName}) cancelled.", AuditSeverity.Info, bySid, Command: "limits.cancel"));
            return true;
        }
    }

    public IReadOnlyList<LimitStatus> GetStatus()
    {
        var cfg = _config();
        lock (_gate) return _state.Values.OrderBy(s => s.SessionId).Select(s => Evaluate(s, cfg, _clock.UtcNow)).ToList();
    }

    private LimitStatus Evaluate(SessionState s, PowerGuardConfig cfg, DateTimeOffset now)
    {
        bool exempt = cfg.ExcludeOwnerFromAutoLogoff && s.UserSid is not null
                      && string.Equals(s.UserSid, cfg.OwnerSid, StringComparison.OrdinalIgnoreCase);
        var basis = cfg.LimitBasis;
        var used = basis == LimitBasis.Active ? s.Active : s.LoggedIn;

        double? sessionLimit = null;
        var perUser = cfg.PerUserLimits.FirstOrDefault(p => string.Equals(p.Sid, s.UserSid, StringComparison.OrdinalIgnoreCase));
        if (perUser is not null) sessionLimit = perUser.Enabled ? perUser.Minutes : null;
        else if (cfg.SessionLimitEnabled) sessionLimit = cfg.DefaultSessionLimitMinutes;

        double? allowance = cfg.DailyAllowances
            .FirstOrDefault(a => string.Equals(a.Sid, s.UserSid, StringComparison.OrdinalIgnoreCase))?.Minutes;
        double? dailyUsed = null;
        if (allowance is not null && s.UserSid is not null)
        {
            _daily.TryGetValue(new DailyUsageKey(s.UserSid, LocalDay(now)), out var d);
            dailyUsed = (basis == LimitBasis.Active ? d?.Active : d?.LoggedIn)?.TotalMinutes ?? 0;
        }

        double extra = s.Extra.TotalMinutes;
        double? remSession = sessionLimit is { } l ? l + extra - used.TotalMinutes : null;
        double? remDaily = allowance is { } a ? a + extra - dailyUsed!.Value : null;

        double? remaining = (remSession, remDaily) switch
        {
            (null, null) => null,
            ({ } x, null) => x,
            (null, { } y) => y,
            ({ } x, { } y) => Math.Min(x, y),
        };
        string? reason = remaining is null ? null
            : remDaily is { } rd && (remSession is null || rd <= remSession) ? "daily allowance" : "session limit";

        return new LimitStatus(s.SessionId, s.UserSid, s.UserName, basis, Math.Round(used.TotalMinutes, 1), sessionLimit,
            dailyUsed is null ? null : Math.Round(dailyUsed.Value, 1), allowance,
            remaining is null ? null : Math.Round(remaining.Value, 1), reason, exempt, s.Cancelled);
    }

    /// <summary>Adds [from, to) to daily usage, splitting at local midnight.</summary>
    private void AddDaily(string sid, DateTimeOffset from, DateTimeOffset to, bool active)
    {
        while (from < to)
        {
            var day = LocalDay(from);
            var nextMidnight = LocalMidnightUtc(day.AddDays(1));
            var end = to < nextMidnight ? to : nextMidnight;
            var key = new DailyUsageKey(sid, day);
            if (!_daily.TryGetValue(key, out var d)) _daily[key] = d = new DailyUsage();
            d.LoggedIn += end - from;
            if (active) d.Active += end - from;
            from = end;
        }
    }

    private void PruneDaily(DateTimeOffset now)
    {
        var keepFrom = LocalDay(now).AddDays(-2);
        foreach (var k in _daily.Keys.Where(k => k.Day < keepFrom).ToList()) _daily.Remove(k);
    }

    public DateOnly LocalDay(DateTimeOffset utc) => DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(utc, _tz).DateTime);

    private DateTimeOffset LocalMidnightUtc(DateOnly day)
    {
        var local = day.ToDateTime(TimeOnly.MinValue);
        // Midnight can be skipped by DST in some zones; move forward to the first valid instant.
        while (_tz.IsInvalidTime(local)) local = local.AddMinutes(30);
        return new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(local, _tz), TimeSpan.Zero);
    }
}
