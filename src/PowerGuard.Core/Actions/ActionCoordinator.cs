using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Actions;

/// <summary>Waits for a span of time. Tests substitute one that advances a fake clock.</summary>
public delegate Task DelayFunc(TimeSpan delay, CancellationToken ct);

/// <summary>
/// Owns the single pending action. Countdowns are wall-clock deadlines: the wait loop wakes at
/// least every <see cref="MaxSleep"/> and recomputes the remaining time, so a countdown that
/// spans sleep/hibernate fires (or is skipped) correctly after resume instead of drifting.
/// </summary>
public sealed class ActionCoordinator : IDisposable
{
    public static readonly TimeSpan MaxSleep = TimeSpan.FromSeconds(15);

    private readonly ISessionManager _sessions;
    private readonly IPowerManager _power;
    private readonly INotifier _notifier;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly Func<PowerGuardConfig> _config;
    private readonly DelayFunc _delay;
    private readonly object _gate = new();

    private PendingAction? _pending;
    private CancellationTokenSource? _pendingCts;
    private Task _runner = Task.CompletedTask;

    public ActionCoordinator(ISessionManager sessions, IPowerManager power, INotifier notifier, IAuditLog audit,
        IClock clock, Func<PowerGuardConfig> config, DelayFunc? delay = null)
    {
        _sessions = sessions;
        _power = power;
        _notifier = notifier;
        _audit = audit;
        _clock = clock;
        _config = config;
        _delay = delay ?? ((d, ct) => Task.Delay(d, ct));
    }

    /// <summary>Raised when an action is scheduled (non-null) or cleared (null).</summary>
    public event Action<PendingAction?>? PendingChanged;

    /// <summary>Raised when an action finishes, is cancelled or fails.</summary>
    public event Action<ActionCompleted>? Completed;

    public PendingAction? Pending
    {
        get { lock (_gate) return _pending; }
    }

    /// <summary>The task running the current countdown (for tests and orderly shutdown).</summary>
    public Task Runner
    {
        get { lock (_gate) return _runner; }
    }

    public async Task<PendingAction> ScheduleAsync(ActionRequest request, CancellationToken ct = default)
    {
        if (request.Delay < TimeSpan.Zero || request.Delay > TimeSpan.FromDays(7))
            throw new ActionTargetException("Delay must be between 0 and 7 days.");

        // Resolve now so a bad target fails the request instead of failing silently at the deadline.
        await ResolveSessionsAsync(request.Action, request.Target, ct).ConfigureAwait(false);

        var now = _clock.UtcNow;
        PendingAction pending;
        CancellationTokenSource cts;
        lock (_gate)
        {
            if (_pending is not null) throw new ActionConflictException(_pending);
            pending = new PendingAction(Guid.NewGuid().ToString("N"), request.Action, request.Target, request.Force,
                now, now + request.Delay, request.Source, request.RequestedBySid, request.Silent);
            _pending = pending;
            _extendClosed = false;
            _pendingCts = cts = new CancellationTokenSource();
            _runner = Task.Run(() => RunAsync(pending, cts.Token), CancellationToken.None);
        }

        _audit.Write(new AuditEntry(now, "ActionScheduled",
            $"{pending.Action} for {pending.Target?.ToString() ?? "machine"} at {pending.DeadlineUtc:u} " +
            $"({(pending.Force ? "force" : "graceful")}, source {pending.Source}).",
            AuditSeverity.Info, pending.RequestedBySid, Command: "action.schedule"));
        PendingChanged?.Invoke(pending);
        return pending;
    }

    /// <summary>Cancels the pending action (optionally only if its id matches). Returns what was cancelled.</summary>
    public async Task<PendingAction?> CancelAsync(string? id, string? bySid, CancellationToken ct = default)
    {
        PendingAction? cancelled;
        lock (_gate)
        {
            if (_pending is null || (id is not null && _pending.Id != id)) return null;
            cancelled = _pending;
            _pendingCts?.Cancel();
            _pending = null;
        }

        // A shutdown already handed to Windows is in its grace period: abort it too.
        if (cancelled.Action is PowerAction.Shutdown or PowerAction.Restart)
            await _power.AbortShutdownAsync(ct).ConfigureAwait(false);

        _audit.Write(new AuditEntry(_clock.UtcNow, "ActionCancelled",
            $"{cancelled.Action} for {cancelled.Target?.ToString() ?? "machine"} cancelled.",
            AuditSeverity.Info, bySid, Command: "action.cancel"));
        if (!cancelled.Silent)
            await NotifyAsync(cancelled, "PowerGuard", $"The scheduled {Describe(cancelled.Action)} was cancelled.", ct)
                .ConfigureAwait(false);
        PendingChanged?.Invoke(null);
        Completed?.Invoke(new ActionCompleted(cancelled, ActionOutcome.Cancelled, null));
        return cancelled;
    }

    /// <summary>Pushes the pending deadline back. Returns the updated action, or null if nothing is pending.</summary>
    public PendingAction? Extend(TimeSpan by, string? bySid)
    {
        PendingAction updated;
        lock (_gate)
        {
            if (_pending is null || _extendClosed) return null;
            updated = _pending with { DeadlineUtc = _pending.DeadlineUtc + by };
            _pending = updated;
            _warningsReset = true;
        }
        _audit.Write(new AuditEntry(_clock.UtcNow, "ActionExtended",
            $"{updated.Action} postponed by {by.TotalMinutes:0} min to {updated.DeadlineUtc:u}.",
            AuditSeverity.Info, bySid, Command: "action.extend"));
        PendingChanged?.Invoke(updated);
        return updated;
    }

    private bool _warningsReset;
    private bool _extendClosed;

    private List<TimeSpan> WarningThresholds(PowerGuardConfig cfg, TimeSpan remaining) =>
        cfg.WarningMinutes
            .Select(m => TimeSpan.FromMinutes(m))
            .Where(w => w < remaining)
            .OrderByDescending(w => w)
            .ToList();

    private async Task RunAsync(PendingAction pending, CancellationToken ct)
    {
        try
        {
            var cfg = _config();
            var warnings = WarningThresholds(cfg, pending.DeadlineUtc - pending.CreatedUtc);

            if (!pending.Silent && pending.DeadlineUtc > pending.CreatedUtc)
                await NotifyAsync(pending, "PowerGuard", Message(pending, pending.DeadlineUtc - _clock.UtcNow), ct)
                    .ConfigureAwait(false);

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                lock (_gate)
                {
                    // Pick up extensions (same Id, later deadline).
                    if (_pending is not null && _pending.Id == pending.Id) pending = _pending;
                }
                var remaining = pending.DeadlineUtc - _clock.UtcNow;
                if (remaining <= TimeSpan.Zero)
                {
                    lock (_gate)
                    {
                        // Claim the deadline atomically so a concurrent Extend can't be lost.
                        if (_pending is not null && _pending.Id == pending.Id && _pending.DeadlineUtc > _clock.UtcNow) continue;
                        _extendClosed = true;
                    }
                    break;
                }
                lock (_gate)
                {
                    if (_warningsReset)
                    {
                        _warningsReset = false;
                        warnings = WarningThresholds(cfg, remaining);
                    }
                }

                // Fire every warning threshold we have reached (several at once after a resume).
                var due = warnings.Where(w => remaining <= w).ToList();
                if (due.Count > 0)
                {
                    warnings.RemoveAll(due.Contains);
                    if (!pending.Silent)
                        await NotifyAsync(pending, "PowerGuard", Message(pending, remaining), ct).ConfigureAwait(false);
                }

                var nextWarning = warnings.Count > 0 ? remaining - warnings[0] : remaining;
                var sleep = Min(Min(remaining, nextWarning <= TimeSpan.Zero ? remaining : nextWarning), MaxSleep);
                await _delay(sleep, ct).ConfigureAwait(false);
            }

            lock (_gate)
            {
                if (_pending is null || _pending.Id != pending.Id) return; // cancelled
            }

            await ExecuteAsync(pending, cfg, ct).ConfigureAwait(false);
            Finish(pending, ActionOutcome.Executed, null);
        }
        catch (OperationCanceledException)
        {
            // CancelAsync reports the outcome.
        }
        catch (Exception ex)
        {
            _audit.Write(new AuditEntry(_clock.UtcNow, "ActionFailed", $"{pending.Action} failed: {ex.Message}",
                AuditSeverity.Error, pending.RequestedBySid));
            Finish(pending, ActionOutcome.Failed, ex.Message);
        }
    }

    private void Finish(PendingAction pending, ActionOutcome outcome, string? detail)
    {
        lock (_gate)
        {
            if (_pending is null || _pending.Id != pending.Id) return;
            pending = _pending;
            _pending = null;
        }
        if (outcome == ActionOutcome.Executed)
            _audit.Write(new AuditEntry(_clock.UtcNow, "ActionExecuted",
                $"{pending.Action} for {pending.Target?.ToString() ?? "machine"} executed (source {pending.Source}).",
                AuditSeverity.Warning, pending.RequestedBySid));
        PendingChanged?.Invoke(null);
        Completed?.Invoke(new ActionCompleted(pending, outcome, detail));
    }

    private async Task ExecuteAsync(PendingAction p, PowerGuardConfig cfg, CancellationToken ct)
    {
        var grace = TimeSpan.FromSeconds(cfg.GracePeriodSeconds);
        var reason = $"PowerGuard: {p.Action} ({p.Source})";
        switch (p.Action)
        {
            case PowerAction.Shutdown:
            case PowerAction.Restart:
                await _power.ShutdownAsync(p.Action == PowerAction.Restart, p.Force, grace, reason, ct).ConfigureAwait(false);
                break;

            case PowerAction.Sleep:
            case PowerAction.Hibernate:
                await _power.SuspendAsync(p.Action == PowerAction.Hibernate, ct).ConfigureAwait(false);
                break;

            case PowerAction.Lock:
                foreach (var s in await ResolveSessionsAsync(p.Action, p.Target, ct).ConfigureAwait(false))
                    await _power.LockSessionAsync(s.SessionId, ct).ConfigureAwait(false);
                break;

            case PowerAction.LogoffUser:
            case PowerAction.LogoffAll:
                var targets = await ResolveSessionsAsync(p.Action, p.Target, ct).ConfigureAwait(false);
                if (!p.Force && grace > TimeSpan.Zero)
                {
                    // Graceful: last chance to save, then log off.
                    foreach (var s in targets)
                        await _notifier.NotifyAsync(s.SessionId, "PowerGuard",
                            $"You will be signed out in {Format(grace)}. Save your work now.", ct).ConfigureAwait(false);
                    await _delay(grace, ct).ConfigureAwait(false);
                    lock (_gate)
                    {
                        if (_pending is null || _pending.Id != p.Id) throw new OperationCanceledException();
                    }
                }
                foreach (var s in targets)
                    await _sessions.LogoffAsync(s.SessionId, wait: false, ct).ConfigureAwait(false);
                break;

            default:
                throw new ActionTargetException($"Unsupported action {p.Action}.");
        }
    }

    /// <summary>Sessions an action touches: user sessions only (never session 0).</summary>
    public async Task<IReadOnlyList<SessionInfo>> ResolveSessionsAsync(PowerAction action, ActionTarget? target, CancellationToken ct)
    {
        if (action is not (PowerAction.LogoffUser or PowerAction.LogoffAll or PowerAction.Lock))
            return Array.Empty<SessionInfo>();

        var userSessions = (await _sessions.GetSessionsAsync(ct).ConfigureAwait(false))
            .Where(s => s.SessionId != 0 && !string.IsNullOrEmpty(s.UserName))
            .ToList();

        if (action == PowerAction.LogoffAll || target?.All == true)
            return userSessions;

        if (target is null)
            throw new ActionTargetException($"{action} needs a target session or user.");

        List<SessionInfo> matches;
        if (target.SessionId is { } id)
            matches = userSessions.Where(s => s.SessionId == id).ToList();
        else if (!string.IsNullOrEmpty(target.UserSid))
            matches = userSessions.Where(s => string.Equals(s.UserSid, target.UserSid, StringComparison.OrdinalIgnoreCase)).ToList();
        else if (!string.IsNullOrEmpty(target.UserName))
            matches = userSessions.Where(s => NameMatches(s, target.UserName)).ToList();
        else
            throw new ActionTargetException("Target needs a session id, user name or SID.");

        if (matches.Count == 0)
            throw new ActionTargetException($"No signed-in session matches {target}.");
        return matches;
    }

    private static bool NameMatches(SessionInfo s, string name)
    {
        var full = string.IsNullOrEmpty(s.Domain) ? s.UserName : $"{s.Domain}\\{s.UserName}";
        return string.Equals(name, s.UserName, StringComparison.OrdinalIgnoreCase)
               || string.Equals(name, full, StringComparison.OrdinalIgnoreCase);
    }

    private async Task NotifyAsync(PendingAction p, string title, string message, CancellationToken ct)
    {
        IEnumerable<int> sessions;
        try
        {
            sessions = p.Action is PowerAction.LogoffUser or PowerAction.Lock
                ? (await ResolveSessionsAsync(p.Action, p.Target, ct).ConfigureAwait(false)).Select(s => s.SessionId)
                : (await _sessions.GetSessionsAsync(ct).ConfigureAwait(false))
                    .Where(s => s.SessionId != 0 && !string.IsNullOrEmpty(s.UserName)).Select(s => s.SessionId);
        }
        catch (ActionTargetException)
        {
            return; // user already gone
        }
        foreach (var id in sessions)
            await _notifier.NotifyAsync(id, title, message, ct).ConfigureAwait(false);
    }

    private static string Message(PendingAction p, TimeSpan remaining) =>
        $"This computer will {Describe(p.Action)} in {Format(remaining)}." +
        (p.Action is PowerAction.Lock or PowerAction.Sleep or PowerAction.Hibernate ? "" : " Save your work.");

    private static string Describe(PowerAction a) => a switch
    {
        PowerAction.Shutdown => "shut down",
        PowerAction.Restart => "restart",
        PowerAction.Sleep => "go to sleep",
        PowerAction.Hibernate => "hibernate",
        PowerAction.Lock => "lock",
        PowerAction.LogoffUser => "sign you out",
        _ => "sign everyone out",
    };

    internal static string Format(TimeSpan t)
    {
        t = TimeSpan.FromSeconds(Math.Max(0, Math.Round(t.TotalSeconds)));
        if (t.TotalMinutes >= 1.5) return $"{Math.Round(t.TotalMinutes)} minutes";
        if (t.TotalSeconds >= 60) return "1 minute";
        return $"{(int)t.TotalSeconds} seconds";
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;

    public void Dispose()
    {
        lock (_gate) _pendingCts?.Cancel();
    }
}
