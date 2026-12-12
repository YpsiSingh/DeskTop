using PowerGuard.Core.Abstractions;

namespace PowerGuard.Core.Usage;

/// <summary>
/// Turns periodic helper reports ("idle for N ms at time T") into a current idle time per session.
/// A report older than <see cref="StaleAfter"/> means the helper is gone, so idle is unknown.
/// </summary>
public sealed class IdleTracker : IIdleMonitor
{
    public static readonly TimeSpan StaleAfter = TimeSpan.FromSeconds(45);

    private readonly IClock _clock;
    private readonly Dictionary<int, (TimeSpan Idle, DateTimeOffset At)> _reports = new();
    private readonly object _gate = new();

    public IdleTracker(IClock clock) => _clock = clock;

    public void Report(int sessionId, TimeSpan idle)
    {
        lock (_gate) _reports[sessionId] = (idle, _clock.UtcNow);
    }

    public void Forget(int sessionId)
    {
        lock (_gate) _reports.Remove(sessionId);
    }

    public TimeSpan? GetIdleTime(int sessionId)
    {
        lock (_gate)
        {
            if (!_reports.TryGetValue(sessionId, out var r)) return null;
            var age = _clock.UtcNow - r.At;
            if (age > StaleAfter || age < TimeSpan.Zero) return null;
            // Input since the report would have produced a new, smaller report; so idle has grown by age.
            return r.Idle + age;
        }
    }
}
