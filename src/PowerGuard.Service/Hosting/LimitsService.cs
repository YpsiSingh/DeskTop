using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Limits;

namespace PowerGuard.Service.Hosting;

/// <summary>Drives session limits, daily allowances and clock-time schedules every 15 seconds.</summary>
public sealed class LimitsService : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);
    private readonly SessionLimitTracker _limits;
    private readonly ScheduleRunner _schedules;
    private readonly ILogger<LimitsService> _log;

    public LimitsService(SessionLimitTracker limits, ScheduleRunner schedules, ISystemEventSource events, EventHub hub,
        ILogger<LimitsService> log)
    {
        _limits = limits;
        _schedules = schedules;
        _log = log;
        events.SessionChanged += limits.OnSessionChange;
        limits.Warning += w => hub.Publish(EventNames.LimitWarning, IpcJson.ToNode(w));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                await _limits.TickAsync(stoppingToken).ConfigureAwait(false);
                await _schedules.TickAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogError(ex, "Limit/schedule evaluation failed");
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }
}
