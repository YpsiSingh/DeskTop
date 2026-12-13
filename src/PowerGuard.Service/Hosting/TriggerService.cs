using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Triggers;

namespace PowerGuard.Service.Hosting;

/// <summary>Evaluates the trigger engine every 5 seconds and reloads it when the config changes.</summary>
public sealed class TriggerService : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);
    private readonly TriggerEngine _engine;
    private readonly ILogger<TriggerService> _log;

    public TriggerService(TriggerEngine engine, ConfigStore config, ISystemEventSource events, ILogger<TriggerService> log)
    {
        _engine = engine;
        _log = log;
        config.Changed += engine.Reload;
        events.SessionChanged += engine.OnSessionChange;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            try { await _engine.EvaluateAsync(stoppingToken).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogError(ex, "Trigger evaluation failed"); }
        }
    }
}
