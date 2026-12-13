using System.ServiceProcess;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;
using PowerGuard.Core.Abstractions;

namespace PowerGuard.Service.Hosting;

/// <summary>
/// Windows service lifetime that also accepts SERVICE_CONTROL_SESSIONCHANGE and POWEREVENT
/// and forwards them to <see cref="SystemEventSource"/>.
/// </summary>
public sealed class PowerGuardServiceLifetime : WindowsServiceLifetime
{
    private readonly SystemEventSource _events;
    private readonly ILogger _log;

    public PowerGuardServiceLifetime(IHostEnvironment environment, IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory, IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor, SystemEventSource events)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        _events = events;
        _log = loggerFactory.CreateLogger<PowerGuardServiceLifetime>();
        CanHandleSessionChangeEvent = true;
        CanHandlePowerEvent = true;
        CanShutdown = true;
    }

    protected override void OnSessionChange(SessionChangeDescription changeDescription)
    {
        Guard(() => _events.RaiseSession((SessionChangeKind)(int)changeDescription.Reason, changeDescription.SessionId));
        base.OnSessionChange(changeDescription);
    }

    protected override bool OnPowerEvent(PowerBroadcastStatus powerStatus)
    {
        PowerEventKind? kind = powerStatus switch
        {
            PowerBroadcastStatus.Suspend => PowerEventKind.Suspend,
            PowerBroadcastStatus.ResumeAutomatic => PowerEventKind.ResumeAutomatic,
            PowerBroadcastStatus.ResumeSuspend => PowerEventKind.ResumeSuspend,
            PowerBroadcastStatus.PowerStatusChange => PowerEventKind.PowerStatusChange,
            _ => null,
        };
        if (kind is { } k) Guard(() => _events.RaisePower(k));
        return base.OnPowerEvent(powerStatus);
    }

    protected override void OnShutdown()
    {
        Guard(_events.RaiseShutdown);
        base.OnShutdown();
    }

    private void Guard(Action a)
    {
        // SCM callbacks must never throw.
        try { a(); }
        catch (Exception ex) { _log.LogError(ex, "System event handler failed"); }
    }
}
