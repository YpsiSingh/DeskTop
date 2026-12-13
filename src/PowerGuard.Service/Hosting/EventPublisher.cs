using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;

namespace PowerGuard.Service.Hosting;

/// <summary>Bridges service components to the IPC event stream used by the tray app.</summary>
public sealed class EventPublisher : IHostedService
{
    private readonly EventHub _hub;

    public EventPublisher(EventHub hub, ActionCoordinator actions, ConfigStore config, ISystemEventSource system)
    {
        _hub = hub;
        actions.PendingChanged += p => _hub.Publish(EventNames.ActionPending, IpcJson.ToNode(p));
        actions.Completed += c => _hub.Publish(EventNames.ActionCompleted, new JsonObject
        {
            ["action"] = IpcJson.ToNode(c.Action),
            ["outcome"] = c.Outcome.ToString(),
            ["detail"] = c.Detail,
        });
        config.Changed += _ => _hub.Publish(EventNames.ConfigChanged, null);
        system.SessionChanged += (kind, id) => _hub.Publish(EventNames.SessionsChanged,
            new JsonObject { ["kind"] = kind.ToString(), ["sessionId"] = id });
    }

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
