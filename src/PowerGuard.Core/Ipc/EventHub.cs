using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Threading.Channels;

namespace PowerGuard.Core.Ipc;

/// <summary>Server-to-client push message on an events.subscribe connection.</summary>
public sealed class IpcEvent
{
    [JsonPropertyName("v")] public int Version { get; set; } = IpcConstants.ProtocolVersion;
    [JsonPropertyName("event")] public string Event { get; set; } = "";
    [JsonPropertyName("data")] public JsonNode? Data { get; set; }
}

public static class EventNames
{
    public const string ActionPending = "action.pending";     // data: PendingAction or null when cleared
    public const string ActionCompleted = "action.completed"; // data: { action, outcome, detail }
    public const string ConfigChanged = "config.changed";
    public const string SessionsChanged = "sessions.changed";
    public const string LimitWarning = "limit.warning";       // Phase 4: { sessionId, userName, remainingMinutes }
}

/// <summary>Fan-out of service events to subscribed pipe clients. Slow subscribers drop oldest events.</summary>
public sealed class EventHub
{
    private readonly object _gate = new();
    private readonly List<Channel<IpcEvent>> _subscribers = new();

    public int SubscriberCount
    {
        get { lock (_gate) return _subscribers.Count; }
    }

    public void Publish(string name, JsonNode? data)
    {
        var evt = new IpcEvent { Event = name, Data = data };
        lock (_gate)
            foreach (var ch in _subscribers)
                ch.Writer.TryWrite(new IpcEvent { Event = evt.Event, Data = evt.Data?.DeepClone() });
    }

    public Subscription Subscribe()
    {
        var ch = Channel.CreateBounded<IpcEvent>(new BoundedChannelOptions(64) { FullMode = BoundedChannelFullMode.DropOldest });
        lock (_gate) _subscribers.Add(ch);
        return new Subscription(this, ch);
    }

    public sealed class Subscription : IDisposable
    {
        private readonly EventHub _hub;
        private readonly Channel<IpcEvent> _channel;

        internal Subscription(EventHub hub, Channel<IpcEvent> channel)
        {
            _hub = hub;
            _channel = channel;
        }

        public ChannelReader<IpcEvent> Reader => _channel.Reader;

        public void Dispose()
        {
            lock (_hub._gate) _hub._subscribers.Remove(_channel);
            _channel.Writer.TryComplete();
        }
    }
}
