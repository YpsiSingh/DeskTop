using System.Text.Json.Nodes;
using PowerGuard.Core.Actions;

namespace PowerGuard.Core.Ipc.Handlers;

/// <summary>
/// events.subscribe: authorizes the caller and acknowledges. The transport then keeps the
/// connection open and streams <see cref="IpcEvent"/> frames from the <see cref="EventHub"/>.
/// </summary>
public sealed class EventsSubscribeHandler : IRequestHandler
{
    public string Command => Commands.EventsSubscribe;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct) =>
        Task.FromResult<JsonNode?>(new JsonObject { ["subscribed"] = true });
}

/// <summary>action.extend: { minutes } pushes the pending countdown back (owner only).</summary>
public sealed class ActionExtendHandler : IRequestHandler
{
    private readonly ActionCoordinator _actions;
    private readonly Func<int, int, string?, CancellationToken, Task<DateTimeOffset?>>? _sessionLimitExtend;

    /// <param name="sessionLimitExtend">Phase 4 hook: extends a session limit when args.sessionId is given.</param>
    public ActionExtendHandler(ActionCoordinator actions,
        Func<int, int, string?, CancellationToken, Task<DateTimeOffset?>>? sessionLimitExtend = null)
    {
        _actions = actions;
        _sessionLimitExtend = sessionLimitExtend;
    }

    public string Command => Commands.ActionExtend;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var minutes = context.Request.Args?["minutes"]?.GetValue<int>() ?? 0;
        if (minutes is < 1 or > 1440)
            throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.minutes must be between 1 and 1440.");

        var sessionId = context.Request.Args?["sessionId"]?.GetValue<int>();
        if (sessionId is not null)
        {
            var deadline = _sessionLimitExtend is null ? null
                : await _sessionLimitExtend(sessionId.Value, minutes, context.Caller.VerifiedSid, ct).ConfigureAwait(false);
            return deadline is null
                ? throw new IpcCommandException(IpcErrorCodes.NotFound, $"Session {sessionId} has no running limit.")
                : new JsonObject { ["newDeadlineUtc"] = deadline };
        }

        var pending = _actions.Extend(TimeSpan.FromMinutes(minutes), context.Caller.VerifiedSid)
                      ?? throw new IpcCommandException(IpcErrorCodes.NotFound, "There is no pending action to extend.");
        return new JsonObject { ["newDeadlineUtc"] = pending.DeadlineUtc, ["pendingAction"] = IpcJson.ToNode(pending) };
    }
}
