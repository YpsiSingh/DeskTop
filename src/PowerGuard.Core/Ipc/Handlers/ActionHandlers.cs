using PowerGuard.Core.Security;
using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Ipc.Handlers;

public sealed class SessionsListHandler : IRequestHandler
{
    private readonly ISessionManager _sessions;
    public SessionsListHandler(ISessionManager sessions) => _sessions = sessions;
    public string Command => Commands.SessionsList;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct) =>
        IpcJson.ToNode(await _sessions.GetSessionsAsync(ct).ConfigureAwait(false));
}

/// <summary>action.schedule: { action, delaySeconds, force, target? { sessionId | userName | userSid | all } }</summary>
public sealed class ActionScheduleHandler : IRequestHandler
{
    private readonly ActionCoordinator _actions;
    private readonly CredentialGate? _gate;

    public ActionScheduleHandler(ActionCoordinator actions, CredentialGate? gate = null)
    {
        _actions = actions;
        _gate = gate;
    }

    public string Command => Commands.ActionSchedule;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var args = context.Request.Args ?? throw Bad("args are required.");
        if (!Enum.TryParse<PowerAction>(args["action"]?.GetValue<string>(), ignoreCase: true, out var action)
            || !Enum.IsDefined(action))
            throw Bad("args.action must be one of: " + string.Join(", ", Enum.GetNames<PowerAction>()) + ".");

        var delay = TimeSpan.FromSeconds(args["delaySeconds"]?.GetValue<int>() ?? 0);
        var force = args["force"]?.GetValue<bool>() ?? false;

        ActionTarget? target = null;
        if (args["target"] is JsonObject t)
        {
            target = new ActionTarget(
                SessionId: t["sessionId"]?.GetValue<int>(),
                UserName: t["userName"]?.GetValue<string>(),
                UserSid: t["userSid"]?.GetValue<string>(),
                All: t["all"]?.GetValue<bool>() ?? false);
        }
        else if (action == PowerAction.Lock)
        {
            // "pg lock" with no target locks the caller's own sessions.
            target = new ActionTarget(UserSid: context.Caller.VerifiedSid);
        }

        if (action == PowerAction.LogoffAll || (action == PowerAction.LogoffUser && target?.All == true))
            _gate?.Demand(context, "log off all users");

        try
        {
            var pending = await _actions.ScheduleAsync(
                new ActionRequest(action, delay, force, target, Source: "Manual", RequestedBySid: context.Caller.VerifiedSid), ct)
                .ConfigureAwait(false);
            return new JsonObject { ["pendingAction"] = IpcJson.ToNode(pending) };
        }
        catch (ActionConflictException ex)
        {
            throw new IpcCommandException(IpcErrorCodes.Conflict, ex.Message);
        }
        catch (ActionTargetException ex)
        {
            throw new IpcCommandException(IpcErrorCodes.NotFound, ex.Message);
        }
    }

    private static IpcCommandException Bad(string m) => new(IpcErrorCodes.BadRequest, m);
}

public sealed class ActionCancelHandler : IRequestHandler
{
    private readonly ActionCoordinator _actions;
    public ActionCancelHandler(ActionCoordinator actions) => _actions = actions;
    public string Command => Commands.ActionCancel;

    public async Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var id = context.Request.Args?["id"]?.GetValue<string>();
        var cancelled = await _actions.CancelAsync(id, context.Caller.VerifiedSid, ct).ConfigureAwait(false);
        if (cancelled is null)
            throw new IpcCommandException(IpcErrorCodes.NotFound, "There is no pending action to cancel.");
        return new JsonObject { ["cancelled"] = IpcJson.ToNode(cancelled) };
    }
}
