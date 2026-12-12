using System.Text.Json.Nodes;
using PowerGuard.Core.Limits;

namespace PowerGuard.Core.Ipc.Handlers;

public sealed class LimitsStatusHandler : IRequestHandler
{
    private readonly SessionLimitTracker _limits;
    public LimitsStatusHandler(SessionLimitTracker limits) => _limits = limits;
    public string Command => Commands.LimitsStatus;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct) =>
        Task.FromResult(IpcJson.ToNode(_limits.GetStatus()));
}

public sealed class LimitsCancelHandler : IRequestHandler
{
    private readonly SessionLimitTracker _limits;
    public LimitsCancelHandler(SessionLimitTracker limits) => _limits = limits;
    public string Command => Commands.LimitsCancel;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var id = context.Request.Args?["sessionId"]?.GetValue<int>()
                 ?? throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.sessionId is required.");
        if (!_limits.Cancel(id, context.Caller.VerifiedSid))
            throw new IpcCommandException(IpcErrorCodes.NotFound, $"Session {id} is not being tracked.");
        return Task.FromResult<JsonNode?>(new JsonObject { ["cancelled"] = true });
    }
}
