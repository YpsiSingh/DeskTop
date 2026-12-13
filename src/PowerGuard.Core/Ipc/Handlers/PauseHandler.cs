using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Models;
using PowerGuard.Core.Triggers;

namespace PowerGuard.Core.Ipc.Handlers;

/// <summary>pause.set: { minutes } (0 resumes). Pauses triggers, schedules and automatic logoffs.</summary>
public sealed class PauseHandler : IRequestHandler
{
    private readonly PauseState _pause;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;

    public PauseHandler(PauseState pause, IAuditLog audit, IClock clock)
    {
        _pause = pause;
        _audit = audit;
        _clock = clock;
    }

    public string Command => Commands.PauseSet;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var minutes = context.Request.Args?["minutes"]?.GetValue<int>() ?? -1;
        if (minutes is < 0 or > 10080)
            throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.minutes must be between 0 and 10080 (7 days).");
        _pause.Pause(TimeSpan.FromMinutes(minutes));
        _audit.Write(new AuditEntry(_clock.UtcNow, minutes == 0 ? "Resumed" : "Paused",
            minutes == 0 ? "Automatic triggers resumed." : $"Automatic triggers paused until {_pause.PausedUntil:u}.",
            AuditSeverity.Info, context.Caller.VerifiedSid, context.Caller.ProcessId, Command));
        return Task.FromResult<JsonNode?>(new JsonObject { ["pausedUntilUtc"] = _pause.PausedUntil });
    }
}
