using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;

namespace PowerGuard.Core.Ipc;

public sealed record RequestContext(ClientIdentity Caller, IpcRequest Request);

/// <summary>Handles one IPC command.</summary>
public interface IRequestHandler
{
    string Command { get; }
    Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct);
}

/// <summary>Thrown by handlers to return a specific error code to the client.</summary>
public sealed class IpcCommandException : Exception
{
    public IpcCommandException(string code, string message, List<string>? details = null) : base(message)
    {
        Code = code;
        Details = details;
    }

    public string Code { get; }
    public List<string>? Details { get; }
}

/// <summary>
/// Transport-independent request pipeline: version check, owner authorization (with audit of
/// rejections), and dispatch to the registered handler.
/// </summary>
public sealed class RequestDispatcher
{
    public const string NotOwnerMessage = "PowerGuard is managed by another user.";

    private readonly Dictionary<string, IRequestHandler> _handlers;
    private readonly Func<string?> _ownerSid;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;

    public RequestDispatcher(IEnumerable<IRequestHandler> handlers, Func<string?> ownerSid, IAuditLog audit, IClock? clock = null)
    {
        _handlers = handlers.ToDictionary(h => h.Command, StringComparer.Ordinal);
        _ownerSid = ownerSid;
        _audit = audit;
        _clock = clock ?? SystemClock.Instance;
    }

    public IReadOnlyCollection<string> Commands => _handlers.Keys;

    public async Task<IpcResponse> DispatchAsync(ClientIdentity caller, IpcRequest? request, CancellationToken ct)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.Command))
            return IpcResponse.Failure(request?.Id ?? "", IpcErrorCodes.BadRequest, "Request has no command.");

        if (request.Version != IpcConstants.ProtocolVersion)
            return IpcResponse.Failure(request.Id, IpcErrorCodes.UnsupportedVersion,
                $"Protocol version {request.Version} is not supported; expected {IpcConstants.ProtocolVersion}.");

        var outcome = OwnerAuthorizer.Authorize(caller, _ownerSid(), request.Command);
        switch (outcome)
        {
            case AuthorizationOutcome.NotOwner:
            case AuthorizationOutcome.NoOwnerConfigured:
                _audit.Write(new AuditEntry(_clock.UtcNow, "AccessDenied",
                    outcome == AuthorizationOutcome.NoOwnerConfigured
                        ? $"Rejected '{request.Command}': no owner is configured."
                        : $"Rejected '{request.Command}' from non-owner {caller.UserName ?? "?"} " +
                          $"(thread SID {caller.ThreadTokenSid ?? "-"}, process SID {caller.ProcessTokenSid ?? "-"}).",
                    AuditSeverity.Warning, caller.ThreadTokenSid ?? caller.ProcessTokenSid, caller.ProcessId, request.Command));
                return IpcResponse.Failure(request.Id, IpcErrorCodes.Unauthorized, NotOwnerMessage);

            case AuthorizationOutcome.ElevationRequired:
                _audit.Write(new AuditEntry(_clock.UtcNow, "AccessDenied",
                    $"Rejected '{request.Command}': caller is not elevated.",
                    AuditSeverity.Warning, caller.VerifiedSid, caller.ProcessId, request.Command));
                return IpcResponse.Failure(request.Id, IpcErrorCodes.ElevationRequired,
                    "Run this command from an elevated (Administrator) prompt.");
        }

        if (!_handlers.TryGetValue(request.Command, out var handler))
            return IpcResponse.Failure(request.Id, IpcErrorCodes.UnknownCommand, $"Unknown command '{request.Command}'.");

        try
        {
            var result = await handler.HandleAsync(new RequestContext(caller, request), ct).ConfigureAwait(false);
            return IpcResponse.Success(request.Id, result);
        }
        catch (IpcCommandException ex)
        {
            return IpcResponse.Failure(request.Id, ex.Code, ex.Message, ex.Details);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _audit.Write(new AuditEntry(_clock.UtcNow, "Error", $"'{request.Command}' failed: {ex.Message}",
                AuditSeverity.Error, caller.VerifiedSid, caller.ProcessId, request.Command));
            return IpcResponse.Failure(request.Id, IpcErrorCodes.Internal, "The service could not complete the request.");
        }
    }
}
