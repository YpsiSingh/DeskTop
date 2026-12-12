using PowerGuard.Core.Security;
using System.Reflection;
using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Ipc.Handlers;

public sealed class PingHandler : IRequestHandler
{
    private readonly IClock _clock;
    public PingHandler(IClock clock) => _clock = clock;
    public string Command => Commands.Ping;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct) =>
        Task.FromResult<JsonNode?>(new JsonObject
        {
            ["serverTimeUtc"] = _clock.UtcNow,
            ["version"] = ServiceInfo.Version,
        });
}

public static class ServiceInfo
{
    public static string Version { get; } =
        typeof(ServiceInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?.Split('+')[0] ?? "0.0.0";
}

public sealed class StatusHandler : IRequestHandler
{
    private readonly ConfigStore _config;
    private readonly IAccountResolver _accounts;
    private readonly IClock _clock;
    private readonly DateTimeOffset _startedUtc;
    private readonly Func<Actions.PendingAction?> _pending;
    private readonly Triggers.PauseState? _pause;

    public StatusHandler(ConfigStore config, IAccountResolver accounts, IClock clock, Func<Actions.PendingAction?>? pending = null,
        Triggers.PauseState? pause = null)
    {
        _pause = pause;
        _pending = pending ?? (() => null);
        _config = config;
        _accounts = accounts;
        _clock = clock;
        _startedUtc = clock.UtcNow;
    }

    public string Command => Commands.Status;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var owner = _config.OwnerSid;
        return Task.FromResult<JsonNode?>(new JsonObject
        {
            ["version"] = ServiceInfo.Version,
            ["ownerSid"] = owner,
            ["ownerName"] = _accounts.TryGetName(owner),
            ["caller"] = context.Caller.UserName,
            ["callerSid"] = context.Caller.VerifiedSid,
            ["callerIsElevated"] = context.Caller.IsElevated,
            ["serverTimeUtc"] = _clock.UtcNow,
            ["uptimeSeconds"] = (long)(_clock.UtcNow - _startedUtc).TotalSeconds,
            ["paused"] = _pause?.IsPaused ?? false,
            ["pausedUntilUtc"] = _pause?.PausedUntil,
            ["pendingAction"] = IpcJson.ToNode(_pending()),
        });
    }
}

public sealed class ConfigGetHandler : IRequestHandler
{
    private readonly ConfigStore _config;
    public ConfigGetHandler(ConfigStore config) => _config = config;
    public string Command => Commands.ConfigGet;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct) =>
        Task.FromResult(JsonNode.Parse(ConfigSerializer.Serialize(_config.Snapshot())));
}

public sealed class ConfigSetHandler : IRequestHandler
{
    private readonly ConfigStore _config;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;

    public ConfigSetHandler(ConfigStore config, IAuditLog audit, IClock clock)
    {
        _config = config;
        _audit = audit;
        _clock = clock;
    }

    public string Command => Commands.ConfigSet;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        if (context.Request.Args?["config"] is not JsonObject raw)
            throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.config must be an object.");

        PowerGuardConfig next;
        try
        {
            next = ConfigSerializer.Deserialize(raw.ToJsonString());
        }
        catch (ConfigException ex)
        {
            throw new IpcCommandException(IpcErrorCodes.ValidationFailed, ex.Message);
        }

        var currentOwner = _config.OwnerSid;
        if (string.IsNullOrEmpty(next.OwnerSid)) next.OwnerSid = currentOwner;
        if (!string.Equals(next.OwnerSid, currentOwner, StringComparison.OrdinalIgnoreCase))
            throw new IpcCommandException(IpcErrorCodes.ValidationFailed,
                "ownerSid can't be changed with config.set; use 'pg set-owner' from an elevated prompt.");

        var errors = _config.TryApply(next);
        if (errors.Count > 0)
            throw new IpcCommandException(IpcErrorCodes.ValidationFailed, "The configuration is not valid.", errors.ToList());

        _audit.Write(new AuditEntry(_clock.UtcNow, "ConfigChanged", "Configuration updated.",
            AuditSeverity.Info, context.Caller.VerifiedSid, context.Caller.ProcessId, Command));
        return Task.FromResult<JsonNode?>(new JsonObject { ["applied"] = true });
    }
}

public sealed class OwnerSetHandler : IRequestHandler
{
    private readonly ConfigStore _config;
    private readonly IAccountResolver _accounts;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;

    private readonly CredentialGate? _gate;

    public OwnerSetHandler(ConfigStore config, IAccountResolver accounts, IAuditLog audit, IClock clock, CredentialGate? gate = null)
    {
        _gate = gate;
        _config = config;
        _accounts = accounts;
        _audit = audit;
        _clock = clock;
    }

    public string Command => Commands.OwnerSet;

    public Task<JsonNode?> HandleAsync(RequestContext context, CancellationToken ct)
    {
        var account = context.Request.Args?["account"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(account))
            throw new IpcCommandException(IpcErrorCodes.BadRequest, "args.account is required (DOMAIN\\user or SID).");

        if (!_accounts.TryResolveUser(account, out var sid, out var name))
            throw new IpcCommandException(IpcErrorCodes.NotFound, $"'{account}' is not a known user account.");
        _gate?.Demand(context, $"transfer ownership to {name}");

        var previous = _config.OwnerSid;
        var next = _config.Snapshot();
        next.OwnerSid = sid;
        var errors = _config.TryApply(next);
        if (errors.Count > 0)
            throw new IpcCommandException(IpcErrorCodes.ValidationFailed, "Ownership change failed.", errors.ToList());

        _audit.Write(new AuditEntry(_clock.UtcNow, "OwnerChanged",
            $"Ownership transferred from {previous} to {sid} ({name}).",
            AuditSeverity.Warning, context.Caller.VerifiedSid, context.Caller.ProcessId, Command));

        return Task.FromResult<JsonNode?>(new JsonObject { ["ownerSid"] = sid, ["ownerName"] = name });
    }
}
