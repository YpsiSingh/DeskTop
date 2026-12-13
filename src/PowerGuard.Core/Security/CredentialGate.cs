using System.Text.Json.Nodes;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Security;

/// <summary>Checks a Windows password for a user (LogonUser on Windows). Never logs or stores it.</summary>
public interface ICredentialVerifier
{
    /// <summary>True if <paramref name="password"/> is valid for the account and that account's SID equals <paramref name="expectedSid"/>.</summary>
    bool Verify(string account, string password, string expectedSid);
}

/// <summary>
/// When <see cref="PowerGuardConfig.RequireCredentialPrompt"/> is on, "Log off ALL" and ownership changes
/// must carry <c>args.credential = { user?, password }</c> for the calling account. The check is done in the
/// service, so a modified client can't skip it; clients collect the password with CredUI (tray) or a masked
/// prompt (CLI) after receiving <see cref="IpcErrorCodes.CredentialRequired"/>.
/// </summary>
public sealed class CredentialGate
{
    private readonly ConfigStore _config;
    private readonly ICredentialVerifier _verifier;
    private readonly IAccountResolver _accounts;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;

    public CredentialGate(ConfigStore config, ICredentialVerifier verifier, IAccountResolver accounts, IAuditLog audit, IClock clock)
    {
        _config = config;
        _verifier = verifier;
        _accounts = accounts;
        _audit = audit;
        _clock = clock;
    }

    public bool Enabled => _config.Snapshot().RequireCredentialPrompt;

    /// <summary>Throws CredentialRequired / Unauthorized unless the request carries a valid credential (or the gate is off).</summary>
    public void Demand(RequestContext context, string what)
    {
        if (!Enabled) return;
        var sid = context.Caller.VerifiedSid
                  ?? throw new IpcCommandException(IpcErrorCodes.Unauthorized, "Caller identity could not be verified.");
        if (context.Request.Args?["credential"] is not JsonObject cred || cred["password"]?.GetValue<string>() is not { } password)
            throw new IpcCommandException(IpcErrorCodes.CredentialRequired, $"Confirm your Windows password to {what}.");

        // Remove the secret from the request so nothing downstream can log it.
        context.Request.Args!.Remove("credential");
        var account = cred["user"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(account)) account = _accounts.TryGetName(sid) ?? sid;

        bool ok;
        try { ok = _verifier.Verify(account, password, sid); }
        catch (Exception) { ok = false; }
        if (!ok)
        {
            _audit.Write(new AuditEntry(_clock.UtcNow, "CredentialRejected",
                $"Password confirmation failed before: {what}.", AuditSeverity.Warning, sid, context.Caller.ProcessId, context.Request.Command));
            throw new IpcCommandException(IpcErrorCodes.Unauthorized, "The password was not accepted for your account.");
        }
        _audit.Write(new AuditEntry(_clock.UtcNow, "CredentialConfirmed",
            $"Password confirmed before: {what}.", AuditSeverity.Info, sid, context.Caller.ProcessId, context.Request.Command));
    }
}
