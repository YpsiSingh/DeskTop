using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using PowerGuard.Core.Security;

namespace PowerGuard.Service.Security;

public static class PipeSecurityFactory
{
    /// <summary>
    /// DACL for \\.\pipe\PowerGuard: SYSTEM full control, owner read/write, NETWORK denied.
    /// Inheritance is irrelevant for pipes but protection is set so no default ACEs are added.
    /// When no owner is configured only SYSTEM can connect.
    /// </summary>
    public static PipeSecurity Create(string? ownerSid)
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        var system = new SecurityIdentifier(WellKnownSids.LocalSystem);
        // No explicit owner: Windows refuses (ERROR_INVALID_OWNER) an owner the creating token
        // does not hold, so the creator's default owner is used (SYSTEM when run by the service).

        // Deny ACEs are evaluated first: block every remote (SMB) client outright.
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSids.Network),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));

        if (!string.IsNullOrEmpty(ownerSid))
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(ownerSid),
                PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));

        return security;
    }
}
