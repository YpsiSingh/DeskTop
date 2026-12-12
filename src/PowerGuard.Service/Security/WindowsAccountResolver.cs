using System.Security.Principal;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;

namespace PowerGuard.Service.Security;

public sealed class WindowsAccountResolver : IAccountResolver
{
    public bool TryResolveUser(string account, out string sid, out string displayName)
    {
        sid = "";
        displayName = "";
        try
        {
            SecurityIdentifier id = ConfigValidator.IsValidSid(account)
                ? new SecurityIdentifier(account)
                : (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));

            // Only real user accounts (S-1-5-21-* local/domain, S-1-12-1-* Azure AD) can own PowerGuard.
            var value = id.Value;
            if (!value.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
                !value.StartsWith("S-1-12-1-", StringComparison.Ordinal))
                return false;

            sid = value;
            displayName = TryGetName(value) ?? value;
            return true;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or ArgumentException or SystemException)
        {
            return false;
        }
    }

    public string? TryGetName(string sid)
    {
        if (!ConfigValidator.IsValidSid(sid)) return null;
        try
        {
            return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }
}
