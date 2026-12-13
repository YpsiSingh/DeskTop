using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using PowerGuard.Core.Security;

namespace PowerGuard.Service.Security;

/// <summary>
/// Validates a password with LogonUserW (network logon: no profile load, no interactive session) and checks
/// that the account it logged on is the expected SID. Failed attempts count toward the normal lockout policy.
/// </summary>
public sealed partial class WindowsCredentialVerifier : ICredentialVerifier
{
    private const int LOGON32_LOGON_NETWORK = 3;
    private const int LOGON32_PROVIDER_DEFAULT = 0;

    public bool Verify(string account, string password, string expectedSid)
    {
        string? domain = null, user = account;
        var slash = account.IndexOf('\\');
        if (slash > 0)
        {
            domain = account[..slash];
            user = account[(slash + 1)..];
        }
        else if (!account.Contains('@'))
        {
            domain = ".";
        }

        if (!LogonUserW(user, domain, password, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, out var token))
            return false;
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            return string.Equals(identity.User?.Value, expectedSid, StringComparison.OrdinalIgnoreCase);
        }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "LogonUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LogonUserW(string? user, string? domain, string password, int logonType, int provider,
        out SafeAccessTokenHandle token);
}
