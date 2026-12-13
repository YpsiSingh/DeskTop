using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using PowerGuard.Core.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace PowerGuard.Service.Security;

/// <summary>
/// Establishes who is on the other end of a pipe using two independent sources:
/// the impersonation (thread) token and the client process's primary token.
/// </summary>
public static class WindowsClientIdentityResolver
{
    public static ClientIdentity Resolve(NamedPipeServerStream pipe)
    {
        string? threadSid = null;
        string? userName = null;
        try
        {
            pipe.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                threadSid = id.User?.Value;
                userName = id.Name;
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Client denied impersonation (SECURITY_ANONYMOUS) - leave threadSid null so the request is rejected.
        }

        int pid = 0;
        string? processSid = null;
        bool elevated = false;
        if (PInvoke.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint clientPid))
        {
            pid = (int)clientPid;
            (processSid, elevated) = QueryProcessToken(clientPid);
        }

        return new ClientIdentity(threadSid, processSid, pid, elevated, userName);
    }

    private static unsafe (string? Sid, bool Elevated) QueryProcessToken(uint pid)
    {
        using SafeFileHandle process = PInvoke.OpenProcess_SafeHandle(
            PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process.IsInvalid) return (null, false);

        if (!PInvoke.OpenProcessToken(process, TOKEN_ACCESS_MASK.TOKEN_QUERY, out SafeFileHandle token))
            return (null, false);

        using (token)
        {
            string? sid;
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                sid = identity.User?.Value;

            TOKEN_ELEVATION elevation = default;
            bool elevated = PInvoke.GetTokenInformation(token, TOKEN_INFORMATION_CLASS.TokenElevation,
                                &elevation, (uint)sizeof(TOKEN_ELEVATION), out _)
                            && elevation.TokenIsElevated != 0;
            return (sid, elevated);
        }
    }
}
