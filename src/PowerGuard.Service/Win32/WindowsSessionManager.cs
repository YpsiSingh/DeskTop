using System.Security.Principal;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Models;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.RemoteDesktop;
using Windows.Win32.UI.WindowsAndMessaging;

namespace PowerGuard.Service.Win32;

/// <summary>Sessions via WTSEnumerateSessionsEx / WTSQuerySessionInformation; logoff via WTSLogoffSession.</summary>
public sealed class WindowsSessionManager : ISessionManager
{
    private readonly ILogger<WindowsSessionManager> _log;

    public WindowsSessionManager(ILogger<WindowsSessionManager> log) => _log = log;

    public Task<IReadOnlyList<SessionInfo>> GetSessionsAsync(CancellationToken ct = default) =>
        Task.Run<IReadOnlyList<SessionInfo>>(Enumerate, ct);

    private unsafe IReadOnlyList<SessionInfo> Enumerate()
    {
        uint level = 1;
        WTS_SESSION_INFO_1W* info;
        uint count;
        if (!PInvoke.WTSEnumerateSessionsEx(HANDLE.WTS_CURRENT_SERVER_HANDLE, &level, 0, &info, &count))
            throw new System.ComponentModel.Win32Exception();

        var result = new List<SessionInfo>((int)count);
        try
        {
            for (int i = 0; i < count; i++)
            {
                var s = info[i];
                var user = s.pUserName.ToString();
                var domain = s.pDomainName.ToString();
                var station = s.pSessionName.ToString();
                string? sid = null;
                if (!string.IsNullOrEmpty(user))
                {
                    try
                    {
                        var account = string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}";
                        sid = ((SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier))).Value;
                    }
                    catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
                    {
                        _log.LogDebug("Could not translate {User} to a SID", user);
                    }
                }

                result.Add(new SessionInfo(
                    (int)s.SessionId,
                    sid,
                    string.IsNullOrEmpty(user) ? null : user,
                    string.IsNullOrEmpty(domain) ? null : domain,
                    s.State.ToString().Replace("WTS", "", StringComparison.Ordinal),
                    QueryLogonTime(s.SessionId),
                    IsRemote: station.StartsWith("RDP-", StringComparison.OrdinalIgnoreCase)));
            }
        }
        finally
        {
            PInvoke.WTSFreeMemoryEx(WTS_TYPE_CLASS.WTSTypeSessionInfoLevel1, info, count);
        }
        return result;
    }

    private static unsafe DateTimeOffset? QueryLogonTime(uint sessionId)
    {
        PWSTR buffer;
        uint bytes;
        if (!PInvoke.WTSQuerySessionInformation(HANDLE.WTS_CURRENT_SERVER_HANDLE, sessionId,
                WTS_INFO_CLASS.WTSSessionInfo, &buffer, &bytes))
            return null;
        try
        {
            if (bytes < sizeof(WTSINFOW)) return null;
            var logon = ((WTSINFOW*)buffer.Value)->LogonTime;
            return logon > 0 ? DateTimeOffset.FromFileTime(logon).ToUniversalTime() : null;
        }
        finally
        {
            PInvoke.WTSFreeMemory(buffer.Value);
        }
    }

    public Task LogoffAsync(int sessionId, bool wait, CancellationToken ct = default) =>
        Task.Run(() =>
        {
            if (!PInvoke.WTSLogoffSession(HANDLE.WTS_CURRENT_SERVER_HANDLE, (uint)sessionId, wait))
                throw new System.ComponentModel.Win32Exception();
        }, ct);

    public Task<bool> SendMessageAsync(int sessionId, string title, string message, TimeSpan timeout, CancellationToken ct = default) =>
        Task.Run(() => SendMessage(sessionId, title, message, timeout), ct);

    private static unsafe bool SendMessage(int sessionId, string title, string message, TimeSpan timeout)
    {
        fixed (char* t = title)
        fixed (char* m = message)
        {
            MESSAGEBOX_RESULT response;
            // bWait = false: returns immediately; the box closes itself after the timeout.
            return PInvoke.WTSSendMessage(HANDLE.WTS_CURRENT_SERVER_HANDLE, (uint)sessionId,
                new PWSTR(t), (uint)(title.Length * 2), new PWSTR(m), (uint)(message.Length * 2),
                MESSAGEBOX_STYLE.MB_OK | MESSAGEBOX_STYLE.MB_ICONWARNING | MESSAGEBOX_STYLE.MB_TOPMOST | MESSAGEBOX_STYLE.MB_SETFOREGROUND,
                (uint)Math.Max(1, timeout.TotalSeconds), &response, false);
        }
    }

    /// <summary>Disconnecting the session shows the lock screen. The session helper (Phase 3) uses LockWorkStation instead.</summary>
    public static bool Disconnect(int sessionId) =>
        PInvoke.WTSDisconnectSession(HANDLE.WTS_CURRENT_SERVER_HANDLE, (uint)sessionId, false);
}
