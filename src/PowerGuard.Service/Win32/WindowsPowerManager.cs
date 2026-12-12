using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
using PowerGuard.Core.Abstractions;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Shutdown;

namespace PowerGuard.Service.Win32;

/// <summary>Shutdown/restart via InitiateShutdownW, cancel via AbortSystemShutdownW, sleep via SetSuspendState.</summary>
public sealed class WindowsPowerManager : IPowerManager
{
    private readonly ILogger<WindowsPowerManager> _log;
    private readonly Helpers.ISessionLocker _locker;

    public WindowsPowerManager(ILogger<WindowsPowerManager> log, Helpers.ISessionLocker locker)
    {
        _log = log;
        _locker = locker;
    }

    public Task ShutdownAsync(bool restart, bool force, TimeSpan grace, string reason, CancellationToken ct = default) =>
        Task.Run(() => Shutdown(restart, force, grace, reason), ct);

    private unsafe void Shutdown(bool restart, bool force, TimeSpan grace, string reason)
    {
        {
            EnableShutdownPrivilege();
            var flags = restart ? SHUTDOWN_FLAGS.SHUTDOWN_RESTART : SHUTDOWN_FLAGS.SHUTDOWN_POWEROFF;
            if (force) flags |= SHUTDOWN_FLAGS.SHUTDOWN_FORCE_OTHERS | SHUTDOWN_FLAGS.SHUTDOWN_FORCE_SELF;
            var why = SHUTDOWN_REASON.SHTDN_REASON_MAJOR_OTHER | SHUTDOWN_REASON.SHTDN_REASON_MINOR_OTHER
                      | SHUTDOWN_REASON.SHTDN_REASON_FLAG_PLANNED;
            uint rc;
            fixed (char* msg = reason)
                rc = PInvoke.InitiateShutdown(null, new PWSTR(msg), (uint)Math.Clamp(grace.TotalSeconds, 0, 600), flags, why);
            if (rc != 0) throw new Win32Exception((int)rc);
            _log.LogWarning("InitiateShutdown issued: restart={Restart} force={Force} grace={Grace}s", restart, force, grace.TotalSeconds);
        }
    }

    public Task<bool> AbortShutdownAsync(CancellationToken ct = default) =>
        Task.Run(() =>
        {
            EnableShutdownPrivilege();
            // Fails with ERROR_NO_SHUTDOWN_IN_PROGRESS when nothing was initiated yet - that's fine.
            return (bool)PInvoke.AbortSystemShutdown(null);
        }, ct);

    public Task SuspendAsync(bool hibernate, CancellationToken ct = default) =>
        Task.Run(() =>
        {
            EnableShutdownPrivilege();
            if (!PInvoke.SetSuspendState(hibernate, false, false))
                throw new Win32Exception();
        }, ct);

    /// <summary>LockWorkStation inside the session via its helper; disconnect as a fallback.</summary>
    public Task LockSessionAsync(int sessionId, CancellationToken ct = default) => _locker.LockAsync(sessionId, ct);

    private static unsafe void EnableShutdownPrivilege()
    {
        using var process = new SafeProcessHandle(PInvoke.GetCurrentProcess(), ownsHandle: false);
        if (!PInvoke.OpenProcessToken(process, TOKEN_ACCESS_MASK.TOKEN_ADJUST_PRIVILEGES | TOKEN_ACCESS_MASK.TOKEN_QUERY,
                out SafeFileHandle token))
            throw new Win32Exception();
        using (token)
        {
            if (!PInvoke.LookupPrivilegeValue(null, PInvoke.SE_SHUTDOWN_NAME, out LUID luid))
                throw new Win32Exception();
            var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1 };
            tp.Privileges[0] = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = TOKEN_PRIVILEGES_ATTRIBUTES.SE_PRIVILEGE_ENABLED };
            if (!PInvoke.AdjustTokenPrivileges(token, false, &tp, 0, null, null))
                throw new Win32Exception();
        }
    }
}
