using System.ComponentModel;
using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace PowerGuard.Service.Helpers;

/// <summary>A running helper: its process and the two anonymous pipes to it.</summary>
public sealed class HelperProcess : IAsyncDisposable
{
    public HelperProcess(int sessionId, System.Diagnostics.Process process, AnonymousPipeServerStream toHelper, AnonymousPipeServerStream fromHelper)
    {
        SessionId = sessionId;
        Process = process;
        ToHelper = toHelper;
        FromHelper = fromHelper;
    }

    public int SessionId { get; }
    public System.Diagnostics.Process Process { get; }
    public AnonymousPipeServerStream ToHelper { get; }
    public AnonymousPipeServerStream FromHelper { get; }

    public async ValueTask DisposeAsync()
    {
        await ToHelper.DisposeAsync().ConfigureAwait(false);
        await FromHelper.DisposeAsync().ConfigureAwait(false);
        Process.Dispose();
    }
}

/// <summary>Starts PowerGuard.Tray.exe --session-helper in a user's session with CreateProcessAsUser.</summary>
public sealed class HelperLauncher
{
    // Inheritable handles are global to the process: serialise launches so a helper never
    // inherits another helper's pipe ends.
    private static readonly object LaunchGate = new();
    private readonly string _helperPath;

    public HelperLauncher(string? helperPath = null)
    {
        _helperPath = helperPath ?? Path.Combine(AppContext.BaseDirectory, "PowerGuard.Tray.exe");
    }

    public bool HelperExists => File.Exists(_helperPath);

    public HelperProcess Launch(int sessionId)
    {
        lock (LaunchGate)
        {
            var toHelper = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
            var fromHelper = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            try
            {
                var cmd = $"\"{_helperPath}\" --session-helper {toHelper.GetClientHandleAsString()} {fromHelper.GetClientHandleAsString()}";
                var pid = CreateInSession((uint)sessionId, cmd);
                toHelper.DisposeLocalCopyOfClientHandle();
                fromHelper.DisposeLocalCopyOfClientHandle();
                return new HelperProcess(sessionId, System.Diagnostics.Process.GetProcessById((int)pid), toHelper, fromHelper);
            }
            catch
            {
                toHelper.Dispose();
                fromHelper.Dispose();
                throw;
            }
        }
    }

    private unsafe uint CreateInSession(uint sessionId, string commandLine)
    {
        HANDLE userToken;
        if (!PInvoke.WTSQueryUserToken(sessionId, &userToken)) throw new Win32Exception();
        using var userTokenHandle = new SafeFileHandle(userToken, ownsHandle: true);

        if (!PInvoke.DuplicateTokenEx(userTokenHandle, TOKEN_ACCESS_MASK.TOKEN_ALL_ACCESS, null,
                SECURITY_IMPERSONATION_LEVEL.SecurityIdentification, TOKEN_TYPE.TokenPrimary, out SafeFileHandle primary))
            throw new Win32Exception();

        using (primary)
        {
            if (!PInvoke.CreateEnvironmentBlock(out void* env, primary, false)) throw new Win32Exception();
            try
            {
                var si = new STARTUPINFOW { cb = (uint)sizeof(STARTUPINFOW) };
                fixed (char* desktop = "winsta0\\default")
                {
                    si.lpDesktop = new PWSTR(desktop);
                    var cmd = (commandLine + "\0").ToCharArray();
                    fixed (char* cmdPtr = cmd)
                    {
                        PROCESS_INFORMATION pi;
                        var span = new Span<char>(cmdPtr, cmd.Length);
                        if (!PInvoke.CreateProcessAsUser(primary, null, ref span, null, null, true,
                                PROCESS_CREATION_FLAGS.CREATE_UNICODE_ENVIRONMENT | PROCESS_CREATION_FLAGS.CREATE_NO_WINDOW,
                                env, Path.GetDirectoryName(_helperPath), in si, out pi))
                            throw new Win32Exception();
                        PInvoke.CloseHandle(pi.hThread);
                        PInvoke.CloseHandle(pi.hProcess);
                        return pi.dwProcessId;
                    }
                }
            }
            finally
            {
                PInvoke.DestroyEnvironmentBlock(env);
            }
        }
    }
}
