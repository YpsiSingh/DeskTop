using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Windows.Threading;
using PowerGuard.Core.Ipc;
using PowerGuard.Tray.Views;
using Windows.Win32;
using Windows.Win32.UI.Input.KeyboardAndMouse;

namespace PowerGuard.Tray.Helper;

/// <summary>
/// Runs inside every user session, started by the service with CreateProcessAsUser.
/// Reports idle time (GetLastInputInfo) and optional foreground-app samples; shows warnings and
/// locks the workstation when asked. It never talks to the owner pipe.
/// </summary>
public sealed class SessionHelperHost
{
    private readonly AnonymousPipeClientStream _fromService;
    private readonly AnonymousPipeClientStream _toService;
    private readonly Dispatcher _ui;
    private readonly SemaphoreSlim _write = new(1, 1);
    private volatile bool _sampleForeground;
    private volatile int _reportSeconds = 10;

    public SessionHelperHost(string inHandle, string outHandle, Dispatcher ui)
    {
        _fromService = new AnonymousPipeClientStream(PipeDirection.In, inHandle);
        _toService = new AnonymousPipeClientStream(PipeDirection.Out, outHandle);
        _ui = ui;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var reader = ReadLoopAsync(cts.Token);
        var reporter = ReportLoopAsync(cts.Token);
        await Task.WhenAny(reader, reporter).ConfigureAwait(false);
        cts.Cancel(); // service went away or asked us to exit
    }

    private async Task ReadLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var m = await IpcFraming.ReadAsync<HelperMessage>(_fromService, ct).ConfigureAwait(false);
                if (m is null || m.Type == HelperMessage.Exit) return;
                switch (m.Type)
                {
                    case HelperMessage.Configure:
                        var sample = m.SampleForeground ?? false;
                        if (sample && !_sampleForeground)
                            _ui.Invoke(() => ToastWindow.Show("PowerGuard",
                                "This computer's owner records which app is in front and its window title every 30 seconds.",
                                TimeSpan.FromSeconds(20)));
                        _sampleForeground = sample;
                        _reportSeconds = Math.Clamp(m.ReportSeconds ?? 10, 2, 60);
                        break;
                    case HelperMessage.Notify:
                        _ui.Invoke(() => ToastWindow.Show(m.Title ?? "PowerGuard", m.Message ?? "", TimeSpan.FromSeconds(m.Seconds ?? 30)));
                        break;
                    case HelperMessage.Lock:
                        PInvoke.LockWorkStation();
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or IpcProtocolException or OperationCanceledException) { }
    }

    private async Task ReportLoopAsync(CancellationToken ct)
    {
        var lastForeground = DateTime.MinValue;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var msg = new HelperMessage { Type = HelperMessage.Report, IdleMs = (long)IdleTime().TotalMilliseconds };
                if (_sampleForeground && DateTime.UtcNow - lastForeground >= TimeSpan.FromSeconds(30))
                {
                    lastForeground = DateTime.UtcNow;
                    (msg.ForegroundApp, msg.ForegroundTitle) = Foreground();
                }
                await _write.WaitAsync(ct).ConfigureAwait(false);
                try { await IpcFraming.WriteAsync(_toService, msg, ct).ConfigureAwait(false); }
                finally { _write.Release(); }
                await Task.Delay(TimeSpan.FromSeconds(_reportSeconds), ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
    }

    internal static unsafe TimeSpan IdleTime()
    {
        var lii = new LASTINPUTINFO { cbSize = (uint)sizeof(LASTINPUTINFO) };
        if (!PInvoke.GetLastInputInfo(ref lii)) return TimeSpan.Zero;
        // Both are 32-bit tick counts; unsigned subtraction handles the 49.7-day wrap.
        uint idleMs = unchecked((uint)Environment.TickCount - lii.dwTime);
        return TimeSpan.FromMilliseconds(idleMs);
    }

    private static unsafe (string? App, string? Title) Foreground()
    {
        var hwnd = PInvoke.GetForegroundWindow();
        if (hwnd.IsNull) return (null, null);
        uint pid;
        PInvoke.GetWindowThreadProcessId(hwnd, &pid);
        string? app = null;
        try
        {
            using var p = Process.GetProcessById((int)pid);
            app = p.ProcessName;
        }
        catch (ArgumentException) { }

        int len = PInvoke.GetWindowTextLength(hwnd);
        string? title = null;
        if (len > 0)
        {
            var buf = new char[Math.Min(len, 512) + 1];
            fixed (char* b = buf)
            {
                int n = PInvoke.GetWindowText(hwnd, b, buf.Length);
                title = new string(b, 0, n);
            }
        }
        return (app, title);
    }
}
