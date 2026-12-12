using System.Security.Principal;
using System.Windows;
using PowerGuard.Core.Ipc;
using PowerGuard.Tray.Helper;
using PowerGuard.Tray.Services;
using PowerGuard.Tray.Themes;

namespace PowerGuard.Tray;

/// <summary>
/// Two modes:
///  - tray (default): the owner's tray icon, menu, banner and settings window;
///  - --session-helper in out: started by the service in every user session.
/// </summary>
public partial class App : Application
{
    private Mutex? _singleInstance;
    private TrayController? _tray;
    private ServiceConnection? _service;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ThemeManager.Apply(this);

        if (e.Args.Length == 3 && e.Args[0] == "--session-helper")
        {
            var host = new SessionHelperHost(e.Args[1], e.Args[2], Dispatcher);
            await Task.Run(() => host.RunAsync(CancellationToken.None));
            Shutdown();
            return;
        }

        _singleInstance = new Mutex(true, @"Local\PowerGuard.Tray", out var first);
        if (!first)
        {
            Shutdown();
            return;
        }

        _service = new ServiceConnection();
        try
        {
            // Refuse to show controls to anyone but the owner.
            var status = await _service.CallAsync(Commands.Status);
            var me = WindowsIdentity.GetCurrent().User?.Value;
            if (!string.Equals(status?["ownerSid"]?.GetValue<string>(), me, StringComparison.OrdinalIgnoreCase))
                throw new PowerGuardAccessDeniedException();
        }
        catch (PowerGuardAccessDeniedException ex)
        {
            MessageBox.Show(ex.Message, "PowerGuard", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        catch (ServiceCommandException ex) when (ex.Code == IpcErrorCodes.Unauthorized)
        {
            MessageBox.Show(RequestDispatcher.NotOwnerMessage, "PowerGuard", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        catch (PowerGuardUnavailableException)
        {
            // Service not up yet (e.g. delayed auto-start). Run anyway; the icon shows a warning
            // until the event loop connects.
        }

        _tray = new TrayController(_service);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _service?.Dispose();
        _singleInstance?.Dispose();
        base.OnExit(e);
    }
}
