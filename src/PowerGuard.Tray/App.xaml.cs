using System.Security.Principal;
using System.Windows;
using PowerGuard.Core.Ipc;

namespace PowerGuard.Tray;

/// <summary>
/// Phase 1 skeleton: verifies the current user is the owner and exits otherwise.
/// The tray icon, menus and settings window arrive in Phase 3.
/// </summary>
public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            await using var client = await PowerGuardClient.ConnectAsync(TimeSpan.FromSeconds(3));
            var status = await client.SendAsync(Commands.Status);
            var me = WindowsIdentity.GetCurrent().User?.Value;
            if (!status.Ok || !string.Equals(status.Result?["ownerSid"]?.GetValue<string>(), me, StringComparison.OrdinalIgnoreCase))
                throw new PowerGuardAccessDeniedException();

            MessageBox.Show($"Connected to PowerGuard {status.Result?["version"]}. The tray UI arrives in Phase 3.",
                "PowerGuard", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (PowerGuardAccessDeniedException ex)
        {
            MessageBox.Show(ex.Message, "PowerGuard", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (PowerGuardUnavailableException ex)
        {
            MessageBox.Show(ex.Message, "PowerGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        Shutdown();
    }
}
