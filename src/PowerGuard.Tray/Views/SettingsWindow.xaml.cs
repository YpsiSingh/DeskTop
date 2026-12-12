using System.Windows;
using PowerGuard.Tray.ViewModels;

namespace PowerGuard.Tray.Views;

public partial class SettingsWindow : Window
{
    public SettingsWindow(SettingsViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
        Loaded += async (_, _) =>
        {
            await vm.LoadAsync();
            await vm.Usage.RefreshAsync();
            await vm.Audit.RefreshAsync();
        };
    }
}
