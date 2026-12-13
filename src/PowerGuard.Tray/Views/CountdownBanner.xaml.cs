using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Threading;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Ipc;
using PowerGuard.Tray.Services;

namespace PowerGuard.Tray.Views;

/// <summary>Live countdown banner at the top of the screen while an action is pending.</summary>
public partial class CountdownBanner : Window
{
    private readonly ServiceConnection _service;
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };
    private PendingAction? _pending;

    public CountdownBanner(ServiceConnection service)
    {
        InitializeComponent();
        _service = service;
        _tick.Tick += (_, _) => Render();
        Loaded += (_, _) =>
        {
            var area = SystemParameters.WorkArea;
            Left = area.Left + (area.Width - ActualWidth) / 2;
            Top = area.Top + 8;
        };
    }

    public void Update(PendingAction? pending)
    {
        _pending = pending;
        if (pending is null)
        {
            _tick.Stop();
            Hide();
            return;
        }
        Render();
        _tick.Start();
        if (!IsVisible) Show();
    }

    private void Render()
    {
        if (_pending is null) return;
        var left = _pending.DeadlineUtc - DateTimeOffset.UtcNow;
        if (left < TimeSpan.Zero) left = TimeSpan.Zero;
        var what = _pending.Action switch
        {
            Core.Models.PowerAction.Shutdown => "Shutting down",
            Core.Models.PowerAction.Restart => "Restarting",
            Core.Models.PowerAction.Sleep => "Sleeping",
            Core.Models.PowerAction.Hibernate => "Hibernating",
            Core.Models.PowerAction.Lock => "Locking",
            Core.Models.PowerAction.LogoffAll => "Signing everyone out",
            _ => $"Signing out {_pending.Target}",
        };
        Label.Text = $"{what} in {(int)left.TotalHours:0}:{left.Minutes:00}:{left.Seconds:00}";
    }

    private async void OnCancel(object sender, RoutedEventArgs e) =>
        await Run(() => _service.CallAsync(Commands.ActionCancel, new JsonObject { ["id"] = _pending?.Id }));

    private async void OnExtend(object sender, RoutedEventArgs e) =>
        await Run(() => _service.CallAsync(Commands.ActionExtend, new JsonObject { ["minutes"] = 15 }));

    private static async Task Run(Func<Task> call)
    {
        try { await call(); }
        catch (Exception ex) { MessageBox.Show(ex.Message, "PowerGuard", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }
}
