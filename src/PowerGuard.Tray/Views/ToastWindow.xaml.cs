using System.Windows;
using System.Windows.Threading;

namespace PowerGuard.Tray.Views;

/// <summary>Toast-style warning in the bottom-right corner; stacks and closes itself.</summary>
public partial class ToastWindow : Window
{
    private static readonly List<ToastWindow> Open = new();

    public ToastWindow(string title, string message, TimeSpan lifetime)
    {
        InitializeComponent();
        TitleText.Text = title;
        MessageText.Text = message;
        var timer = new DispatcherTimer { Interval = lifetime };
        timer.Tick += (_, _) => { timer.Stop(); Close(); };
        Loaded += (_, _) => { Position(); timer.Start(); };
        Closed += (_, _) => { Open.Remove(this); Restack(); };
    }

    public static void Show(string title, string message, TimeSpan lifetime)
    {
        var w = new ToastWindow(title, message, lifetime);
        Open.Add(w);
        w.Show();
    }

    private void Position()
    {
        var area = SystemParameters.WorkArea;
        Left = area.Right - ActualWidth - 8;
        double bottom = area.Bottom - 8;
        foreach (var w in Open)
        {
            if (w == this) break;
            bottom -= w.ActualHeight;
        }
        Top = bottom - ActualHeight;
    }

    private static void Restack()
    {
        foreach (var w in Open) w.Position();
    }

    private void OnDismiss(object sender, RoutedEventArgs e) => Close();
}
