using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace PowerGuard.Tray.Themes;

/// <summary>Light/dark palette that follows the Windows "app mode" setting and updates live.</summary>
public static class ThemeManager
{
    public static bool IsDark { get; private set; }

    public static void Apply(Application app)
    {
        Update(app);
        SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            if (e.Category == UserPreferenceCategory.General) app.Dispatcher.Invoke(() => Update(app));
        };
    }

    private static void Update(Application app)
    {
        IsDark = ReadAppsUseDarkTheme();
        var r = app.Resources;
        Set(r, "WindowBackground", IsDark ? "#202020" : "#F3F3F3");
        Set(r, "CardBackground", IsDark ? "#2B2B2B" : "#FFFFFF");
        Set(r, "Foreground", IsDark ? "#FFFFFF" : "#1B1B1B");
        Set(r, "SecondaryForeground", IsDark ? "#C5C5C5" : "#5D5D5D");
        Set(r, "Border", IsDark ? "#3A3A3A" : "#E0E0E0");
        Set(r, "Accent", IsDark ? "#60CDFF" : "#005FB8");
        Set(r, "AccentForeground", IsDark ? "#000000" : "#FFFFFF");
        Set(r, "Danger", IsDark ? "#FF99A4" : "#C42B1C");
        Set(r, "Active", IsDark ? "#6CCB5F" : "#0F7B0F");
        Set(r, "Idle", IsDark ? "#FCE100" : "#9D5D00");
        Set(r, "Locked", IsDark ? "#9A9A9A" : "#8A8A8A");
    }

    private static void Set(ResourceDictionary r, string key, string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        r[key] = brush;
    }

    private static bool ReadAppsUseDarkTheme()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        return key?.GetValue("AppsUseLightTheme") is int v && v == 0;
    }
}
