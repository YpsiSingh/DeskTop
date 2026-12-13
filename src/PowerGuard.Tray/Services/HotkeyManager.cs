using System.Runtime.InteropServices;
using System.Windows.Interop;
using PowerGuard.Core.Config;

namespace PowerGuard.Tray.Services;

/// <summary>Global hotkey (RegisterHotKey) on a message-only window. Raises <see cref="Pressed"/> on the UI thread.</summary>
public sealed partial class HotkeyManager : IDisposable
{
    private const int WM_HOTKEY = 0x0312;
    private const int HotkeyId = 0x5047; // "PG"
    private const uint MOD_ALT = 0x1, MOD_CONTROL = 0x2, MOD_SHIFT = 0x4, MOD_WIN = 0x8, MOD_NOREPEAT = 0x4000;

    private readonly HwndSource _window;
    private bool _registered;

    public event Action? Pressed;

    public HotkeyManager()
    {
        _window = new HwndSource(new HwndSourceParameters("PowerGuardHotkey") { ParentWindow = new IntPtr(-3) }); // HWND_MESSAGE
        _window.AddHook(WndProc);
    }

    public string? Current { get; private set; }

    /// <summary>Registers the gesture (replacing any previous one). Returns false if another app already owns it.</summary>
    public bool Register(string? gestureText)
    {
        Unregister();
        if (!HotkeyGesture.TryParse(gestureText, out var g)) return false;
        uint mods = MOD_NOREPEAT | (g.Ctrl ? MOD_CONTROL : 0) | (g.Alt ? MOD_ALT : 0) | (g.Shift ? MOD_SHIFT : 0) | (g.Win ? MOD_WIN : 0);
        _registered = RegisterHotKey(_window.Handle, HotkeyId, mods, VirtualKey(g.Key));
        Current = _registered ? gestureText : null;
        return _registered;
    }

    public void Unregister()
    {
        if (_registered) UnregisterHotKey(_window.Handle, HotkeyId);
        _registered = false;
        Current = null;
    }

    public static uint VirtualKey(string key) =>
        key.Length == 1 ? char.ToUpperInvariant(key[0]) : (uint)(0x70 + int.Parse(key.AsSpan(1)) - 1); // VK_F1 = 0x70

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_HOTKEY && wParam.ToInt32() == HotkeyId)
        {
            handled = true;
            Pressed?.Invoke();
        }
        return IntPtr.Zero;
    }

    public void Dispose()
    {
        Unregister();
        _window.Dispose();
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RegisterHotKey(IntPtr hwnd, int id, uint modifiers, uint vk);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnregisterHotKey(IntPtr hwnd, int id);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetForegroundWindow(IntPtr hwnd);
}
