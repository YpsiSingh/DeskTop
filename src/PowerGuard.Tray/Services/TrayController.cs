using System.Diagnostics;
using System.Drawing;
using System.Text.Json.Nodes;
using System.Windows.Forms;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Models;
using PowerGuard.Tray.ViewModels;
using PowerGuard.Tray.Views;
using WpfApplication = System.Windows.Application;
using WpfMessageBox = System.Windows.MessageBox;
using WpfButton = System.Windows.MessageBoxButton;
using WpfImage = System.Windows.MessageBoxImage;
using WpfResult = System.Windows.MessageBoxResult;

namespace PowerGuard.Tray.Services;

/// <summary>Owner's tray icon and menu. All actions go to the service over the pipe.</summary>
public sealed class TrayController : IDisposable
{
    private static readonly int[] DelayMinutes = { 5, 15, 30, 60 };

    private readonly ServiceConnection _service;
    private readonly NotifyIcon _icon;
    private readonly CountdownBanner _banner;
    private readonly HotkeyManager _hotkey = new();
    private SettingsWindow? _settings;

    public TrayController(ServiceConnection service)
    {
        _service = service;
        _banner = new CountdownBanner(service);
        _icon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "PowerGuard",
            Visible = true,
            ContextMenuStrip = new ContextMenuStrip(),
        };
        _icon.ContextMenuStrip.Opening += async (_, _) => await RebuildMenuAsync();
        _icon.DoubleClick += (_, _) => OpenSettings();

        _service.PendingChanged += p => WpfApplication.Current.Dispatcher.Invoke(() =>
        {
            _banner.Update(p);
            _icon.Text = p is null ? "PowerGuard" : $"PowerGuard: {p.Action} at {p.DeadlineUtc.ToLocalTime():HH:mm}";
        });
        _service.ConnectionChanged += ok => WpfApplication.Current.Dispatcher.Invoke(() =>
            _icon.Icon = ok ? SystemIcons.Shield : SystemIcons.Warning);
        _service.EventReceived += evt =>
        {
            if (evt.Event == EventNames.ConfigChanged)
                WpfApplication.Current.Dispatcher.InvokeAsync(async () => await ApplyHotkeyAsync());
        };
        _hotkey.Pressed += ShowMenuAtCursor;
        _service.StartEvents();
        _ = ApplyHotkeyAsync();
    }

    /// <summary>Registers the quick-menu hotkey from config (default Ctrl+Alt+Shift+S).</summary>
    private async Task ApplyHotkeyAsync()
    {
        try
        {
            var json = await _service.CallAsync(Commands.ConfigGet);
            var cfg = ConfigSerializer.Deserialize(json!.ToJsonString()).Hotkeys;
            if (!cfg.Enabled)
            {
                _hotkey.Unregister();
                return;
            }
            if (_hotkey.Current == cfg.QuickMenu) return;
            if (!_hotkey.Register(cfg.QuickMenu))
                _icon.ShowBalloonTip(5000, "PowerGuard", $"The hotkey {cfg.QuickMenu} is in use by another app. Pick another in Settings.", ToolTipIcon.Warning);
        }
        catch (Exception)
        {
            // Service not reachable yet; the next config.changed event retries.
        }
    }

    private void ShowMenuAtCursor()
    {
        var menu = _icon.ContextMenuStrip!;
        HotkeyManager.SetForegroundWindow(menu.Handle);
        menu.Show(Cursor.Position);
    }

    private async Task RebuildMenuAsync()
    {
        var menu = _icon.ContextMenuStrip!;
        menu.Items.Clear();

        menu.Items.Add(PowerSubmenu("Shut down", PowerAction.Shutdown));
        menu.Items.Add(PowerSubmenu("Restart", PowerAction.Restart));

        var more = new ToolStripMenuItem("Sleep / Lock");
        more.DropDownItems.Add("Sleep", null, async (_, _) => await ScheduleAsync(PowerAction.Sleep, 0));
        more.DropDownItems.Add("Hibernate", null, async (_, _) => await ScheduleAsync(PowerAction.Hibernate, 0));
        more.DropDownItems.Add("Lock", null, async (_, _) => await ScheduleAsync(PowerAction.Lock, 0));
        menu.Items.Add(more);

        var logoff = new ToolStripMenuItem("Log off");
        logoff.DropDownItems.Add("Me", null, async (_, _) =>
            await ScheduleAsync(PowerAction.LogoffUser, 0, new JsonObject { ["sessionId"] = Process.GetCurrentProcess().SessionId }));
        try
        {
            if (await _service.CallAsync(Commands.SessionsList) is JsonArray sessions)
            {
                var users = sessions.OfType<JsonObject>()
                    .Where(s => s["userName"] is not null && s["sessionId"]!.GetValue<int>() != Process.GetCurrentProcess().SessionId)
                    .ToList();
                if (users.Count > 0) logoff.DropDownItems.Add(new ToolStripSeparator());
                foreach (var s in users)
                {
                    var id = s["sessionId"]!.GetValue<int>();
                    var label = $"{s["domain"]}\\{s["userName"]} (session {id}, {s["state"]})";
                    logoff.DropDownItems.Add(label, null, async (_, _) =>
                        await ScheduleAsync(PowerAction.LogoffUser, 0, new JsonObject { ["sessionId"] = id }));
                }
            }
        }
        catch (Exception)
        {
            // service unreachable; the user list is simply omitted
        }
        logoff.DropDownItems.Add(new ToolStripSeparator());
        logoff.DropDownItems.Add("All users…", null, async (_, _) =>
        {
            if (Confirm("Sign out ALL users now? Unsaved work in other sessions may be lost."))
                await ScheduleAsync(PowerAction.LogoffAll, 0, new JsonObject { ["all"] = true }, confirmed: true);
        });
        menu.Items.Add(logoff);

        menu.Items.Add(new ToolStripSeparator());
        var pending = new ToolStripMenuItem("Pending action") { Enabled = _service.Pending is not null };
        if (_service.Pending is { } p)
        {
            pending.Text = $"Pending: {p.Action} at {p.DeadlineUtc.ToLocalTime():HH:mm}";
            pending.DropDownItems.Add("Cancel", null, async (_, _) => await CallAsync(Commands.ActionCancel, new JsonObject { ["id"] = p.Id }));
            foreach (var m in new[] { 15, 30, 60 })
                pending.DropDownItems.Add($"Extend +{m} min", null, async (_, _) => await CallAsync(Commands.ActionExtend, new JsonObject { ["minutes"] = m }));
        }
        menu.Items.Add(pending);
        await AddLimitsMenuAsync(menu);
        var pause = new ToolStripMenuItem("Pause automatic triggers");
        foreach (var (label, minutes) in new[] { ("30 minutes", 30), ("1 hour", 60), ("2 hours", 120), ("Resume now", 0) })
            pause.DropDownItems.Add(label, null, async (_, _) => await CallAsync(Commands.PauseSet, new JsonObject { ["minutes"] = minutes }));
        menu.Items.Add(pause);
        menu.Items.Add("Usage today", null, async (_, _) => await ShowUsageTodayAsync());
        menu.Items.Add("Settings", null, (_, _) => OpenSettings());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => WpfApplication.Current.Shutdown());
    }

    private async Task AddLimitsMenuAsync(ContextMenuStrip menu)
    {
        JsonArray? limits = null;
        try { limits = await _service.CallAsync(Commands.LimitsStatus) as JsonArray; }
        catch (Exception) { }
        var running = limits?.OfType<JsonObject>()
            .Where(l => l["remainingMinutes"] is not null && l["exempt"]?.GetValue<bool>() != true && l["cancelled"]?.GetValue<bool>() != true)
            .ToList() ?? new();
        var item = new ToolStripMenuItem("Session limits") { Enabled = running.Count > 0 };
        foreach (var l in running)
        {
            var id = l["sessionId"]!.GetValue<int>();
            var user = new ToolStripMenuItem($"{l["userName"]}: {l["remainingMinutes"]!.GetValue<double>():0} min left");
            foreach (var m in new[] { 15, 30, 60 })
                user.DropDownItems.Add($"Extend +{m} min", null, async (_, _) =>
                    await CallAsync(Commands.ActionExtend, new JsonObject { ["sessionId"] = id, ["minutes"] = m }));
            user.DropDownItems.Add("Cancel limit for this session", null, async (_, _) =>
                await CallAsync(Commands.LimitsCancel, new JsonObject { ["sessionId"] = id }));
            item.DropDownItems.Add(user);
        }
        menu.Items.Add(item);
    }

    private ToolStripMenuItem PowerSubmenu(string text, PowerAction action)
    {
        var item = new ToolStripMenuItem(text);
        item.DropDownItems.Add("Now", null, async (_, _) =>
        {
            if (Confirm($"{text} now?")) await ScheduleAsync(action, 0, confirmed: true);
        });
        foreach (var m in DelayMinutes)
            item.DropDownItems.Add($"In {m} minutes", null, async (_, _) => await ScheduleAsync(action, m * 60));
        item.DropDownItems.Add("Custom…", null, async (_, _) =>
        {
            var text2 = InputDialog.Ask($"{text} in how long?", "45m", "Examples: 90s, 20m, 1h30m");
            if (text2 is null) return;
            if (!DurationParser.TryParse(text2, out var delay))
            {
                WpfMessageBox.Show($"'{text2}' is not a duration.", "PowerGuard", WpfButton.OK, WpfImage.Warning);
                return;
            }
            await ScheduleAsync(action, (int)delay.TotalSeconds);
        });
        return item;
    }

    private async Task ScheduleAsync(PowerAction action, int delaySeconds, JsonObject? target = null, bool confirmed = false)
    {
        if (delaySeconds == 0 && !confirmed && action is PowerAction.LogoffUser && !Confirm("Sign this session out now?"))
            return;
        var args = new JsonObject { ["action"] = action.ToString(), ["delaySeconds"] = delaySeconds };
        if (target is not null) args["target"] = target;
        await CallAsync(Commands.ActionSchedule, args);
    }

    private async Task CallAsync(string command, JsonObject? args)
    {
        try
        {
            await _service.CallAsync(command, args);
        }
        catch (Exception ex)
        {
            WpfMessageBox.Show(ex.Message, "PowerGuard", WpfButton.OK, WpfImage.Warning);
        }
    }

    private async Task ShowUsageTodayAsync()
    {
        try
        {
            var r = await _service.SendAsync(Commands.UsageToday);
            var text = r.Ok ? r.Result?["text"]?.GetValue<string>() ?? UsageText.Today(r.Result)
                : r.Error?.Code == IpcErrorCodes.UnknownCommand ? "Usage logging is not available in this version yet."
                : r.Error?.Message ?? "";
            WpfMessageBox.Show(text, "PowerGuard: usage today", WpfButton.OK, WpfImage.Information);
        }
        catch (Exception ex)
        {
            WpfMessageBox.Show(ex.Message, "PowerGuard", WpfButton.OK, WpfImage.Warning);
        }
    }

    private void OpenSettings()
    {
        if (_settings is { IsLoaded: true })
        {
            _settings.Activate();
            return;
        }
        _settings = new SettingsWindow(new SettingsViewModel(_service));
        _settings.Show();
    }

    private static bool Confirm(string question) =>
        WpfMessageBox.Show(question, "PowerGuard", WpfButton.YesNo, WpfImage.Warning) == WpfResult.Yes;

    public void Dispose()
    {
        _hotkey.Dispose();
        _icon.Visible = false;
        _icon.Dispose();
        _banner.Close();
    }
}

/// <summary>Formats usage.today results (filled in with Phase 5).</summary>
public static class UsageText
{
    public static string Today(JsonNode? result)
    {
        if (result?["users"] is not JsonArray users || users.Count == 0) return "No usage recorded today.";
        return string.Join("\n", users.OfType<JsonObject>().Select(u =>
            $"{u["userName"]}: {Fmt(u["activeMinutes"])} active, {Fmt(u["loggedInMinutes"])} signed in"));

        static string Fmt(JsonNode? minutes)
        {
            var m = minutes?.GetValue<double>() ?? 0;
            return $"{(int)(m / 60)}h {(int)(m % 60):00}m";
        }
    }
}
