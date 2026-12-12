using System.Text.Json;
using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Limits;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;
using PowerGuard.Core.Triggers;
using PowerGuard.Core.Usage;

namespace PowerGuard.Tests;

public sealed class FakeProbe : ISystemProbe
{
    public (bool, int)? Battery { get; set; }
    public TimeSpan CpuIdle, CpuKernel, CpuUser;
    public bool Network { get; set; } = true;
    public long Bytes { get; set; }
    public HashSet<string> Processes { get; } = new(StringComparer.OrdinalIgnoreCase);

    public (bool OnBattery, int Percent)? GetBattery() => Battery;
    public (TimeSpan Idle, TimeSpan Kernel, TimeSpan User) GetCpuTimes() => (CpuIdle, CpuKernel, CpuUser);
    public bool IsNetworkAvailable() => Network;
    public long GetBytesReceived() => Bytes;
    public bool IsProcessRunning(string name) => Processes.Contains(name);

    /// <summary>Advances CPU counters by one interval at the given utilisation.</summary>
    public void Cpu(double busyPercent, TimeSpan interval)
    {
        var total = interval.Ticks * 4; // 4 cores
        var idle = (long)(total * (1 - busyPercent / 100));
        CpuIdle += TimeSpan.FromTicks(idle);
        CpuKernel += TimeSpan.FromTicks(idle + (total - idle) / 2);
        CpuUser += TimeSpan.FromTicks((total - idle) / 2);
    }
}

public class TriggerTests
{
    private readonly FakeClock _clock = new();
    private readonly FakeProbe _probe = new();
    private readonly IdleTracker _idle;
    private List<SessionInfo> _sessions = new() { new(2, Ids.OtherUser, "kid", "PC", "Active", null, false) };
    private readonly Dictionary<int, DateTimeOffset> _locked = new();
    private List<LimitStatus> _limits = new();

    public TriggerTests() => _idle = new IdleTracker(_clock);

    private static TriggerConfig T(TriggerType type, PowerAction action = PowerAction.Shutdown, params (string, object)[] p) => new()
    {
        Id = type.ToString(),
        Type = type,
        Action = action,
        Parameters = p.ToDictionary(x => x.Item1, x => JsonSerializer.SerializeToElement(x.Item2)),
    };

    private TriggerContext Ctx() => new()
    {
        Now = _clock.UtcNow,
        Config = new PowerGuardConfig { OwnerSid = Ids.Owner },
        Sessions = _sessions,
        Idle = _idle,
        Probe = _probe,
        TimeZone = TimeZoneInfo.Utc,
        LockedSince = _locked,
        Limits = _limits,
    };

    private List<TriggerFiredEventArgs> Run(ITrigger t, TimeSpan duration, Action? each = null)
    {
        var fired = new List<TriggerFiredEventArgs>();
        t.TriggerFired += (_, e) => fired.Add(e);
        var end = _clock.UtcNow + duration;
        while (_clock.UtcNow <= end)
        {
            each?.Invoke();
            t.Evaluate(Ctx());
            _clock.UtcNow += TimeSpan.FromSeconds(5);
        }
        return fired;
    }

    private ITrigger Started(TriggerConfig c)
    {
        var t = TriggerFactory.Create(c);
        t.Start(_clock.UtcNow);
        return t;
    }

    [Fact]
    public void Countdown_fires_once_after_its_minutes()
    {
        var fired = Run(Started(T(TriggerType.Countdown, p: ("minutes", 10))), TimeSpan.FromMinutes(30));
        Assert.Single(fired);
    }

    [Fact]
    public void Scheduled_fires_at_clock_time()
    {
        _clock.UtcNow = new DateTimeOffset(2026, 12, 12, 21, 55, 0, TimeSpan.Zero);
        var fired = Run(Started(T(TriggerType.Scheduled, p: ("time", "22:00"))), TimeSpan.FromMinutes(10));
        Assert.Single(fired);
    }

    [Fact]
    public void System_idle_needs_every_session_idle()
    {
        _sessions.Add(new(3, Ids.Owner, "owner", "PC", "Active", null, false));
        var t = Started(T(TriggerType.SystemIdle, p: ("minutes", 10)));
        var fired = Run(t, TimeSpan.FromMinutes(1), () => { _idle.Report(2, TimeSpan.FromMinutes(20)); _idle.Report(3, TimeSpan.FromMinutes(2)); });
        Assert.Empty(fired);
        fired = Run(t, TimeSpan.FromMinutes(1), () => { _idle.Report(2, TimeSpan.FromMinutes(20)); _idle.Report(3, TimeSpan.FromMinutes(12)); });
        Assert.NotEmpty(fired);
    }

    [Fact]
    public void Battery_low_only_on_battery()
    {
        var t = Started(T(TriggerType.BatteryLow, PowerAction.Hibernate, ("percent", 15)));
        _probe.Battery = (false, 5);
        Assert.Empty(Run(t, TimeSpan.FromSeconds(10)));
        _probe.Battery = (true, 14);
        Assert.NotEmpty(Run(t, TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public void Cpu_low_must_hold_for_the_whole_period()
    {
        var t = Started(T(TriggerType.CpuLow, p: new (string, object)[] { ("percent", 10), ("minutes", 5) }));
        var interval = TimeSpan.FromSeconds(5);
        Assert.Empty(Run(t, TimeSpan.FromMinutes(10), () => _probe.Cpu(80, interval))); // rendering
        Assert.Empty(Run(t, TimeSpan.FromMinutes(4), () => _probe.Cpu(3, interval)));
        Assert.NotEmpty(Run(t, TimeSpan.FromMinutes(2), () => _probe.Cpu(3, interval)));
    }

    [Fact]
    public void Process_exit_requires_the_process_to_have_run()
    {
        var t = Started(T(TriggerType.ProcessExit, p: ("process", "ffmpeg.exe")));
        Assert.Empty(Run(t, TimeSpan.FromSeconds(30)));
        _probe.Processes.Add("ffmpeg");
        Assert.Empty(Run(t, TimeSpan.FromSeconds(30)));
        _probe.Processes.Clear();
        Assert.Single(Run(t, TimeSpan.FromSeconds(30)));
    }

    [Fact]
    public void Network_disconnected_and_slow()
    {
        var off = Started(T(TriggerType.NetworkDisconnected, p: ("minutes", 3)));
        _probe.Network = false;
        Assert.NotEmpty(Run(off, TimeSpan.FromMinutes(4)));

        var slow = Started(T(TriggerType.NetworkSlow, p: new (string, object)[] { ("kbps", 50), ("minutes", 2) }));
        Assert.Empty(Run(slow, TimeSpan.FromMinutes(5), () => _probe.Bytes += 5 * 1024 * 500)); // 500 KB/s
        Assert.NotEmpty(Run(slow, TimeSpan.FromMinutes(3), () => _probe.Bytes += 5 * 1024)); // 1 KB/s
    }

    [Fact]
    public void Remote_disconnected_and_locked_target_the_session()
    {
        _sessions = new() { new(4, Ids.OtherUser, "kid", "PC", "Disconnected", null, true) };
        var rdp = Run(Started(T(TriggerType.RemoteDisconnected, PowerAction.LogoffUser, ("minutes", 5))), TimeSpan.FromMinutes(6));
        Assert.Equal(4, rdp.First().SessionId);

        _sessions = new() { new(2, Ids.OtherUser, "kid", "PC", "Active", null, false) };
        _locked[2] = _clock.UtcNow;
        var locked = Run(Started(T(TriggerType.WorkstationLocked, PowerAction.LogoffUser, ("minutes", 15))), TimeSpan.FromMinutes(16));
        Assert.Equal(2, locked.First().SessionId);
    }

    [Fact]
    public void Session_duration_and_daily_allowance_use_tracker_numbers()
    {
        _limits = new() { new(2, Ids.OtherUser, "kid", LimitBasis.LoggedIn, 61, 60, 170, 180, -1, "session limit", false, false) };
        Assert.Single(Run(Started(T(TriggerType.SessionDuration, PowerAction.LogoffUser, ("minutes", 60))), TimeSpan.Zero));
        Assert.Empty(Run(Started(T(TriggerType.DailyAllowance, PowerAction.LogoffUser, ("minutes", 180))), TimeSpan.Zero));
    }

    [Fact]
    public void Parameters_are_validated()
    {
        var c = new PowerGuardConfig { OwnerSid = Ids.Owner };
        c.Triggers.Add(T(TriggerType.CpuLow, p: ("percent", 150)));
        c.Triggers.Add(T(TriggerType.ProcessExit));
        var errors = ConfigValidator.Validate(c);
        Assert.Contains(errors, e => e.Contains("'percent' must be between"));
        Assert.Contains(errors, e => e.Contains("needs a number for 'minutes'"));
        Assert.Contains(errors, e => e.Contains("needs parameter 'process'"));
    }
}

public class TriggerEngineTests
{
    private readonly FakeClock _clock = new();
    private readonly FakeProbe _probe = new();
    private readonly InMemoryAuditLog _audit = new();
    private readonly PowerGuardConfig _cfg = new() { OwnerSid = Ids.Owner };
    private readonly Mock<ISessionManager> _sessions = new();
    private readonly PauseState _pause;

    public TriggerEngineTests()
    {
        _pause = new PauseState(_clock);
        _sessions.Setup(s => s.GetSessionsAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<SessionInfo> { new(2, Ids.OtherUser, "kid", "PC", "Active", null, false) });
    }

    private (TriggerEngine, ActionCoordinator) Create()
    {
        var actions = new ActionCoordinator(_sessions.Object, Mock.Of<IPowerManager>(), Mock.Of<INotifier>(), _audit, _clock,
            () => _cfg, (_, ct) => Task.Delay(Timeout.Infinite, ct));
        var engine = new TriggerEngine(actions, _sessions.Object, new IdleTracker(_clock), _probe, null, _pause, _audit, _clock, () => _cfg, TimeZoneInfo.Utc);
        return (engine, actions);
    }

    private void Battery(bool silent = false) => _cfg.Triggers.Add(new TriggerConfig
    {
        Id = "bat", Type = TriggerType.BatteryLow, Action = PowerAction.Hibernate, Silent = silent,
        Parameters = new() { ["percent"] = JsonSerializer.SerializeToElement(10), ["warnSeconds"] = JsonSerializer.SerializeToElement(90) },
    });

    [Fact]
    public async Task Fired_trigger_schedules_action_with_warning_countdown()
    {
        Battery();
        _probe.Battery = (true, 5);
        var (engine, actions) = Create();
        await engine.EvaluateAsync();
        Assert.Equal(PowerAction.Hibernate, actions.Pending!.Action);
        Assert.Equal(TimeSpan.FromSeconds(90), actions.Pending.DeadlineUtc - actions.Pending.CreatedUtc);
        Assert.StartsWith("Trigger BatteryLow 'bat'", actions.Pending.Source);
        Assert.Contains(_audit.Recent(), e => e.Category == "TriggerFired");
        actions.Dispose();
    }

    [Fact]
    public async Task Silent_trigger_has_no_countdown()
    {
        Battery(silent: true);
        _probe.Battery = (true, 5);
        var (engine, actions) = Create();
        await engine.EvaluateAsync();
        Assert.True(actions.Pending!.Silent);
        Assert.Equal(actions.Pending.CreatedUtc, actions.Pending.DeadlineUtc);
        actions.Dispose();
    }

    [Fact]
    public async Task Debounce_and_single_pending_action()
    {
        Battery();
        _probe.Battery = (true, 5);
        var (engine, actions) = Create();
        await engine.EvaluateAsync();
        await actions.CancelAsync(null, Ids.Owner);

        _clock.UtcNow += TimeSpan.FromMinutes(1);
        await engine.EvaluateAsync(); // within 5-minute debounce: ignored
        Assert.Null(actions.Pending);

        await actions.ScheduleAsync(new ActionRequest(PowerAction.Restart, TimeSpan.FromMinutes(30), false, null, "Manual", Ids.Owner));
        _clock.UtcNow += TimeSpan.FromMinutes(5);
        await engine.EvaluateAsync(); // debounce over, but a manual action is pending
        Assert.Equal(PowerAction.Restart, actions.Pending!.Action);
        Assert.Contains(_audit.Recent(), e => e.Category == "TriggerSkipped");
        actions.Dispose();
    }

    [Fact]
    public async Task Pause_suspends_triggers_until_it_expires()
    {
        Battery();
        _probe.Battery = (true, 5);
        var (engine, actions) = Create();
        _pause.Pause(TimeSpan.FromHours(2));
        await engine.EvaluateAsync();
        Assert.Null(actions.Pending);

        _clock.UtcNow += TimeSpan.FromHours(2) + TimeSpan.FromSeconds(1);
        await engine.EvaluateAsync();
        Assert.NotNull(actions.Pending);
        actions.Dispose();
    }

    [Fact]
    public async Task Reload_replaces_triggers_and_ignores_disabled()
    {
        var (engine, actions) = Create();
        Assert.Empty(engine.Triggers);
        Battery();
        _cfg.Triggers.Add(new TriggerConfig { Id = "off", Type = TriggerType.SystemIdle, Enabled = false,
            Parameters = new() { ["minutes"] = JsonSerializer.SerializeToElement(5) } });
        engine.Reload(_cfg);
        Assert.Single(engine.Triggers);
        await Task.CompletedTask;
        actions.Dispose();
    }
}
