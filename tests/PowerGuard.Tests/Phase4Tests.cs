using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Limits;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;
using PowerGuard.Core.Usage;

namespace PowerGuard.Tests;

public class SessionLimitTrackerTests
{
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(15);
    private readonly FakeClock _clock = new() { UtcNow = new DateTimeOffset(2026, 12, 12, 9, 0, 0, TimeSpan.Zero) };
    private readonly Mock<ISessionManager> _sessions = new();
    private readonly List<(int Session, string Message)> _notes = new();
    private readonly InMemoryAuditLog _audit = new();
    private readonly PowerGuardConfig _cfg = new() { OwnerSid = Ids.Owner, SessionLimitEnabled = true, DefaultSessionLimitMinutes = 60 };
    private readonly IdleTracker _idle;
    private List<SessionInfo> _live;

    public SessionLimitTrackerTests()
    {
        _idle = new IdleTracker(_clock);
        _live = new() { new(2, Ids.OtherUser, "kid", "PC", "Active", _clock.UtcNow, false) };
        _sessions.Setup(s => s.GetSessionsAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => _live);
    }

    private SessionLimitTracker Create(ILimitStateStore? store = null)
    {
        var notifier = new Mock<INotifier>();
        notifier.Setup(n => n.NotifyAsync(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Callback<int, string, string, CancellationToken>((s, _, m, _) => _notes.Add((s, m)))
            .Returns(Task.CompletedTask);
        return new SessionLimitTracker(_sessions.Object, _idle, notifier.Object, _audit, _clock, () => _cfg, store, TimeZoneInfo.Utc);
    }

    private async Task Run(SessionLimitTracker t, TimeSpan duration, Action? eachTick = null)
    {
        var end = _clock.UtcNow + duration;
        while (_clock.UtcNow < end)
        {
            eachTick?.Invoke();
            await t.TickAsync();
            _clock.UtcNow += Tick;
        }
    }

    private int Logoffs(int session) =>
        _sessions.Invocations.Count(i => i.Method.Name == nameof(ISessionManager.LogoffAsync) && (int)i.Arguments[0] == session);

    [Fact]
    public async Task Logs_off_after_default_limit_with_warnings_at_10_5_1()
    {
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(49));
        Assert.Empty(_notes);
        await Run(t, TimeSpan.FromMinutes(11) + Tick);

        Assert.Equal(3, _notes.Count);
        Assert.Contains("in 10 minutes (session limit)", _notes[0].Message);
        Assert.Contains("in 5 minutes", _notes[1].Message);
        Assert.Contains("in 1 minute ", _notes[2].Message);
        Assert.Equal(1, Logoffs(2));
        await Run(t, TimeSpan.FromMinutes(2));
        Assert.Equal(1, Logoffs(2)); // only once
        Assert.Contains(_audit.Recent(), e => e.Category == "LimitLogoff");
    }

    [Fact]
    public async Task Active_basis_ignores_idle_and_locked_time()
    {
        _cfg.LimitBasis = LimitBasis.Active;
        _cfg.DefaultSessionLimitMinutes = 30;
        var t = Create();
        // 40 minutes idle (helper says 10 min idle each tick), then 10 minutes locked.
        await Run(t, TimeSpan.FromMinutes(40), () => _idle.Report(2, TimeSpan.FromMinutes(10)));
        t.OnSessionChange(SessionChangeKind.SessionLock, 2);
        await Run(t, TimeSpan.FromMinutes(10));
        var s = t.GetStatus().Single();
        Assert.Equal(0, s.UsedMinutes);
        Assert.Equal(0, Logoffs(2));

        t.OnSessionChange(SessionChangeKind.SessionUnlock, 2);
        await Run(t, TimeSpan.FromMinutes(31), () => _idle.Report(2, TimeSpan.Zero));
        Assert.Equal(1, Logoffs(2));
    }

    [Fact]
    public async Task Owner_is_exempt_when_configured()
    {
        _live = new() { new(1, Ids.Owner, "owner", "PC", "Active", _clock.UtcNow, false) };
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(90));
        Assert.Equal(0, Logoffs(1));
        Assert.True(t.GetStatus().Single().Exempt);
    }

    [Fact]
    public async Task Sleep_gaps_are_not_counted()
    {
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(30));
        _clock.UtcNow += TimeSpan.FromHours(3); // machine asleep
        await Run(t, TimeSpan.FromMinutes(20));
        Assert.InRange(t.GetStatus().Single().UsedMinutes, 49, 50.5);
        Assert.Equal(0, Logoffs(2));
    }

    [Fact]
    public async Task Daily_allowance_spans_sessions_and_survives_restart_via_store()
    {
        _cfg.SessionLimitEnabled = false;
        _cfg.DailyAllowances.Add(new DailyAllowance { Sid = Ids.OtherUser, Minutes = 60 });
        var store = new MemoryStore();

        var t1 = Create(store);
        await Run(t1, TimeSpan.FromMinutes(40));
        Assert.Equal(0, Logoffs(2));

        // Service restarts, user signs in again in a new session.
        _live = new() { new(5, Ids.OtherUser, "kid", "PC", "Active", _clock.UtcNow, false) };
        var t2 = Create(store);
        await Run(t2, TimeSpan.FromMinutes(21) + Tick);
        Assert.Equal(1, Logoffs(5));
        Assert.Equal("daily allowance", _audit.Recent().First(e => e.Category == "LimitLogoff").Message.Split(": ")[1].Replace(" used up.", ""));
    }

    [Fact]
    public async Task Daily_allowance_resets_after_local_midnight()
    {
        _cfg.SessionLimitEnabled = false;
        _cfg.DailyAllowances.Add(new DailyAllowance { Sid = Ids.OtherUser, Minutes = 60 });
        _clock.UtcNow = new DateTimeOffset(2026, 12, 12, 23, 30, 0, TimeSpan.Zero);
        _live = new() { new(2, Ids.OtherUser, "kid", "PC", "Active", _clock.UtcNow, false) };
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(50)); // 30 min on the 12th, 20 on the 13th
        var s = t.GetStatus().Single();
        Assert.InRange(s.DailyUsedMinutes!.Value, 19.5, 20.5);
        Assert.Equal(0, Logoffs(2));
    }

    [Fact]
    public async Task Extend_and_cancel()
    {
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(56));
        Assert.Equal(2, _notes.Count);
        var newEnd = t.Extend(2, TimeSpan.FromMinutes(30), Ids.Owner);
        Assert.NotNull(newEnd);
        Assert.InRange((newEnd!.Value - _clock.UtcNow).TotalMinutes, 33, 35);

        await Run(t, TimeSpan.FromMinutes(30));
        Assert.Equal(0, Logoffs(2));
        Assert.True(_notes.Count > 2, "warnings fire again before the new deadline");

        Assert.True(t.Cancel(2, Ids.Owner));
        await Run(t, TimeSpan.FromMinutes(30));
        Assert.Equal(0, Logoffs(2));
        Assert.Null(t.Extend(99, TimeSpan.FromMinutes(5), Ids.Owner));
    }

    [Fact]
    public async Task Picks_up_running_session_from_logon_time()
    {
        _live = new() { new(2, Ids.OtherUser, "kid", "PC", "Active", _clock.UtcNow - TimeSpan.FromMinutes(58), false) };
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(3));
        Assert.Equal(1, Logoffs(2));
    }

    [Fact]
    public async Task Per_user_override_and_exemption()
    {
        _cfg.PerUserLimits.Add(new PerUserLimit { Sid = Ids.OtherUser, Minutes = 20, Enabled = true });
        var t = Create();
        await Run(t, TimeSpan.FromMinutes(21));
        Assert.Equal(1, Logoffs(2));

        _cfg.PerUserLimits[0].Enabled = false;
        var t2 = Create();
        _live = new() { new(7, Ids.OtherUser, "kid", "PC", "Active", _clock.UtcNow, false) };
        await Run(t2, TimeSpan.FromMinutes(90));
        Assert.Equal(0, Logoffs(7));
    }

    private sealed class MemoryStore : ILimitStateStore
    {
        private Dictionary<DailyUsageKey, DailyUsage> _data = new();
        public Dictionary<DailyUsageKey, DailyUsage> Load() => _data.ToDictionary(k => k.Key,
            v => new DailyUsage { LoggedIn = v.Value.LoggedIn, Active = v.Value.Active });
        public void Save(IReadOnlyDictionary<DailyUsageKey, DailyUsage> state) => _data = state.ToDictionary(k => k.Key,
            v => new DailyUsage { LoggedIn = v.Value.LoggedIn, Active = v.Value.Active });
    }
}

public class ScheduleTests
{
    private static readonly TimeZoneInfo NewYork = TimeZoneInfo.FindSystemTimeZoneById("America/New_York");

    [Fact]
    public void Next_daily_and_weekday_occurrences()
    {
        var s = new ScheduleConfig { Time = "22:30" };
        var after = new DateTimeOffset(2026, 12, 12, 23, 0, 0, TimeSpan.Zero); // 18:00 New York
        Assert.Equal(new DateTimeOffset(2026, 12, 13, 3, 30, 0, TimeSpan.Zero), ScheduleCalculator.Next(s, after, NewYork));

        s.Days = new() { DayOfWeek.Monday };          // Dec 12 2026 is a Saturday
        Assert.Equal(new DateTimeOffset(2026, 12, 15, 3, 30, 0, TimeSpan.Zero), ScheduleCalculator.Next(s, after, NewYork));
    }

    [Fact]
    public void One_off_in_the_past_never_fires()
    {
        var s = new ScheduleConfig { Time = "08:00", OnceOn = "2026-12-01" };
        Assert.Null(ScheduleCalculator.Next(s, new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero), NewYork));
    }

    [Fact]
    public void Spring_forward_gap_runs_at_first_valid_minute()
    {
        // 2026-03-08 02:30 doesn't exist in New York; clocks jump 02:00 -> 03:00 EDT (07:00Z).
        var s = new ScheduleConfig { Time = "02:30", OnceOn = "2026-03-08" };
        Assert.Equal(new DateTimeOffset(2026, 3, 8, 7, 0, 0, TimeSpan.Zero),
            ScheduleCalculator.Next(s, new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero), NewYork));
    }

    [Fact]
    public void Fall_back_ambiguous_time_runs_once_at_first_occurrence()
    {
        // 2026-11-01 01:30 happens twice; the first is EDT (UTC-4) = 05:30Z.
        var s = new ScheduleConfig { Time = "01:30" };
        var first = ScheduleCalculator.Next(s, new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero), NewYork);
        Assert.Equal(new DateTimeOffset(2026, 11, 1, 5, 30, 0, TimeSpan.Zero), first);
        // After the first run the next one is the following day, not the repeated hour.
        Assert.Equal(new DateTimeOffset(2026, 11, 2, 6, 30, 0, TimeSpan.Zero), ScheduleCalculator.Next(s, first!.Value, NewYork));
    }

    [Fact]
    public async Task Runner_queues_each_occurrence_once_with_warning_lead_and_audits_conflicts()
    {
        var clock = new FakeClock { UtcNow = new DateTimeOffset(2026, 12, 12, 3, 15, 0, TimeSpan.Zero) };
        var cfg = new PowerGuardConfig { OwnerSid = Ids.Owner };
        cfg.Schedules.Add(new ScheduleConfig { Id = "s1", Time = "22:30", Action = PowerAction.LogoffAll }); // 03:30Z
        var audit = new InMemoryAuditLog();
        var sessions = new Mock<ISessionManager>();
        sessions.Setup(s => s.GetSessionsAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new List<SessionInfo>());
        using var actions = new ActionCoordinator(sessions.Object, Mock.Of<IPowerManager>(), Mock.Of<INotifier>(), audit, clock,
            () => cfg, (_, ct) => Task.Delay(Timeout.Infinite, ct));
        var runner = new ScheduleRunner(actions, audit, clock, () => cfg, NewYork);

        clock.UtcNow = new DateTimeOffset(2026, 12, 12, 3, 15, 0, TimeSpan.Zero); // 15 min before: outside 11-min lead
        await runner.TickAsync();
        Assert.Null(actions.Pending);

        clock.UtcNow = new DateTimeOffset(2026, 12, 12, 3, 20, 0, TimeSpan.Zero); // 10 min before
        await runner.TickAsync();
        Assert.Equal(new DateTimeOffset(2026, 12, 12, 3, 30, 0, TimeSpan.Zero), actions.Pending!.DeadlineUtc);
        Assert.StartsWith("Schedule s1", actions.Pending.Source);

        await runner.TickAsync(); // same occurrence: not queued again, no conflict audit
        Assert.DoesNotContain(audit.Recent(), e => e.Category == "ScheduleSkipped");

        cfg.Schedules.Add(new ScheduleConfig { Id = "s2", Time = "22:25", Action = PowerAction.Shutdown });
        await runner.TickAsync();
        Assert.Contains(audit.Recent(), e => e.Category == "ScheduleSkipped" && e.Message.Contains("s2"));
    }
}
