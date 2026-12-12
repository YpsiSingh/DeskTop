using System.Text.Json.Nodes;
using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Ipc.Handlers;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;

namespace PowerGuard.Tests;

public class ActionCoordinatorTests
{
    private readonly FakeClock _clock = new();
    private readonly Mock<ISessionManager> _sessions = new();
    private readonly Mock<IPowerManager> _power = new();
    private readonly List<(int Session, string Message)> _notes = new();
    private readonly InMemoryAuditLog _audit = new();
    private readonly PowerGuardConfig _config = new() { OwnerSid = Ids.Owner };
    private readonly List<TimeSpan> _sleeps = new();

    public ActionCoordinatorTests()
    {
        _sessions.Setup(s => s.GetSessionsAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new List<SessionInfo>
        {
            new(0, null, null, null, "Disconnected", null, false),                  // services session
            new(1, Ids.Owner, "owner", "PC", "Active", _clock.UtcNow, false),
            new(2, Ids.OtherUser, "kid", "PC", "Active", _clock.UtcNow, false),
            new(3, Ids.OtherUser, "kid", "PC", "Disconnected", _clock.UtcNow, true),
            new(65536, null, null, null, "Listen", null, false),                    // RDP listener
        });
    }

    /// <summary>Delay that advances the fake clock instantly; <paramref name="jump"/> simulates sleep.</summary>
    private ActionCoordinator Create(Func<TimeSpan, TimeSpan>? jump = null, bool block = false)
    {
        var notifier = new Mock<INotifier>();
        notifier.Setup(n => n.NotifyAsync(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Callback<int, string, string, CancellationToken>((s, _, m, _) => { lock (_notes) _notes.Add((s, m)); })
            .Returns(Task.CompletedTask);
        return new ActionCoordinator(_sessions.Object, _power.Object, notifier.Object, _audit, _clock, () => _config,
            async (d, ct) =>
            {
                if (block) await Task.Delay(Timeout.Infinite, ct);
                ct.ThrowIfCancellationRequested();
                _sleeps.Add(d);
                _clock.UtcNow += jump?.Invoke(d) ?? d;
            });
    }

    private static ActionRequest Req(PowerAction a, int minutes, ActionTarget? t = null, bool force = false, bool silent = false) =>
        new(a, TimeSpan.FromMinutes(minutes), force, t, "Manual", Ids.Owner, silent);

    [Fact]
    public async Task Countdown_warns_at_thresholds_then_shuts_down_once()
    {
        using var c = Create();
        var start = _clock.UtcNow;
        var p = await c.ScheduleAsync(Req(PowerAction.Shutdown, 10));
        Assert.Equal(start.AddMinutes(10), p.DeadlineUtc);
        await c.Runner;

        _power.Verify(x => x.ShutdownAsync(false, false, TimeSpan.FromSeconds(60), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Once);
        Assert.Null(c.Pending);
        Assert.True(_clock.UtcNow >= start.AddMinutes(10));
        Assert.True(_sleeps.All(s => s <= ActionCoordinator.MaxSleep), "re-checks the wall clock at least every 15 s");

        // Initial notice + T-5 + T-1 to each user session (1 and 2 and 3), nothing to session 0 or the listener.
        Assert.Equal(new[] { 1, 2, 3 }, _notes.Select(n => n.Session).Distinct().OrderBy(x => x));
        Assert.Equal(3, _notes.Count(n => n.Session == 1));
        Assert.Contains(_notes, n => n.Message.Contains("in 5 minutes"));
        Assert.Contains(_notes, n => n.Message.Contains("in 1 minute"));
        Assert.Contains(_audit.Recent(), e => e.Category == "ActionExecuted");
    }

    [Fact]
    public async Task Only_one_pending_action_at_a_time()
    {
        using var c = Create(block: true);
        await c.ScheduleAsync(Req(PowerAction.Restart, 5));
        await Assert.ThrowsAsync<ActionConflictException>(() => c.ScheduleAsync(Req(PowerAction.Shutdown, 1)));
    }

    [Fact]
    public async Task Cancel_stops_countdown_aborts_windows_shutdown_and_notifies()
    {
        using var c = Create(block: true);
        var p = await c.ScheduleAsync(Req(PowerAction.Shutdown, 30));
        ActionCompleted? done = null;
        c.Completed += x => done = x;

        Assert.Null(await c.CancelAsync("wrong-id", Ids.Owner));
        Assert.Equal(p.Id, (await c.CancelAsync(p.Id, Ids.Owner))!.Id);
        await c.Runner;

        Assert.Null(c.Pending);
        Assert.Equal(ActionOutcome.Cancelled, done!.Outcome);
        _power.Verify(x => x.AbortShutdownAsync(It.IsAny<CancellationToken>()), Times.Once);
        _power.Verify(x => x.ShutdownAsync(It.IsAny<bool>(), It.IsAny<bool>(), It.IsAny<TimeSpan>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        Assert.Contains(_notes, n => n.Message.Contains("cancelled"));
        Assert.Contains(_audit.Recent(), e => e.Category == "ActionCancelled");
    }

    [Fact]
    public async Task Countdown_spanning_sleep_fires_after_resume_with_one_catch_up_warning()
    {
        // The first wait "sleeps" the machine for 2 hours.
        bool slept = false;
        using var c = Create(jump: d => { if (slept) return d; slept = true; return TimeSpan.FromHours(2); });
        await c.ScheduleAsync(Req(PowerAction.Shutdown, 10));
        await c.Runner;

        _power.Verify(x => x.ShutdownAsync(false, false, It.IsAny<TimeSpan>(), It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Once);
        // Only the initial notice: past-due warnings are not replayed after the deadline has passed.
        Assert.Equal(1, _notes.Count(n => n.Session == 1));
    }

    [Fact]
    public async Task Logoff_user_by_name_hits_all_their_sessions()
    {
        _config.GracePeriodSeconds = 0;
        using var c = Create();
        await c.ScheduleAsync(Req(PowerAction.LogoffUser, 0, new ActionTarget(UserName: @"PC\kid")));
        await c.Runner;
        _sessions.Verify(s => s.LogoffAsync(2, false, It.IsAny<CancellationToken>()), Times.Once);
        _sessions.Verify(s => s.LogoffAsync(3, false, It.IsAny<CancellationToken>()), Times.Once);
        _sessions.Verify(s => s.LogoffAsync(1, It.IsAny<bool>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Logoff_all_skips_service_and_listener_sessions()
    {
        using var c = Create();
        await c.ScheduleAsync(Req(PowerAction.LogoffAll, 0, force: true));
        await c.Runner;
        foreach (var id in new[] { 1, 2, 3 })
            _sessions.Verify(s => s.LogoffAsync(id, false, It.IsAny<CancellationToken>()), Times.Once);
        _sessions.Verify(s => s.LogoffAsync(0, It.IsAny<bool>(), It.IsAny<CancellationToken>()), Times.Never);
        _sessions.Verify(s => s.LogoffAsync(65536, It.IsAny<bool>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Graceful_logoff_warns_and_waits_grace_period_force_does_not()
    {
        _config.GracePeriodSeconds = 60;
        using (var c = Create())
        {
            await c.ScheduleAsync(Req(PowerAction.LogoffUser, 0, new ActionTarget(SessionId: 2)));
            await c.Runner;
        }
        Assert.Contains(TimeSpan.FromSeconds(60), _sleeps);
        Assert.Contains(_notes, n => n.Session == 2 && n.Message.Contains("Save your work"));

        _sleeps.Clear();
        using (var c = Create())
        {
            await c.ScheduleAsync(Req(PowerAction.LogoffUser, 0, new ActionTarget(SessionId: 2), force: true));
            await c.Runner;
        }
        Assert.Empty(_sleeps);
    }

    [Fact]
    public async Task Unknown_target_fails_at_schedule_time()
    {
        using var c = Create();
        await Assert.ThrowsAsync<ActionTargetException>(() => c.ScheduleAsync(Req(PowerAction.LogoffUser, 5, new ActionTarget(UserName: "ghost"))));
        await Assert.ThrowsAsync<ActionTargetException>(() => c.ScheduleAsync(Req(PowerAction.LogoffUser, 5)));
        Assert.Null(c.Pending);
    }

    [Fact]
    public async Task Silent_actions_show_no_messages()
    {
        using var c = Create();
        await c.ScheduleAsync(Req(PowerAction.Sleep, 10, silent: true));
        await c.Runner;
        Assert.Empty(_notes);
        _power.Verify(x => x.SuspendAsync(false, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Failure_is_audited_and_clears_pending()
    {
        _power.Setup(x => x.SuspendAsync(true, It.IsAny<CancellationToken>())).ThrowsAsync(new InvalidOperationException("no hiberfile"));
        using var c = Create();
        await c.ScheduleAsync(Req(PowerAction.Hibernate, 0));
        await c.Runner;
        Assert.Null(c.Pending);
        Assert.Contains(_audit.Recent(), e => e.Category == "ActionFailed" && e.Message.Contains("no hiberfile"));
    }

    [Fact]
    public async Task Schedule_handler_maps_conflicts_and_defaults_lock_to_caller()
    {
        using var c = Create(block: true);
        var handler = new ActionScheduleHandler(c);
        var ctx = new RequestContext(Ids.Caller(Ids.OtherUser), new IpcRequest
        {
            Command = Commands.ActionSchedule,
            Args = new JsonObject { ["action"] = "Lock", ["delaySeconds"] = 30 },
        });
        var result = await handler.HandleAsync(ctx, default);
        Assert.Equal(Ids.OtherUser, c.Pending!.Target!.UserSid);
        Assert.NotNull(result!["pendingAction"]);

        var ex = await Assert.ThrowsAsync<IpcCommandException>(() => handler.HandleAsync(ctx, default));
        Assert.Equal(IpcErrorCodes.Conflict, ex.Code);

        var bad = new RequestContext(Ids.Caller(Ids.Owner), new IpcRequest { Command = Commands.ActionSchedule, Args = new JsonObject { ["action"] = "Explode" } });
        Assert.Equal(IpcErrorCodes.BadRequest, (await Assert.ThrowsAsync<IpcCommandException>(() => handler.HandleAsync(bad, default))).Code);
    }
}
