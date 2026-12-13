using System.Text.Json.Nodes;
using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Ipc.Handlers;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;
using PowerGuard.Core.Usage;

namespace PowerGuard.Tests;

public class EventHubTests
{
    [Fact]
    public async Task Subscribers_receive_events_until_disposed()
    {
        var hub = new EventHub();
        var a = hub.Subscribe();
        var b = hub.Subscribe();
        hub.Publish(EventNames.ActionPending, new JsonObject { ["x"] = 1 });
        Assert.Equal(EventNames.ActionPending, (await a.Reader.ReadAsync()).Event);
        Assert.Equal(1, (await b.Reader.ReadAsync()).Data!["x"]!.GetValue<int>());

        b.Dispose();
        Assert.Equal(1, hub.SubscriberCount);
        hub.Publish(EventNames.ConfigChanged, null);
        Assert.True(a.Reader.TryRead(out _));
        Assert.False(b.Reader.TryRead(out _));
    }

    [Fact]
    public void Slow_subscriber_keeps_only_the_newest_events()
    {
        var hub = new EventHub();
        using var s = hub.Subscribe();
        for (int i = 0; i < 100; i++) hub.Publish("e", new JsonObject { ["i"] = i });
        var seen = new List<int>();
        while (s.Reader.TryRead(out var e)) seen.Add(e.Data!["i"]!.GetValue<int>());
        Assert.Equal(64, seen.Count);
        Assert.Equal(99, seen[^1]);
    }
}

public class IdleTrackerTests
{
    [Fact]
    public void Idle_grows_between_reports_and_expires_when_helper_goes_quiet()
    {
        var clock = new FakeClock();
        var t = new IdleTracker(clock);
        Assert.Null(t.GetIdleTime(1));

        t.Report(1, TimeSpan.FromSeconds(30));
        clock.UtcNow += TimeSpan.FromSeconds(10);
        Assert.Equal(TimeSpan.FromSeconds(40), t.GetIdleTime(1));

        t.Report(1, TimeSpan.Zero); // user touched the mouse
        Assert.Equal(TimeSpan.Zero, t.GetIdleTime(1));

        clock.UtcNow += IdleTracker.StaleAfter + TimeSpan.FromSeconds(1);
        Assert.Null(t.GetIdleTime(1));

        t.Report(2, TimeSpan.FromMinutes(1));
        t.Forget(2);
        Assert.Null(t.GetIdleTime(2));
    }
}

public class ExtendTests
{
    private readonly FakeClock _clock = new();

    private ActionCoordinator Create(Func<Task>? gate = null)
    {
        var sessions = new Mock<ISessionManager>();
        sessions.Setup(s => s.GetSessionsAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(new List<SessionInfo> { new(1, Ids.Owner, "owner", "PC", "Active", null, false) });
        return new ActionCoordinator(sessions.Object, Mock.Of<IPowerManager>(), Mock.Of<INotifier>(), new InMemoryAuditLog(),
            _clock, () => new PowerGuardConfig { OwnerSid = Ids.Owner },
            async (d, ct) =>
            {
                if (gate is not null) await gate();
                ct.ThrowIfCancellationRequested();
                _clock.UtcNow += d;
            });
    }

    [Fact]
    public async Task Extend_moves_the_deadline_and_the_countdown_honours_it()
    {
        var release = new TaskCompletionSource();
        using var c = Create(() => release.Task);
        var p = await c.ScheduleAsync(new ActionRequest(PowerAction.Shutdown, TimeSpan.FromMinutes(5), false, null, "Manual", Ids.Owner));
        var extended = c.Extend(TimeSpan.FromMinutes(15), Ids.Owner)!;
        Assert.Equal(p.Id, extended.Id);
        Assert.Equal(p.DeadlineUtc.AddMinutes(15), extended.DeadlineUtc);

        var start = _clock.UtcNow;
        release.SetResult();
        await c.Runner;
        Assert.True(_clock.UtcNow - start >= TimeSpan.FromMinutes(20));
    }

    [Fact]
    public void Extend_without_pending_returns_null() => Assert.Null(Create().Extend(TimeSpan.FromMinutes(5), Ids.Owner));

    [Fact]
    public async Task Extend_handler_validates_minutes_and_reports_missing_action()
    {
        using var c = Create();
        var h = new ActionExtendHandler(c);
        RequestContext Ctx(int minutes) => new(Ids.Caller(Ids.Owner),
            new IpcRequest { Command = Commands.ActionExtend, Args = new JsonObject { ["minutes"] = minutes } });

        Assert.Equal(IpcErrorCodes.BadRequest, (await Assert.ThrowsAsync<IpcCommandException>(() => h.HandleAsync(Ctx(0), default))).Code);
        Assert.Equal(IpcErrorCodes.NotFound, (await Assert.ThrowsAsync<IpcCommandException>(() => h.HandleAsync(Ctx(15), default))).Code);
    }
}
