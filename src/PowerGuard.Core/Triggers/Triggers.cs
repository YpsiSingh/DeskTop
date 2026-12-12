using PowerGuard.Core.Config;
using PowerGuard.Core.Limits;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Triggers;

/// <summary>Manual actions arrive over IPC; this trigger exists so they can be listed and audited uniformly.</summary>
public sealed class ManualTrigger : TriggerBase
{
    public ManualTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext context) { }
}

/// <summary>Fires once, "minutes" after it was enabled (or the service started).</summary>
public sealed class CountdownTrigger : TriggerBase
{
    private bool _fired;
    public CountdownTrigger(TriggerConfig c) : base(c) { }
    public override void Start(DateTimeOffset now) { base.Start(now); _fired = false; }

    protected override void EvaluateCore(TriggerContext ctx)
    {
        if (_fired || ctx.Now - StartedAt < Minutes()) return;
        _fired = true;
        Fire($"countdown of {Num("minutes")} min elapsed");
    }
}

/// <summary>One-off or recurring clock time: parameters time (HH:mm), days ("Mon,Tue"), onceOn.</summary>
public sealed class ScheduledTrigger : TriggerBase
{
    private DateTimeOffset? _next;
    public ScheduledTrigger(TriggerConfig c) : base(c) { }

    private ScheduleConfig AsSchedule() => new()
    {
        Time = Str("time") ?? "",
        OnceOn = Str("onceOn"),
        Days = (Str("days") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(d => Enum.GetValues<DayOfWeek>().First(x => x.ToString().StartsWith(d, StringComparison.OrdinalIgnoreCase)))
            .ToList(),
    };

    public override void Start(DateTimeOffset now) { base.Start(now); _next = null; }

    protected override void EvaluateCore(TriggerContext ctx)
    {
        _next ??= ScheduleCalculator.Next(AsSchedule(), StartedAt, ctx.TimeZone);
        if (_next is not { } at || ctx.Now < at) return;
        Fire($"scheduled time {Str("time")} reached");
        _next = ScheduleCalculator.Next(AsSchedule(), at, ctx.TimeZone);
    }
}

/// <summary>A session has been signed in (per limitBasis) for "minutes".</summary>
public sealed class SessionDurationTrigger : TriggerBase
{
    public SessionDurationTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        foreach (var l in ctx.Limits.Where(l => !l.Exempt && l.UsedMinutes >= Num("minutes")))
            Fire($"{l.UserName} has used {l.UsedMinutes:0} min this session", l.SessionId);
    }
}

/// <summary>A user's total for today has reached "minutes".</summary>
public sealed class DailyAllowanceTrigger : TriggerBase
{
    public DailyAllowanceTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        foreach (var l in ctx.Limits.Where(l => !l.Exempt && (l.DailyUsedMinutes ?? l.UsedMinutes) >= Num("minutes")))
            Fire($"{l.UserName} has used {(l.DailyUsedMinutes ?? l.UsedMinutes):0} min today", l.SessionId);
    }
}

/// <summary>No input in any signed-in session for "minutes" (no sessions at all counts as idle).</summary>
public sealed class SystemIdleTrigger : TriggerBase
{
    public SystemIdleTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        var threshold = Minutes();
        var users = ctx.UserSessions.ToList();
        if (users.Count == 0)
        {
            if (Held("empty", true, threshold, ctx.Now)) Fire($"nobody signed in for {threshold.TotalMinutes:0} min");
            return;
        }
        Held("empty", false, threshold, ctx.Now);

        bool SessionIdle(SessionInfo s) =>
            (ctx.LockedSince.TryGetValue(s.SessionId, out var since) && ctx.Now - since >= threshold)
            || (s.State == "Disconnected" && Held($"d{s.SessionId}", true, threshold, ctx.Now))
            || ctx.Idle.GetIdleTime(s.SessionId) is { } t && t >= threshold;

        if (users.All(SessionIdle)) Fire($"system idle for {threshold.TotalMinutes:0} min");
    }
}

/// <summary>On battery and at or below "percent".</summary>
public sealed class BatteryLowTrigger : TriggerBase
{
    public BatteryLowTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        if (ctx.Probe.GetBattery() is { OnBattery: true } b && b.Percent <= Num("percent"))
            Fire($"battery at {b.Percent}% on battery power");
    }
}

/// <summary>CPU below "percent" for "minutes" (e.g. a render finished).</summary>
public sealed class CpuLowTrigger : TriggerBase
{
    private (TimeSpan Idle, TimeSpan Kernel, TimeSpan User)? _last;
    public CpuLowTrigger(TriggerConfig c) : base(c) { }
    public override void Start(DateTimeOffset now) { base.Start(now); _last = null; }

    protected override void EvaluateCore(TriggerContext ctx)
    {
        var now = ctx.Probe.GetCpuTimes();
        if (_last is not { } prev) { _last = now; return; }
        _last = now;
        var idle = (now.Idle - prev.Idle).Ticks;
        var total = (now.Kernel - prev.Kernel + now.User - prev.User).Ticks; // kernel time includes idle
        if (total <= 0) return;
        var busy = 100.0 * (total - idle) / total;
        if (Held("cpu", busy < Num("percent"), Minutes(), ctx.Now))
            Fire($"CPU below {Num("percent")}% for {Num("minutes")} min");
    }
}

/// <summary>A watched process ("process", e.g. ffmpeg or setup.exe) was running and has exited.</summary>
public sealed class ProcessExitTrigger : TriggerBase
{
    private bool _seen;
    public ProcessExitTrigger(TriggerConfig c) : base(c) { }
    public override void Start(DateTimeOffset now) { base.Start(now); _seen = false; }

    protected override void EvaluateCore(TriggerContext ctx)
    {
        var name = Path.GetFileNameWithoutExtension(Str("process") ?? "");
        if (ctx.Probe.IsProcessRunning(name)) { _seen = true; return; }
        if (!_seen) return;
        _seen = false;
        Fire($"{name} exited");
    }
}

public sealed class NetworkDisconnectedTrigger : TriggerBase
{
    public NetworkDisconnectedTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        if (Held("net", !ctx.Probe.IsNetworkAvailable(), Minutes(), ctx.Now))
            Fire($"network disconnected for {Num("minutes")} min");
    }
}

/// <summary>Download rate below "kbps" KB/s for "minutes" (e.g. a download finished).</summary>
public sealed class NetworkSlowTrigger : TriggerBase
{
    private (long Bytes, DateTimeOffset At)? _last;
    public NetworkSlowTrigger(TriggerConfig c) : base(c) { }
    public override void Start(DateTimeOffset now) { base.Start(now); _last = null; }

    protected override void EvaluateCore(TriggerContext ctx)
    {
        var bytes = ctx.Probe.GetBytesReceived();
        if (_last is not { } prev || ctx.Now <= prev.At) { _last = (bytes, ctx.Now); return; }
        _last = (bytes, ctx.Now);
        var kbps = Math.Max(0, bytes - prev.Bytes) / 1024.0 / (ctx.Now - prev.At).TotalSeconds;
        if (Held("rate", kbps < Num("kbps"), Minutes(), ctx.Now))
            Fire($"download rate below {Num("kbps")} KB/s for {Num("minutes")} min");
    }
}

/// <summary>A remote desktop session has been disconnected for "minutes": log that session off.</summary>
public sealed class RemoteDisconnectedTrigger : TriggerBase
{
    public RemoteDisconnectedTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        foreach (var s in ctx.UserSessions)
            if (Held($"s{s.SessionId}", s.IsRemote && s.State == "Disconnected", Minutes(), ctx.Now))
                Fire($"remote session of {s.UserName} disconnected for {Num("minutes")} min", s.SessionId);
    }
}

/// <summary>A workstation has been locked for "minutes": log that user off.</summary>
public sealed class WorkstationLockedTrigger : TriggerBase
{
    public WorkstationLockedTrigger(TriggerConfig c) : base(c) { }
    protected override void EvaluateCore(TriggerContext ctx)
    {
        foreach (var s in ctx.UserSessions)
            if (ctx.LockedSince.TryGetValue(s.SessionId, out var since) && ctx.Now - since >= Minutes())
                Fire($"{s.UserName} locked for {(ctx.Now - since).TotalMinutes:0} min", s.SessionId);
    }
}

/// <summary>Creates triggers by type. Register more factories here to plug in new triggers.</summary>
public static class TriggerFactory
{
    private static readonly Dictionary<TriggerType, Func<TriggerConfig, ITrigger>> Factories = new()
    {
        [TriggerType.Manual] = c => new ManualTrigger(c),
        [TriggerType.Countdown] = c => new CountdownTrigger(c),
        [TriggerType.Scheduled] = c => new ScheduledTrigger(c),
        [TriggerType.SessionDuration] = c => new SessionDurationTrigger(c),
        [TriggerType.DailyAllowance] = c => new DailyAllowanceTrigger(c),
        [TriggerType.SystemIdle] = c => new SystemIdleTrigger(c),
        [TriggerType.BatteryLow] = c => new BatteryLowTrigger(c),
        [TriggerType.CpuLow] = c => new CpuLowTrigger(c),
        [TriggerType.ProcessExit] = c => new ProcessExitTrigger(c),
        [TriggerType.NetworkDisconnected] = c => new NetworkDisconnectedTrigger(c),
        [TriggerType.NetworkSlow] = c => new NetworkSlowTrigger(c),
        [TriggerType.RemoteDisconnected] = c => new RemoteDisconnectedTrigger(c),
        [TriggerType.WorkstationLocked] = c => new WorkstationLockedTrigger(c),
    };

    public static void Register(TriggerType type, Func<TriggerConfig, ITrigger> factory) => Factories[type] = factory;

    public static ITrigger Create(TriggerConfig config) =>
        Factories.TryGetValue(config.Type, out var f) ? f(config) : throw new NotSupportedException($"No trigger for {config.Type}.");
}
