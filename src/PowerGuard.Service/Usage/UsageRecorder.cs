using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Threading.Channels;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Models;
using PowerGuard.Core.Usage;
using PowerGuard.Service.Helpers;
using PowerGuard.Service.Hosting;
using static PowerGuard.Core.Usage.UsageEventTypes;

namespace PowerGuard.Service.Usage;

/// <summary>
/// Captures system, session, activity and PowerGuard events into usage.db. Events are queued and
/// written in batches; a heartbeat every 60 s lets the next start close sessions after a crash.
/// </summary>
public sealed class UsageRecorder : BackgroundService
{
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan ActivityInterval = TimeSpan.FromSeconds(15);

    private readonly IUsageStore _store;
    private readonly ISessionManager _sessions;
    private readonly IIdleMonitor _idle;
    private readonly ConfigStore _config;
    private readonly ServicePaths _paths;
    private readonly IClock _clock;
    private readonly UsageQueryService _query;
    private readonly ILogger<UsageRecorder> _log;
    private readonly Channel<UsageEvent> _queue = Channel.CreateUnbounded<UsageEvent>();
    private readonly Channel<AppSample> _apps = Channel.CreateUnbounded<AppSample>();
    private readonly ConcurrentDictionary<int, (string? Sid, string? Name)> _users = new();
    private readonly ConcurrentDictionary<int, bool> _isIdle = new();
    private volatile bool _asleep;
    private volatile bool _nextShutdownIsRestart;
    private DateOnly _lastDerivedDay;

    public UsageRecorder(IUsageStore store, ISessionManager sessions, IIdleMonitor idle, ConfigStore config, ServicePaths paths,
        IClock clock, UsageQueryService query, ISystemEventSource system, ActionCoordinator actions, SessionHelperManager helpers,
        ILogger<UsageRecorder> log)
    {
        _store = store;
        _sessions = sessions;
        _idle = idle;
        _config = config;
        _paths = paths;
        _clock = clock;
        _query = query;
        _log = log;

        system.SessionChanged += OnSessionChanged;
        system.PowerChanged += OnPowerChanged;
        system.SystemShutdown += OnSystemShutdown;
        actions.Completed += c =>
        {
            if (c.Outcome == ActionOutcome.Executed && c.Action.Action == PowerAction.Restart) _nextShutdownIsRestart = true;
            if (c.Outcome == ActionOutcome.Executed && c.Action.Action == PowerAction.Hibernate) _hibernating = true;
        };
        helpers.Reported += OnHelperReport;
    }

    private volatile bool _hibernating;
    private bool Enabled => _config.Snapshot().UsageLogging.Enabled;

    /// <summary>Queues one event. Safe from any thread.</summary>
    public void Record(string type, string? sid = null, string? name = null, int? session = null, string? detail = null, DateTimeOffset? at = null)
    {
        if (!Enabled && type is not (Audit or Boot or Shutdown or Restart or UnexpectedShutdown)) return;
        var ts = at ?? _clock.UtcNow;
        _queue.Writer.TryWrite(new UsageEvent(ts, TimeZoneInfo.Local.GetUtcOffset(ts), type, sid, name, session, detail));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await RecordStartupAsync(stoppingToken).ConfigureAwait(false);

        var flush = FlushLoopAsync(stoppingToken);
        var heartbeat = Loop(HeartbeatInterval, async ct =>
        {
            await _store.SetHeartbeatAsync(_clock.UtcNow, ct).ConfigureAwait(false);
            await MaintainAsync(ct).ConfigureAwait(false);
        }, stoppingToken);
        var activity = Loop(ActivityInterval, _ => { SampleActivity(); return Task.CompletedTask; }, stoppingToken);
        await Task.WhenAll(flush, heartbeat, activity).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        Record(ServiceStop);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await DrainAsync(CancellationToken.None).ConfigureAwait(false);
        await _store.SetHeartbeatAsync(_clock.UtcNow, CancellationToken.None).ConfigureAwait(false);
        WriteCleanMarker();
    }

    private async Task RecordStartupAsync(CancellationToken ct)
    {
        var now = _clock.UtcNow;
        var lastHeartbeat = await _store.GetHeartbeatAsync(ct).ConfigureAwait(false);
        bool clean = File.Exists(_paths.CleanShutdownMarker);
        var bootTime = now - TimeSpan.FromMilliseconds(Environment.TickCount64);

        if (lastHeartbeat is { } hb && !clean)
        {
            bool saw6008 = HasUnexpectedShutdownEvent(hb);
            Record(UnexpectedShutdown, detail: string.Create(CultureInfo.InvariantCulture,
                $"No clean-shutdown marker; Event ID 6008 {(saw6008 ? "present" : "not found")}; detected {now:O}"), at: hb);
        }
        try { File.Delete(_paths.CleanShutdownMarker); } catch (IOException) { }

        if (lastHeartbeat is null || bootTime > lastHeartbeat)
            Record(Boot, detail: "System start", at: bootTime);
        Record(ServiceStart, detail: $"PowerGuard {PowerGuard.Core.Ipc.Handlers.ServiceInfo.Version}");

        // Sessions already signed in (service restarted, or started after logon).
        foreach (var s in await UserSessionsAsync(ct).ConfigureAwait(false))
        {
            _users[s.SessionId] = (s.UserSid, s.UserName);
            Record(Logon, s.UserSid, s.UserName, s.SessionId, "observed at service start", s.LogonTimeUtc ?? now);
        }
        await _store.SetHeartbeatAsync(now, ct).ConfigureAwait(false);
        _lastDerivedDay = _query.Today;
    }

    private static bool HasUnexpectedShutdownEvent(DateTimeOffset since)
    {
        try
        {
            var q = new EventLogQuery("System", PathType.LogName,
                $"*[System[(EventID=6008) and TimeCreated[@SystemTime>='{since.UtcDateTime:yyyy-MM-ddTHH:mm:ss}Z']]]");
            using var reader = new EventLogReader(q);
            using var e = reader.ReadEvent();
            return e is not null;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async void OnSessionChanged(SessionChangeKind kind, int sessionId)
    {
        try
        {
            var type = kind switch
            {
                SessionChangeKind.SessionLogon => Logon,
                SessionChangeKind.SessionLogoff => Logoff,
                SessionChangeKind.SessionLock => UsageEventTypes.Lock,
                SessionChangeKind.SessionUnlock => Unlock,
                SessionChangeKind.RemoteConnect => RemoteConnect,
                SessionChangeKind.RemoteDisconnect => RemoteDisconnect,
                SessionChangeKind.ConsoleConnect => ConsoleConnect,
                SessionChangeKind.ConsoleDisconnect => ConsoleDisconnect,
                _ => null,
            };
            if (type is null) return;
            var at = _clock.UtcNow;

            if (!_users.TryGetValue(sessionId, out var user) || type == Logon)
            {
                var s = (await _sessions.GetSessionsAsync().ConfigureAwait(false)).FirstOrDefault(x => x.SessionId == sessionId);
                if (s?.UserName is not null) user = (s.UserSid, s.UserName);
                _users[sessionId] = user;
            }
            Record(type, user.Sid, user.Name, sessionId, at: at);
            if (type == Logoff)
            {
                _users.TryRemove(sessionId, out _);
                _isIdle.TryRemove(sessionId, out _);
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Could not record session change {Kind} for {Session}", kind, sessionId);
        }
    }

    private void OnPowerChanged(PowerEventKind kind)
    {
        switch (kind)
        {
            case PowerEventKind.Suspend:
                _asleep = true;
                Record(_hibernating ? Hibernate : Sleep);
                _hibernating = false;
                _ = DrainAsync(CancellationToken.None); // get it on disk before the machine stops
                break;
            case PowerEventKind.ResumeAutomatic:
            case PowerEventKind.ResumeSuspend:
                if (!_asleep) break; // both resume notifications arrive; record one
                _asleep = false;
                Record(Resume, detail: kind.ToString());
                break;
        }
    }

    private void OnSystemShutdown()
    {
        Record(_nextShutdownIsRestart ? Restart : Shutdown);
        // SCM gives us a few seconds: write synchronously.
        DrainAsync(CancellationToken.None).GetAwaiter().GetResult();
        _store.SetHeartbeatAsync(_clock.UtcNow).GetAwaiter().GetResult();
        WriteCleanMarker();
    }

    private void OnHelperReport(int sessionId, HelperMessage m)
    {
        var cfg = _config.Snapshot().UsageLogging;
        if (!cfg.Enabled || !cfg.TrackForegroundApps || m.ForegroundApp is null) return;
        _users.TryGetValue(sessionId, out var user);
        var now = _clock.UtcNow;
        _apps.Writer.TryWrite(new AppSample(now, DateOnly.FromDateTime(now.ToLocalTime().DateTime), user.Sid, user.Name, sessionId,
            m.ForegroundApp, m.ForegroundTitle, 30));
    }

    /// <summary>Turns helper idle reports into ActiveStart / IdleStart transitions.</summary>
    private void SampleActivity()
    {
        if (_asleep) return;
        var threshold = TimeSpan.FromMinutes(_config.Snapshot().UsageLogging.IdleThresholdMinutes);
        var now = _clock.UtcNow;
        foreach (var (sessionId, user) in _users)
        {
            if (_idle.GetIdleTime(sessionId) is not { } idle) continue;
            bool idleNow = idle >= threshold;
            bool wasIdle = _isIdle.GetValueOrDefault(sessionId);
            if (idleNow == wasIdle) continue;
            _isIdle[sessionId] = idleNow;
            // Idle periods start at the last input; activity resumes at the latest input.
            Record(idleNow ? IdleStart : ActiveStart, user.Sid, user.Name, sessionId,
                detail: string.Create(CultureInfo.InvariantCulture, $"idle {idle.TotalSeconds:0}s"), at: now - idle);
        }
    }

    /// <summary>Nightly: store derived summaries for yesterday, archive completed months, purge old rows.</summary>
    private async Task MaintainAsync(CancellationToken ct)
    {
        var today = _query.Today;
        if (today == _lastDerivedDay) return;
        var yesterday = today.AddDays(-1);
        try
        {
            var report = await _query.QueryAsync(_lastDerivedDay < yesterday ? _lastDerivedDay : yesterday, yesterday, ct: ct).ConfigureAwait(false);
            await _store.SaveDerivedAsync(report, _query.TimeZone, ct).ConfigureAwait(false);
            if (_store is SqliteUsageStore sqlite)
            {
                var purged = await sqlite.ArchiveAndPurgeAsync(Path.Combine(_paths.Root, "archive"),
                    _config.Snapshot().UsageLogging.RetentionDays, _clock.UtcNow, ct).ConfigureAwait(false);
                if (purged > 0) Record(Audit, detail: $"Retention: {purged} raw events older than the retention period removed (archived).");
            }
            _lastDerivedDay = today;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogError(ex, "Nightly usage maintenance failed");
        }
    }

    private async Task FlushLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(FlushInterval, ct).ConfigureAwait(false);
                await DrainAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { _log.LogError(ex, "Writing usage events failed"); }
        }
    }

    private readonly SemaphoreSlim _drain = new(1, 1);

    private async Task DrainAsync(CancellationToken ct)
    {
        await _drain.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var batch = new List<UsageEvent>();
            while (batch.Count < 500 && _queue.Reader.TryRead(out var e)) batch.Add(e);
            if (batch.Count > 0) await _store.AppendAsync(batch, ct).ConfigureAwait(false);
            var apps = new List<AppSample>();
            while (apps.Count < 500 && _apps.Reader.TryRead(out var a)) apps.Add(a);
            if (apps.Count > 0) await _store.AppendAppSamplesAsync(apps, ct).ConfigureAwait(false);
        }
        finally
        {
            _drain.Release();
        }
    }

    private void WriteCleanMarker()
    {
        try { File.WriteAllText(_paths.CleanShutdownMarker, _clock.UtcNow.ToString("O", CultureInfo.InvariantCulture)); }
        catch (IOException ex) { _log.LogWarning(ex, "Could not write clean-shutdown marker"); }
    }

    private async Task<IEnumerable<SessionInfo>> UserSessionsAsync(CancellationToken ct) =>
        (await _sessions.GetSessionsAsync(ct).ConfigureAwait(false)).Where(s => s.SessionId != 0 && s.UserName is not null);

    private static async Task Loop(TimeSpan every, Func<CancellationToken, Task> body, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(every);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                try { await body(ct).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException) { _ = ex; }
            }
        }
        catch (OperationCanceledException) { }
    }
}

/// <summary>Writes PowerGuard's audit trail (actions, triggers, extensions, cancellations, rejections) into the chained log.</summary>
public sealed class UsageAuditLog : IAuditLog
{
    private readonly IAuditLog _inner;
    private readonly Lazy<UsageRecorder> _recorder;

    public UsageAuditLog(IAuditLog inner, Lazy<UsageRecorder> recorder)
    {
        _inner = inner;
        _recorder = recorder;
    }

    public void Write(AuditEntry entry)
    {
        _inner.Write(entry);
        _recorder.Value.Record(Audit, entry.CallerSid, null, null,
            $"{entry.Category}: {entry.Message}" + (entry.Command is null ? "" : $" [{entry.Command}]"), entry.TimestampUtc);
    }

    public IReadOnlyList<AuditEntry> Recent(int max = 500) => _inner.Recent(max);
}

/// <summary>Records every warning shown to a session.</summary>
public sealed class RecordingNotifier : INotifier
{
    private readonly INotifier _inner;
    private readonly Lazy<UsageRecorder> _recorder;

    public RecordingNotifier(INotifier inner, Lazy<UsageRecorder> recorder)
    {
        _inner = inner;
        _recorder = recorder;
    }

    public async Task NotifyAsync(int sessionId, string title, string message, CancellationToken ct = default)
    {
        await _inner.NotifyAsync(sessionId, title, message, ct).ConfigureAwait(false);
        _recorder.Value.Record(Warning, session: sessionId, detail: message);
    }
}
