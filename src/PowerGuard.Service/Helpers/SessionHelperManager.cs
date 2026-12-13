using System.Collections.Concurrent;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Usage;
using PowerGuard.Service.Win32;

namespace PowerGuard.Service.Helpers;

/// <summary>Locks a session from inside it (LockWorkStation via the helper).</summary>
public interface ISessionLocker
{
    Task LockAsync(int sessionId, CancellationToken ct);
}

/// <summary>
/// Keeps one helper running in every signed-in session. Helpers report idle time (and, when
/// enabled, the foreground app), show warnings, and lock the workstation on request.
/// </summary>
public sealed class SessionHelperManager : BackgroundService, INotifier, ISessionLocker
{
    private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(30);

    private readonly HelperLauncher _launcher;
    private readonly ISessionManager _sessions;
    private readonly WtsNotifier _fallback;
    private readonly IdleTracker _idle;
    private readonly ConfigStore _config;
    private readonly ILogger<SessionHelperManager> _log;
    private readonly ConcurrentDictionary<int, HelperConnection> _helpers = new();
    private CancellationToken _stopping;

    public SessionHelperManager(HelperLauncher launcher, ISessionManager sessions, WtsNotifier fallback, IdleTracker idle,
        ConfigStore config, ISystemEventSource events, ILogger<SessionHelperManager> log)
    {
        _launcher = launcher;
        _sessions = sessions;
        _fallback = fallback;
        _idle = idle;
        _config = config;
        _log = log;
        events.SessionChanged += OnSessionChanged;
        config.Changed += cfg =>
        {
            foreach (var h in _helpers.Values) _ = h.SendAsync(ConfigureMessage(cfg), CancellationToken.None);
        };
    }

    /// <summary>Raised for every helper report (Phase 5 records foreground samples from it).</summary>
    public event Action<int, HelperMessage>? Reported;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _stopping = stoppingToken;
        if (!_launcher.HelperExists)
        {
            _log.LogWarning("Session helper not found; idle detection and toasts fall back to WTSSendMessage.");
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await SweepAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning(ex, "Helper sweep failed");
            }
            await Task.Delay(SweepInterval, stoppingToken).ConfigureAwait(false);
        }

        foreach (var h in _helpers.Values) await h.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Starts helpers for user sessions that lack a live one; drops helpers of ended sessions.</summary>
    private async Task SweepAsync(CancellationToken ct)
    {
        var live = (await _sessions.GetSessionsAsync(ct).ConfigureAwait(false))
            .Where(s => s.SessionId != 0 && !string.IsNullOrEmpty(s.UserName))
            .Select(s => s.SessionId)
            .ToHashSet();

        foreach (var (id, helper) in _helpers)
        {
            if (!live.Contains(id) || helper.HasExited)
            {
                await RemoveAsync(id).ConfigureAwait(false);
            }
        }
        foreach (var id in live) EnsureHelper(id);
    }

    private void OnSessionChanged(SessionChangeKind kind, int sessionId)
    {
        switch (kind)
        {
            case SessionChangeKind.SessionLogon:
            case SessionChangeKind.ConsoleConnect:
            case SessionChangeKind.RemoteConnect:
            case SessionChangeKind.SessionUnlock:
                if (_launcher.HelperExists) EnsureHelper(sessionId);
                break;
            case SessionChangeKind.SessionLogoff:
                _ = RemoveAsync(sessionId);
                break;
        }
    }

    private void EnsureHelper(int sessionId)
    {
        if (_helpers.TryGetValue(sessionId, out var existing) && !existing.HasExited) return;
        try
        {
            var process = _launcher.Launch(sessionId);
            var conn = new HelperConnection(process, this);
            _helpers[sessionId] = conn;
            _ = conn.SendAsync(ConfigureMessage(_config.Snapshot()), _stopping);
            conn.Start(_stopping);
            _log.LogInformation("Started session helper in session {Session} (pid {Pid})", sessionId, process.Process.Id);
        }
        catch (Exception ex)
        {
            // Common right after logon before the user token exists; the next sweep retries.
            _log.LogDebug(ex, "Could not start helper in session {Session}", sessionId);
        }
    }

    private async Task RemoveAsync(int sessionId)
    {
        _idle.Forget(sessionId);
        if (_helpers.TryRemove(sessionId, out var h)) await h.DisposeAsync().ConfigureAwait(false);
    }

    private static HelperMessage ConfigureMessage(PowerGuardConfig cfg) => new()
    {
        Type = HelperMessage.Configure,
        SampleForeground = cfg.UsageLogging.Enabled && cfg.UsageLogging.TrackForegroundApps,
        ReportSeconds = 10,
    };

    internal void OnReport(int sessionId, HelperMessage m)
    {
        if (m.Type != HelperMessage.Report) return;
        if (m.IdleMs is { } ms) _idle.Report(sessionId, TimeSpan.FromMilliseconds(Math.Max(0, ms)));
        Reported?.Invoke(sessionId, m);
    }

    public async Task NotifyAsync(int sessionId, string title, string message, CancellationToken ct = default)
    {
        if (_helpers.TryGetValue(sessionId, out var h) && !h.HasExited &&
            await h.SendAsync(new HelperMessage { Type = HelperMessage.Notify, Title = title, Message = message, Seconds = 30 }, ct)
                .ConfigureAwait(false))
            return;
        await _fallback.NotifyAsync(sessionId, title, message, ct).ConfigureAwait(false);
    }

    public async Task LockAsync(int sessionId, CancellationToken ct)
    {
        if (_helpers.TryGetValue(sessionId, out var h) && !h.HasExited &&
            await h.SendAsync(new HelperMessage { Type = HelperMessage.Lock }, ct).ConfigureAwait(false))
            return;
        if (!WindowsSessionManager.Disconnect(sessionId)) throw new System.ComponentModel.Win32Exception();
    }

    /// <summary>One helper: a read loop for reports plus a write lock for commands.</summary>
    private sealed class HelperConnection : IAsyncDisposable
    {
        private readonly HelperProcess _p;
        private readonly SessionHelperManager _owner;
        private readonly SemaphoreSlim _write = new(1, 1);

        public HelperConnection(HelperProcess p, SessionHelperManager owner)
        {
            _p = p;
            _owner = owner;
        }

        public bool HasExited
        {
            get
            {
                try { return _p.Process.HasExited; }
                catch (InvalidOperationException) { return true; }
            }
        }

        public void Start(CancellationToken ct) => _ = Task.Run(async () =>
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    var m = await IpcFraming.ReadAsync<HelperMessage>(_p.FromHelper, ct).ConfigureAwait(false);
                    if (m is null) break;
                    _owner.OnReport(_p.SessionId, m);
                }
            }
            catch (Exception ex) when (ex is IOException or IpcProtocolException or OperationCanceledException or ObjectDisposedException)
            {
            }
        }, ct);

        public async Task<bool> SendAsync(HelperMessage m, CancellationToken ct)
        {
            await _write.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await IpcFraming.WriteAsync(_p.ToHelper, m, ct).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                return false;
            }
            finally
            {
                _write.Release();
            }
        }

        public async ValueTask DisposeAsync()
        {
            await SendAsync(new HelperMessage { Type = HelperMessage.Exit }, CancellationToken.None).ConfigureAwait(false);
            await _p.DisposeAsync().ConfigureAwait(false);
        }
    }
}
