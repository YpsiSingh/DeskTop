using PowerGuard.Core.Abstractions;

namespace PowerGuard.Service.Win32;

/// <summary>Phase 2 notifier: WTSSendMessage boxes. Phase 3 prefers toasts through the session helper.</summary>
public sealed class WtsNotifier : INotifier
{
    private readonly ISessionManager _sessions;
    private readonly ILogger<WtsNotifier> _log;

    public WtsNotifier(ISessionManager sessions, ILogger<WtsNotifier> log)
    {
        _sessions = sessions;
        _log = log;
    }

    public async Task NotifyAsync(int sessionId, string title, string message, CancellationToken ct = default)
    {
        try
        {
            if (!await _sessions.SendMessageAsync(sessionId, title, message, TimeSpan.FromSeconds(60), ct).ConfigureAwait(false))
                _log.LogWarning("Could not show a message in session {Session}", sessionId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "Notification to session {Session} failed", sessionId);
        }
    }
}
