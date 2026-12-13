using PowerGuard.Core.Models;

namespace PowerGuard.Core.Abstractions;

/// <summary>Restricts a folder or file to SYSTEM + the owner (Win32 ACLs on Windows).</summary>
public interface IFileAclManager
{
    /// <summary>Creates the directory if needed and applies a protected SYSTEM + owner DACL to it and its contents.</summary>
    void SecureDirectory(string path, string ownerSid);

    /// <summary>Applies a protected SYSTEM + owner DACL to a single file.</summary>
    void SecureFile(string path, string ownerSid);
}

/// <summary>Records security-relevant events (Event Log + rolling file + audit table).</summary>
public interface IAuditLog
{
    void Write(AuditEntry entry);
    IReadOnlyList<AuditEntry> Recent(int max = 500);
}

/// <summary>Enumerates and manipulates Windows logon sessions (WTS APIs).</summary>
public interface ISessionManager
{
    Task<IReadOnlyList<SessionInfo>> GetSessionsAsync(CancellationToken ct = default);
    Task LogoffAsync(int sessionId, bool wait, CancellationToken ct = default);
    Task<bool> SendMessageAsync(int sessionId, string title, string message, TimeSpan timeout, CancellationToken ct = default);
}

/// <summary>System power operations (InitiateShutdownW, SetSuspendState, ...).</summary>
public interface IPowerManager
{
    Task ShutdownAsync(bool restart, bool force, TimeSpan grace, string reason, CancellationToken ct = default);
    Task<bool> AbortShutdownAsync(CancellationToken ct = default);
    Task SuspendAsync(bool hibernate, CancellationToken ct = default);
    Task LockSessionAsync(int sessionId, CancellationToken ct = default);
}

/// <summary>Per-session idle time, supplied by the session helper (GetLastInputInfo).</summary>
public interface IIdleMonitor
{
    /// <summary>Idle time for the session, or null when no helper has reported yet.</summary>
    TimeSpan? GetIdleTime(int sessionId);
}

/// <summary>Append-only usage store (SQLite at %ProgramData%\PowerGuard\usage.db).</summary>
public interface IUsageStore
{
    /// <summary>Appends events in one transaction, extending the hash chain.</summary>
    Task AppendAsync(IEnumerable<UsageEvent> events, CancellationToken ct = default);

    /// <summary>Recomputes the whole hash chain.</summary>
    Task<HashChainResult> VerifyAsync(CancellationToken ct = default);

    /// <summary>Raw events with timestamps in [fromUtc, toUtc).</summary>
    Task<IReadOnlyList<Usage.RawEventRow>> ReadEventsAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default);

    Task<DateTimeOffset?> GetHeartbeatAsync(CancellationToken ct = default);
    Task SetHeartbeatAsync(DateTimeOffset utc, CancellationToken ct = default);

    Task AppendAppSamplesAsync(IEnumerable<Usage.AppSample> samples, CancellationToken ct = default);
    Task<IReadOnlyList<Usage.AppUsageTotal>> GetAppUsageAsync(DateOnly from, DateOnly to, string? userSid, CancellationToken ct = default);

    /// <summary>Stores derived sessions and daily summaries as a new revision (rows are never edited).</summary>
    Task SaveDerivedAsync(Usage.UsageReport report, TimeZoneInfo tz, CancellationToken ct = default);
}

/// <summary>Provides the current time; lets tests control the clock.</summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public static readonly SystemClock Instance = new();
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

/// <summary>Translates between account names (DOMAIN\user) and SIDs.</summary>
public interface IAccountResolver
{
    /// <summary>Resolves "DOMAIN\user", "user" or a SID string to a user account SID and display name.</summary>
    bool TryResolveUser(string account, out string sid, out string displayName);

    /// <summary>Display name for a SID, or null if it can't be translated.</summary>
    string? TryGetName(string sid);
}

/// <summary>Shows a message in a user session (toast via the session helper, WTSSendMessage fallback).</summary>
public interface INotifier
{
    Task NotifyAsync(int sessionId, string title, string message, CancellationToken ct = default);
}
