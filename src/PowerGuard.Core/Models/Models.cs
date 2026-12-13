namespace PowerGuard.Core.Models;

public sealed record SessionInfo(
    int SessionId,
    string? UserSid,
    string? UserName,
    string? Domain,
    string State,
    DateTimeOffset? LogonTimeUtc,
    bool IsRemote);

public enum AuditSeverity { Info, Warning, Error }

public sealed record AuditEntry(
    DateTimeOffset TimestampUtc,
    string Category,
    string Message,
    AuditSeverity Severity = AuditSeverity.Info,
    string? CallerSid = null,
    int? CallerProcessId = null,
    string? Command = null);

public sealed record UsageEvent(
    DateTimeOffset TimestampUtc,
    TimeSpan LocalOffset,
    string EventType,
    string? UserSid,
    string? UserName,
    int? SessionId,
    string? Detail);

public sealed record HashChainResult(bool Verified, long RowCount, long? BrokenAtRow, string? Reason);
