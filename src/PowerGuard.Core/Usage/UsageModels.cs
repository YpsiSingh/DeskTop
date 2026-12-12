using System.Security.Cryptography;
using System.Text;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Usage;

/// <summary>RawEvents.Type values.</summary>
public static class UsageEventTypes
{
    // System
    public const string Boot = "Boot";
    public const string ServiceStart = "ServiceStart";
    public const string ServiceStop = "ServiceStop";
    public const string Shutdown = "Shutdown";
    public const string Restart = "Restart";
    public const string Sleep = "Sleep";
    public const string Hibernate = "Hibernate";
    public const string Resume = "Resume";
    public const string UnexpectedShutdown = "UnexpectedShutdown"; // Detail: last heartbeat (O format)

    // Session (SERVICE_CONTROL_SESSIONCHANGE)
    public const string Logon = "Logon";
    public const string Logoff = "Logoff";
    public const string Lock = "Lock";
    public const string Unlock = "Unlock";
    public const string RemoteConnect = "RemoteConnect";
    public const string RemoteDisconnect = "RemoteDisconnect";
    public const string ConsoleConnect = "ConsoleConnect";
    public const string ConsoleDisconnect = "ConsoleDisconnect";

    // Activity (helper idle reports against the idle threshold)
    public const string ActiveStart = "ActiveStart";
    public const string IdleStart = "IdleStart";

    // PowerGuard's own actions and audit trail
    public const string Audit = "Audit";             // Detail: "Category: message"
    public const string Warning = "Warning";         // warning shown to a session
    public const string Correction = "Correction";   // Detail references the corrected row id
}

/// <summary>One row of RawEvents, including its place in the hash chain.</summary>
public sealed record RawEventRow(
    long Id,
    DateTimeOffset TimestampUtc,
    int LocalOffsetMinutes,
    string Type,
    string? UserSid,
    string? UserName,
    int? SessionId,
    string? Detail,
    string PrevHash,
    string Hash)
{
    public DateTimeOffset LocalTime => TimestampUtc.ToOffset(TimeSpan.FromMinutes(LocalOffsetMinutes));
}

/// <summary>SHA-256 chain over RawEvents: Hash = SHA256(PrevHash || canonical row).</summary>
public static class HashChain
{
    public static readonly string Genesis = new('0', 64);

    public static string Canonical(long id, DateTimeOffset tsUtc, int offset, string type, string? sid, string? name, int? session, string? detail) =>
        string.Join('\u001f', id.ToString(System.Globalization.CultureInfo.InvariantCulture),
            tsUtc.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            offset.ToString(System.Globalization.CultureInfo.InvariantCulture),
            type, sid ?? "", name ?? "", session?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "", detail ?? "");

    public static string Compute(string prevHash, string canonical)
    {
        var bytes = Encoding.UTF8.GetBytes(prevHash + "\u001e" + canonical);
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    public static string Compute(string prevHash, RawEventRow r) =>
        Compute(prevHash, Canonical(r.Id, r.TimestampUtc, r.LocalOffsetMinutes, r.Type, r.UserSid, r.UserName, r.SessionId, r.Detail));

    /// <summary>
    /// Checks rows in id order. Detects edited rows (hash mismatch), removed rows (id gap or
    /// prev-hash mismatch) and reordering. The first row's PrevHash is trusted when earlier rows
    /// were archived (firstExpectedId &gt; 1).
    /// </summary>
    public static HashChainResult Verify(IEnumerable<RawEventRow> rowsInIdOrder, long? archivedThroughId = null, string? archivedHeadHash = null)
    {
        long count = 0;
        RawEventRow? prev = null;
        foreach (var r in rowsInIdOrder)
        {
            count++;
            string expectedPrev;
            if (prev is null)
            {
                if (r.Id == 1) expectedPrev = Genesis;
                else if (archivedThroughId is { } a && r.Id == a + 1 && archivedHeadHash is not null) expectedPrev = archivedHeadHash;
                else if (archivedThroughId is null) return new(false, count, r.Id, $"Rows before {r.Id} are missing.");
                else return new(false, count, r.Id, $"Rows {archivedThroughId + 1}..{r.Id - 1} are missing.");
            }
            else
            {
                if (r.Id != prev.Id + 1) return new(false, count, prev.Id + 1, $"Row {prev.Id + 1} is missing.");
                expectedPrev = prev.Hash;
            }

            if (!string.Equals(r.PrevHash, expectedPrev, StringComparison.Ordinal))
                return new(false, count, r.Id, $"Row {r.Id} does not link to the row before it.");
            if (!string.Equals(Compute(r.PrevHash, r), r.Hash, StringComparison.Ordinal))
                return new(false, count, r.Id, $"Row {r.Id} was modified.");
            prev = r;
        }
        return new(true, count, null, null);
    }
}

public enum SegmentState { Active, Idle, Locked, Disconnected }

/// <summary>A stretch of one logon session in one state (sleep is never inside a segment).</summary>
public sealed record UsageSegment(DateTimeOffset StartUtc, DateTimeOffset EndUtc, SegmentState State)
{
    public TimeSpan Duration => EndUtc - StartUtc;
}

/// <summary>One logon session reconstructed from raw events.</summary>
public sealed record UsageSession(
    string? UserSid,
    string? UserName,
    int SessionId,
    DateTimeOffset StartUtc,
    DateTimeOffset? EndUtc,
    bool EstimatedEnd,
    bool Ongoing,
    IReadOnlyList<UsageSegment> Segments)
{
    public TimeSpan LoggedIn => TimeSpan.FromTicks(Segments.Sum(s => s.Duration.Ticks));
    public TimeSpan Time(SegmentState state) => TimeSpan.FromTicks(Segments.Where(s => s.State == state).Sum(s => s.Duration.Ticks));
}

public sealed record UserDaySummary(
    DateOnly Day,
    string? UserSid,
    string? UserName,
    DateTimeOffset? FirstLogonUtc,
    DateTimeOffset? LastLogoffUtc,
    double LoggedInMinutes,
    double ActiveMinutes,
    double IdleMinutes,
    double LockedMinutes,
    int Sessions,
    double LongestSessionMinutes,
    bool HasEstimatedEnd);

public sealed record MachineDaySummary(DateOnly Day, double PoweredOnMinutes, double AnyUserActiveMinutes, bool HasEstimatedEnd);

public sealed record UsageReport(
    IReadOnlyList<UsageSession> Sessions,
    IReadOnlyList<UserDaySummary> Users,
    IReadOnlyList<MachineDaySummary> Machine);

/// <summary>One foreground-app sample (every 30 s when enabled).</summary>
public sealed record AppSample(DateTimeOffset TimestampUtc, DateOnly Day, string? UserSid, string? UserName, int SessionId,
    string? App, string? WindowTitle, int Seconds);

public sealed record AppUsageTotal(string? UserName, string? App, double Minutes);
