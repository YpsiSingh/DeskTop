using System.Globalization;
using System.IO.Compression;
using System.Text;
using Microsoft.Data.Sqlite;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Models;
using PowerGuard.Core.Usage;

namespace PowerGuard.Service.Usage;

/// <summary>
/// usage.db: WAL-mode SQLite. RawEvents is append-only (enforced by triggers) and hash-chained;
/// derived tables are written as new revisions. One writer connection, guarded by a lock.
/// </summary>
public sealed class SqliteUsageStore : IUsageStore, IDisposable
{
    private const string TimeFormat = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
    private readonly SqliteConnection _db;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _lastId;
    private string _lastHash = HashChain.Genesis;

    public SqliteUsageStore(string path)
    {
        Path = path;
        _db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = false,
        }.ToString());
        _db.Open();
        Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;");
        Exec(Schema);
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT Id, Hash FROM RawEvents ORDER BY Id DESC LIMIT 1";
        using var r = cmd.ExecuteReader();
        if (r.Read())
        {
            _lastId = r.GetInt64(0);
            _lastHash = r.GetString(1);
        }
        else if (GetMeta("ArchivedThroughId") is { } a && GetMeta("ArchivedHeadHash") is { } h)
        {
            _lastId = long.Parse(a, CultureInfo.InvariantCulture);
            _lastHash = h;
        }
    }

    public string Path { get; }

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS Meta (Key TEXT PRIMARY KEY, Value TEXT);
        CREATE TABLE IF NOT EXISTS RawEvents (
            Id INTEGER PRIMARY KEY,
            TimestampUtc TEXT NOT NULL,
            LocalOffsetMinutes INTEGER NOT NULL,
            Type TEXT NOT NULL,
            UserSid TEXT, UserName TEXT, SessionId INTEGER, Detail TEXT,
            PrevHash TEXT NOT NULL, Hash TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS IX_RawEvents_Time ON RawEvents(TimestampUtc);
        CREATE INDEX IF NOT EXISTS IX_RawEvents_User ON RawEvents(UserSid, TimestampUtc);
        CREATE TRIGGER IF NOT EXISTS RawEvents_NoUpdate BEFORE UPDATE ON RawEvents
            BEGIN SELECT RAISE(ABORT, 'RawEvents is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS RawEvents_NoDelete BEFORE DELETE ON RawEvents
            WHEN old.Id > COALESCE((SELECT CAST(Value AS INTEGER) FROM Meta WHERE Key = 'PurgeThroughId'), 0)
            BEGIN SELECT RAISE(ABORT, 'RawEvents is append-only'); END;

        CREATE TABLE IF NOT EXISTS UsageSessions (
            Id INTEGER PRIMARY KEY, Revision INTEGER NOT NULL, Day TEXT NOT NULL,
            UserSid TEXT, UserName TEXT, SessionId INTEGER, StartUtc TEXT, EndUtc TEXT, EstimatedEnd INTEGER,
            LoggedInMinutes REAL, ActiveMinutes REAL, IdleMinutes REAL, LockedMinutes REAL, ComputedAtUtc TEXT);
        CREATE INDEX IF NOT EXISTS IX_UsageSessions_Day ON UsageSessions(Day, UserSid);

        CREATE TABLE IF NOT EXISTS DailySummary (
            Id INTEGER PRIMARY KEY, Revision INTEGER NOT NULL, Day TEXT NOT NULL,
            UserSid TEXT, UserName TEXT,          -- NULL UserSid and UserName = the machine row
            FirstLogonUtc TEXT, LastLogoffUtc TEXT,
            LoggedInMinutes REAL, ActiveMinutes REAL, IdleMinutes REAL, LockedMinutes REAL,
            Sessions INTEGER, LongestSessionMinutes REAL, PoweredOnMinutes REAL, AnyActiveMinutes REAL,
            EstimatedEnd INTEGER, ComputedAtUtc TEXT);
        CREATE INDEX IF NOT EXISTS IX_DailySummary_Day ON DailySummary(Day, UserSid);

        CREATE TABLE IF NOT EXISTS AppUsage (
            Id INTEGER PRIMARY KEY, TimestampUtc TEXT NOT NULL, Day TEXT NOT NULL,
            UserSid TEXT, UserName TEXT, SessionId INTEGER, App TEXT, WindowTitle TEXT, Seconds INTEGER);
        CREATE INDEX IF NOT EXISTS IX_AppUsage_Day ON AppUsage(Day, UserSid);
        """;

    public async Task AppendAsync(IEnumerable<UsageEvent> events, CancellationToken ct = default)
    {
        var list = events.ToList();
        if (list.Count == 0) return;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _db.BeginTransaction();
            using var cmd = _db.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO RawEvents (Id, TimestampUtc, LocalOffsetMinutes, Type, UserSid, UserName, SessionId, Detail, PrevHash, Hash)
                VALUES ($id, $ts, $off, $type, $sid, $name, $session, $detail, $prev, $hash)
                """;
            var pId = cmd.Parameters.Add("$id", SqliteType.Integer);
            var pTs = cmd.Parameters.Add("$ts", SqliteType.Text);
            var pOff = cmd.Parameters.Add("$off", SqliteType.Integer);
            var pType = cmd.Parameters.Add("$type", SqliteType.Text);
            var pSid = cmd.Parameters.Add("$sid", SqliteType.Text);
            var pName = cmd.Parameters.Add("$name", SqliteType.Text);
            var pSession = cmd.Parameters.Add("$session", SqliteType.Integer);
            var pDetail = cmd.Parameters.Add("$detail", SqliteType.Text);
            var pPrev = cmd.Parameters.Add("$prev", SqliteType.Text);
            var pHash = cmd.Parameters.Add("$hash", SqliteType.Text);

            long id = _lastId;
            string prev = _lastHash;
            foreach (var e in list)
            {
                id++;
                var ts = e.TimestampUtc.ToUniversalTime();
                // Round-trip through the stored text form so verification hashes exactly what is stored.
                ts = ParseTime(ts.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture));
                int off = (int)e.LocalOffset.TotalMinutes;
                var hash = HashChain.Compute(prev, HashChain.Canonical(id, ts, off, e.EventType, e.UserSid, e.UserName, e.SessionId, e.Detail));
                pId.Value = id;
                pTs.Value = ts.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture);
                pOff.Value = off;
                pType.Value = e.EventType;
                pSid.Value = (object?)e.UserSid ?? DBNull.Value;
                pName.Value = (object?)e.UserName ?? DBNull.Value;
                pSession.Value = (object?)e.SessionId ?? DBNull.Value;
                pDetail.Value = (object?)e.Detail ?? DBNull.Value;
                pPrev.Value = prev;
                pHash.Value = hash;
                cmd.ExecuteNonQuery();
                prev = hash;
            }
            tx.Commit();
            _lastId = id;
            _lastHash = prev;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<HashChainResult> VerifyAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            long? archivedThrough = GetMeta("ArchivedThroughId") is { } a ? long.Parse(a, CultureInfo.InvariantCulture) : null;
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "SELECT * FROM RawEvents ORDER BY Id";
            using var r = cmd.ExecuteReader();
            return HashChain.Verify(ReadRows(r), archivedThrough, GetMeta("ArchivedHeadHash"));
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<RawEventRow>> ReadEventsAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "SELECT * FROM RawEvents WHERE TimestampUtc >= $f AND TimestampUtc < $t ORDER BY TimestampUtc, Id";
            cmd.Parameters.AddWithValue("$f", Fmt(fromUtc));
            cmd.Parameters.AddWithValue("$t", Fmt(toUtc));
            using var r = cmd.ExecuteReader();
            return ReadRows(r).ToList();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<DateTimeOffset?> GetHeartbeatAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try { return GetMeta("LastHeartbeatUtc") is { } v ? ParseTime(v) : null; }
        finally { _gate.Release(); }
    }

    public async Task SetHeartbeatAsync(DateTimeOffset utc, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try { SetMeta("LastHeartbeatUtc", Fmt(utc)); }
        finally { _gate.Release(); }
    }

    public async Task AppendAppSamplesAsync(IEnumerable<AppSample> samples, CancellationToken ct = default)
    {
        var list = samples.ToList();
        if (list.Count == 0) return;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var tx = _db.BeginTransaction();
            foreach (var s in list)
            {
                using var cmd = _db.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO AppUsage (TimestampUtc, Day, UserSid, UserName, SessionId, App, WindowTitle, Seconds)
                    VALUES ($ts, $day, $sid, $name, $session, $app, $title, $sec)
                    """;
                cmd.Parameters.AddWithValue("$ts", Fmt(s.TimestampUtc));
                cmd.Parameters.AddWithValue("$day", s.Day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                cmd.Parameters.AddWithValue("$sid", (object?)s.UserSid ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$name", (object?)s.UserName ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$session", s.SessionId);
                cmd.Parameters.AddWithValue("$app", (object?)s.App ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$title", (object?)s.WindowTitle ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$sec", s.Seconds);
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<AppUsageTotal>> GetAppUsageAsync(DateOnly from, DateOnly to, string? userSid, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = """
                SELECT UserName, App, SUM(Seconds) / 60.0 FROM AppUsage
                WHERE Day >= $f AND Day <= $t AND ($sid IS NULL OR UserSid = $sid)
                GROUP BY UserSid, App ORDER BY 3 DESC LIMIT 200
                """;
            cmd.Parameters.AddWithValue("$f", from.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$t", to.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$sid", (object?)userSid ?? DBNull.Value);
            using var r = cmd.ExecuteReader();
            var list = new List<AppUsageTotal>();
            while (r.Read())
                list.Add(new AppUsageTotal(r.IsDBNull(0) ? null : r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), Math.Round(r.GetDouble(2), 1)));
            return list;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveDerivedAsync(UsageReport report, TimeZoneInfo tz, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var computed = Fmt(DateTimeOffset.UtcNow);
            using var tx = _db.BeginTransaction();
            long revision;
            using (var rev = _db.CreateCommand())
            {
                rev.Transaction = tx;
                rev.CommandText = "SELECT COALESCE(MAX(Revision), 0) + 1 FROM DailySummary";
                revision = (long)rev.ExecuteScalar()!;
            }

            foreach (var s in report.Sessions.Where(s => !s.Ongoing))
            {
                using var cmd = _db.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO UsageSessions (Revision, Day, UserSid, UserName, SessionId, StartUtc, EndUtc, EstimatedEnd,
                        LoggedInMinutes, ActiveMinutes, IdleMinutes, LockedMinutes, ComputedAtUtc)
                    VALUES ($rev, $day, $sid, $name, $session, $start, $end, $est, $li, $ac, $id, $lo, $at)
                    """;
                cmd.Parameters.AddWithValue("$rev", revision);
                cmd.Parameters.AddWithValue("$day", DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(s.StartUtc, tz).DateTime).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                cmd.Parameters.AddWithValue("$sid", (object?)s.UserSid ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$name", (object?)s.UserName ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$session", s.SessionId);
                cmd.Parameters.AddWithValue("$start", Fmt(s.StartUtc));
                cmd.Parameters.AddWithValue("$end", s.EndUtc is { } e ? Fmt(e) : DBNull.Value);
                cmd.Parameters.AddWithValue("$est", s.EstimatedEnd ? 1 : 0);
                cmd.Parameters.AddWithValue("$li", s.LoggedIn.TotalMinutes);
                cmd.Parameters.AddWithValue("$ac", s.Time(SegmentState.Active).TotalMinutes);
                cmd.Parameters.AddWithValue("$id", s.Time(SegmentState.Idle).TotalMinutes);
                cmd.Parameters.AddWithValue("$lo", s.Time(SegmentState.Locked).TotalMinutes);
                cmd.Parameters.AddWithValue("$at", computed);
                cmd.ExecuteNonQuery();
            }

            foreach (var u in report.Users)
                InsertDaily(tx, revision, computed, u.Day, u.UserSid, u.UserName, u.FirstLogonUtc, u.LastLogoffUtc, u.LoggedInMinutes,
                    u.ActiveMinutes, u.IdleMinutes, u.LockedMinutes, u.Sessions, u.LongestSessionMinutes, null, null, u.HasEstimatedEnd);
            foreach (var m in report.Machine)
                InsertDaily(tx, revision, computed, m.Day, null, null, null, null, null, null, null, null, null, null,
                    m.PoweredOnMinutes, m.AnyUserActiveMinutes, m.HasEstimatedEnd);
            tx.Commit();
        }
        finally
        {
            _gate.Release();
        }
    }

    private void InsertDaily(SqliteTransaction tx, long revision, string computed, DateOnly day, string? sid, string? name,
        DateTimeOffset? first, DateTimeOffset? last, double? loggedIn, double? active, double? idle, double? locked,
        int? sessions, double? longest, double? poweredOn, double? anyActive, bool estimated)
    {
        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO DailySummary (Revision, Day, UserSid, UserName, FirstLogonUtc, LastLogoffUtc, LoggedInMinutes, ActiveMinutes,
                IdleMinutes, LockedMinutes, Sessions, LongestSessionMinutes, PoweredOnMinutes, AnyActiveMinutes, EstimatedEnd, ComputedAtUtc)
            VALUES ($rev, $day, $sid, $name, $first, $last, $li, $ac, $id, $lo, $n, $long, $on, $any, $est, $at)
            """;
        object V(object? o) => o ?? DBNull.Value;
        cmd.Parameters.AddWithValue("$rev", revision);
        cmd.Parameters.AddWithValue("$day", day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$sid", V(sid));
        cmd.Parameters.AddWithValue("$name", V(name));
        cmd.Parameters.AddWithValue("$first", first is { } f ? Fmt(f) : DBNull.Value);
        cmd.Parameters.AddWithValue("$last", last is { } l ? Fmt(l) : DBNull.Value);
        cmd.Parameters.AddWithValue("$li", V(loggedIn));
        cmd.Parameters.AddWithValue("$ac", V(active));
        cmd.Parameters.AddWithValue("$id", V(idle));
        cmd.Parameters.AddWithValue("$lo", V(locked));
        cmd.Parameters.AddWithValue("$n", V(sessions));
        cmd.Parameters.AddWithValue("$long", V(longest));
        cmd.Parameters.AddWithValue("$on", V(poweredOn));
        cmd.Parameters.AddWithValue("$any", V(anyActive));
        cmd.Parameters.AddWithValue("$est", estimated ? 1 : 0);
        cmd.Parameters.AddWithValue("$at", computed);
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// Writes each completed month to archive\usage-YYYY-MM.csv.gz once, then deletes rows older
    /// than the retention period. The hash of the last deleted row is kept so verification still
    /// links the remaining chain to the archive.
    /// </summary>
    public async Task<int> ArchiveAndPurgeAsync(string archiveDir, int retentionDays, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(archiveDir);
            var monthStart = new DateTimeOffset(nowUtc.Year, nowUtc.Month, 1, 0, 0, 0, TimeSpan.Zero);
            var last = GetMeta("ArchivedMonth"); // "yyyy-MM" of the newest archived month
            using (var cmd = _db.CreateCommand())
            {
                cmd.CommandText = "SELECT MIN(TimestampUtc) FROM RawEvents";
                if (cmd.ExecuteScalar() is string minTs)
                {
                    var m = ParseTime(minTs);
                    for (var start = new DateTimeOffset(m.Year, m.Month, 1, 0, 0, 0, TimeSpan.Zero); start < monthStart; start = start.AddMonths(1))
                    {
                        var key = start.ToString("yyyy-MM", CultureInfo.InvariantCulture);
                        if (last is not null && string.CompareOrdinal(key, last) <= 0) continue;
                        WriteArchive(System.IO.Path.Combine(archiveDir, $"usage-{key}.csv.gz"), start, start.AddMonths(1));
                        SetMeta("ArchivedMonth", key);
                    }
                }
            }

            // Purge the contiguous id prefix older than the retention period.
            var cutoff = Fmt(nowUtc.AddDays(-retentionDays));
            long purgeThrough;
            using (var cmd = _db.CreateCommand())
            {
                cmd.CommandText = """
                    SELECT COALESCE((SELECT MIN(Id) FROM RawEvents WHERE TimestampUtc >= $c), (SELECT MAX(Id) + 1 FROM RawEvents), 1) - 1
                    """;
                cmd.Parameters.AddWithValue("$c", cutoff);
                purgeThrough = Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
            }
            if (purgeThrough <= 0) return 0;

            using var tx = _db.BeginTransaction();
            string? headHash;
            using (var cmd = _db.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = "SELECT Hash FROM RawEvents WHERE Id = $id";
                cmd.Parameters.AddWithValue("$id", purgeThrough);
                headHash = cmd.ExecuteScalar() as string;
            }
            if (headHash is null) return 0;
            SetMeta("PurgeThroughId", purgeThrough.ToString(CultureInfo.InvariantCulture), tx);
            SetMeta("ArchivedThroughId", purgeThrough.ToString(CultureInfo.InvariantCulture), tx);
            SetMeta("ArchivedHeadHash", headHash, tx);
            int deleted;
            using (var cmd = _db.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = "DELETE FROM RawEvents WHERE Id <= $id";
                cmd.Parameters.AddWithValue("$id", purgeThrough);
                deleted = cmd.ExecuteNonQuery();
                cmd.CommandText = "DELETE FROM AppUsage WHERE TimestampUtc < $c";
                cmd.Parameters.AddWithValue("$c", cutoff);
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
            return deleted;
        }
        finally
        {
            _gate.Release();
        }
    }

    private void WriteArchive(string path, DateTimeOffset from, DateTimeOffset to)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT * FROM RawEvents WHERE TimestampUtc >= $f AND TimestampUtc < $t ORDER BY Id";
        cmd.Parameters.AddWithValue("$f", Fmt(from));
        cmd.Parameters.AddWithValue("$t", Fmt(to));
        using var r = cmd.ExecuteReader();
        var temp = path + ".tmp";
        using (var fs = File.Create(temp))
        using (var gz = new GZipStream(fs, CompressionLevel.SmallestSize))
        using (var w = new StreamWriter(gz, new UTF8Encoding(false)))
        {
            w.WriteLine("Id,TimestampUtc,LocalOffsetMinutes,Type,UserSid,UserName,SessionId,Detail,PrevHash,Hash");
            foreach (var row in ReadRows(r))
                w.WriteLine(string.Join(',', row.Id, Fmt(row.TimestampUtc), row.LocalOffsetMinutes, row.Type,
                    UsageReconstructor.Csv(row.UserSid), UsageReconstructor.Csv(row.UserName), row.SessionId,
                    UsageReconstructor.Csv(row.Detail), row.PrevHash, row.Hash));
        }
        File.Move(temp, path, overwrite: true);
    }

    private static IEnumerable<RawEventRow> ReadRows(SqliteDataReader r)
    {
        while (r.Read())
            yield return new RawEventRow(
                r.GetInt64(0), ParseTime(r.GetString(1)), r.GetInt32(2), r.GetString(3),
                r.IsDBNull(4) ? null : r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5),
                r.IsDBNull(6) ? null : r.GetInt32(6), r.IsDBNull(7) ? null : r.GetString(7),
                r.GetString(8), r.GetString(9));
    }

    private static string Fmt(DateTimeOffset t) => t.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture);

    private static DateTimeOffset ParseTime(string s) =>
        new(DateTime.ParseExact(s, TimeFormat, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal), TimeSpan.Zero);

    private string? GetMeta(string key)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT Value FROM Meta WHERE Key = $k";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as string;
    }

    private void SetMeta(string key, string value, SqliteTransaction? tx = null)
    {
        using var cmd = _db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO Meta (Key, Value) VALUES ($k, $v) ON CONFLICT(Key) DO UPDATE SET Value = excluded.Value";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.ExecuteNonQuery();
    }

    private void Exec(string sql)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    /// <summary>Direct SQL for tests that simulate tampering.</summary>
    internal SqliteConnection ConnectionForTests => _db;

    public void Dispose()
    {
        _db.Dispose();
        _gate.Dispose();
    }
}
