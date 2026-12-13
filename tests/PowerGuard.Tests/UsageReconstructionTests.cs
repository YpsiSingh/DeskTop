using PowerGuard.Core.Usage;
using static PowerGuard.Core.Usage.UsageEventTypes;

namespace PowerGuard.Tests;

public class UsageReconstructionTests
{
    private static readonly TimeZoneInfo NewYork = TimeZoneInfo.FindSystemTimeZoneById("America/New_York");
    private readonly List<RawEventRow> _rows = new();

    /// <summary>Adds an event at a New York local time.</summary>
    private void At(string local, string type, int? session = 2, string? sid = Ids.OtherUser, string? detail = null)
    {
        var lt = DateTime.Parse(local, System.Globalization.CultureInfo.InvariantCulture);
        var utc = PowerGuard.Core.Limits.ScheduleCalculator.ToUtc(lt, NewYork);
        bool system = type is Boot or Shutdown or Restart or Sleep or Hibernate or Resume or UnexpectedShutdown or ServiceStart;
        _rows.Add(new RawEventRow(_rows.Count + 1, utc, (int)NewYork.GetUtcOffset(utc).TotalMinutes, type,
            system ? null : sid, system ? null : "kid", system ? null : session, detail, "", ""));
    }

    private static DateTimeOffset Utc(string local) =>
        PowerGuard.Core.Limits.ScheduleCalculator.ToUtc(DateTime.Parse(local, System.Globalization.CultureInfo.InvariantCulture), NewYork);

    private UsageReport Build(string from, string to, string now) =>
        UsageReconstructor.Build(_rows, Utc(now), NewYork, DateOnly.Parse(from), DateOnly.Parse(to));

    [Fact]
    public void Basic_day_with_idle_and_lock()
    {
        At("2026-12-10 08:00", Boot);
        At("2026-12-10 09:00", Logon);
        At("2026-12-10 10:00", IdleStart);
        At("2026-12-10 10:30", ActiveStart);
        At("2026-12-10 11:00", Lock);
        At("2026-12-10 11:15", Unlock);
        At("2026-12-10 12:00", Logoff);
        At("2026-12-10 18:00", Shutdown);

        var r = Build("2026-12-10", "2026-12-10", "2026-12-11 09:00");
        var u = Assert.Single(r.Users);
        Assert.Equal(180, u.LoggedInMinutes);
        Assert.Equal(135, u.ActiveMinutes);
        Assert.Equal(30, u.IdleMinutes);
        Assert.Equal(15, u.LockedMinutes);
        Assert.Equal(1, u.Sessions);
        Assert.Equal(Utc("2026-12-10 09:00"), u.FirstLogonUtc);
        Assert.Equal(Utc("2026-12-10 12:00"), u.LastLogoffUtc);

        var m = Assert.Single(r.Machine);
        Assert.Equal(600, m.PoweredOnMinutes);
        Assert.Equal(135, m.AnyUserActiveMinutes);
    }

    [Fact]
    public void Session_crossing_midnight_is_split_between_days()
    {
        At("2026-12-10 22:00", Logon);
        At("2026-12-11 01:30", Logoff);
        var r = Build("2026-12-10", "2026-12-11", "2026-12-11 12:00");
        Assert.Equal(new[] { 120.0, 90.0 }, r.Users.Select(u => u.LoggedInMinutes));
        Assert.All(r.Users, u => Assert.Equal(1, u.Sessions));
        Assert.Equal(Utc("2026-12-11 00:00"), r.Users[0].LastLogoffUtc); // clipped at midnight
        Assert.Equal(Utc("2026-12-11 00:00"), r.Users[1].FirstLogonUtc);
        Assert.Equal(Utc("2026-12-11 01:30"), r.Users[1].LastLogoffUtc);
    }

    [Fact]
    public void Sleep_is_not_counted_as_use_or_powered_on()
    {
        At("2026-12-10 08:00", Boot);
        At("2026-12-10 09:00", Logon);
        At("2026-12-10 10:00", Sleep);
        At("2026-12-10 14:00", Resume);
        At("2026-12-10 14:00", Unlock);
        At("2026-12-10 15:00", Logoff);
        At("2026-12-10 15:00", Shutdown);

        var r = Build("2026-12-10", "2026-12-10", "2026-12-11 00:00");
        Assert.Equal(120, r.Users.Single().LoggedInMinutes);
        Assert.Equal(120, r.Users.Single().ActiveMinutes);
        Assert.Equal(180, r.Machine.Single().PoweredOnMinutes);
    }

    [Fact]
    public void Crash_closes_sessions_at_last_heartbeat_and_flags_estimated_end()
    {
        At("2026-12-10 08:00", Boot);
        At("2026-12-10 09:00", Logon);
        // Power cut after the 10:42 heartbeat; next boot records the crash at the heartbeat time.
        At("2026-12-10 10:42", UnexpectedShutdown, detail: "detected at boot");
        At("2026-12-10 11:30", Boot);

        var r = Build("2026-12-10", "2026-12-10", "2026-12-10 12:00");
        var s = Assert.Single(r.Sessions);
        Assert.True(s.EstimatedEnd);
        Assert.Equal(Utc("2026-12-10 10:42"), s.EndUtc);
        Assert.Equal(102, r.Users.Single().LoggedInMinutes);
        Assert.True(r.Users.Single().HasEstimatedEnd);
        Assert.True(r.Machine.Single().HasEstimatedEnd);
        Assert.Equal(162 + 30, r.Machine.Single().PoweredOnMinutes); // 08:00-10:42 + 11:30-12:00
    }

    [Fact]
    public void Missed_logoff_is_closed_at_next_boot_as_estimated()
    {
        At("2026-12-10 09:00", Logon);
        At("2026-12-10 13:00", Boot);
        var r = Build("2026-12-10", "2026-12-10", "2026-12-10 14:00");
        Assert.True(r.Sessions.Single().EstimatedEnd);
        Assert.Equal(240, r.Users.Single().LoggedInMinutes);
    }

    [Fact]
    public void Dst_days_are_23_and_25_hours()
    {
        // Machine on from Saturday 00:00 to Monday 00:00 across both 2026 transitions.
        _rows.Clear();
        At("2026-03-08 00:00", Boot);
        At("2026-03-09 00:00", Shutdown);
        At("2026-11-01 00:00", Boot);
        At("2026-11-02 00:00", Shutdown);
        var spring = Build("2026-03-08", "2026-03-08", "2026-12-01 00:00");
        var fall = Build("2026-11-01", "2026-11-01", "2026-12-01 00:00");
        Assert.Equal(23 * 60, spring.Machine.Single().PoweredOnMinutes);
        Assert.Equal(25 * 60, fall.Machine.Single().PoweredOnMinutes);
    }

    [Fact]
    public void Ongoing_session_runs_to_now_and_has_no_last_logoff()
    {
        At("2026-12-12 08:00", Logon);
        var r = Build("2026-12-12", "2026-12-12", "2026-12-12 09:30");
        Assert.True(r.Sessions.Single().Ongoing);
        Assert.Equal(90, r.Users.Single().LoggedInMinutes);
        Assert.Null(r.Users.Single().LastLogoffUtc);
    }

    [Fact]
    public void Re_observed_logon_at_service_start_does_not_duplicate_the_session()
    {
        At("2026-12-12 08:00", Logon);
        At("2026-12-12 08:30", ServiceStart);
        At("2026-12-12 08:00", Logon, detail: "observed at service start");
        At("2026-12-12 09:00", Logoff);
        var r = Build("2026-12-12", "2026-12-12", "2026-12-12 10:00");
        Assert.Single(r.Sessions);
        Assert.Equal(60, r.Users.Single().LoggedInMinutes);
    }

    [Fact]
    public void Csv_export_escapes_and_blocks_formula_injection()
    {
        Assert.Equal("'=cmd()", UsageReconstructor.Csv("=cmd()"));
        Assert.Equal("\"a,b\"", UsageReconstructor.Csv("a,b"));
        At("2026-12-10 09:00", Logon);
        At("2026-12-10 10:00", Logoff);
        var csv = UsageReconstructor.ToCsv(Build("2026-12-10", "2026-12-10", "2026-12-11 00:00"), NewYork);
        Assert.Contains("2026-12-10,kid," + Ids.OtherUser + ",2026-12-10 09:00,2026-12-10 10:00,60.0,60.0", csv);
    }
}

public class HashChainTests
{
    private static List<RawEventRow> Chain(int n)
    {
        var rows = new List<RawEventRow>();
        var prev = HashChain.Genesis;
        var t = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        for (int i = 1; i <= n; i++)
        {
            var r = new RawEventRow(i, t.AddMinutes(i), -300, Logon, Ids.OtherUser, "kid", 2, $"row {i}", prev, "");
            r = r with { Hash = HashChain.Compute(prev, r) };
            rows.Add(r);
            prev = r.Hash;
        }
        return rows;
    }

    [Fact]
    public void Intact_chain_verifies()
    {
        var res = HashChain.Verify(Chain(50));
        Assert.True(res.Verified);
        Assert.Equal(50, res.RowCount);
    }

    [Fact]
    public void Modified_row_is_detected_at_that_row()
    {
        var rows = Chain(20);
        rows[9] = rows[9] with { Detail = "tampered" };
        var res = HashChain.Verify(rows);
        Assert.False(res.Verified);
        Assert.Equal(10, res.BrokenAtRow);
    }

    [Fact]
    public void Rehashed_row_still_breaks_the_link_to_the_next_row()
    {
        var rows = Chain(20);
        var t = rows[9] with { Detail = "tampered" };
        rows[9] = t with { Hash = HashChain.Compute(t.PrevHash, t) };
        var res = HashChain.Verify(rows);
        Assert.False(res.Verified);
        Assert.Equal(11, res.BrokenAtRow);
    }

    [Fact]
    public void Deleted_row_is_detected()
    {
        var rows = Chain(20);
        rows.RemoveAt(4); // id 5
        var res = HashChain.Verify(rows);
        Assert.False(res.Verified);
        Assert.Equal(5, res.BrokenAtRow);
    }

    [Fact]
    public void Deleted_first_rows_are_detected_unless_archived()
    {
        var rows = Chain(20);
        var tail = rows.Skip(5).ToList();
        Assert.False(HashChain.Verify(tail).Verified);
        Assert.True(HashChain.Verify(tail, archivedThroughId: 5, archivedHeadHash: rows[4].Hash).Verified);
        Assert.False(HashChain.Verify(tail, archivedThroughId: 5, archivedHeadHash: HashChain.Genesis).Verified);
    }
}
