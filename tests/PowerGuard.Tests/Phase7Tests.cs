using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Moq;
using PowerGuard.Cli;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Ipc.Handlers;
using PowerGuard.Core.Models;
using PowerGuard.Core.Reports;
using PowerGuard.Core.Security;
using PowerGuard.Core.Usage;
using PowerGuard.Service.Security;
using PowerGuard.Service.Usage;

namespace PowerGuard.Tests;

public class PdfReportTests
{
    private static UsageReport SampleReport()
    {
        var day = new DateOnly(2026, 12, 10);
        var users = new List<UserDaySummary>
        {
            new(day, Ids.OtherUser, "PC\\kid", DateTimeOffset.Parse("2026-12-10T14:00:00Z"), DateTimeOffset.Parse("2026-12-10T17:00:00Z"),
                180, 120, 40, 20, 2, 110, false),
            new(day.AddDays(1), Ids.OtherUser, "PC\\kid (é)", null, null, 30, 30, 0, 0, 1, 30, true),
        };
        var machine = new List<MachineDaySummary> { new(day, 600, 200, false) };
        return new UsageReport(Array.Empty<UsageSession>(), users, machine);
    }

    [Fact]
    public void Renders_a_well_formed_pdf()
    {
        var bytes = UsagePdfReport.Render(SampleReport(), "All users", new DateOnly(2026, 12, 10), new DateOnly(2026, 12, 11),
            TimeZoneInfo.Utc, new DateTimeOffset(2026, 12, 12, 9, 0, 0, TimeSpan.Zero));
        var text = Encoding.Latin1.GetString(bytes);
        Assert.StartsWith("%PDF-1.", text);
        Assert.EndsWith("%%EOF\n", text);
        Assert.Contains("/Type /Catalog", text);
        Assert.Contains("xref", text);

        // startxref must point at the xref table.
        var startxref = text.LastIndexOf("startxref", StringComparison.Ordinal);
        var offset = int.Parse(text[(startxref + 9)..].Trim().Split('\n')[0]);
        Assert.Equal("xref", text.Substring(offset, 4));
    }

    [Fact]
    public void Empty_report_still_renders()
    {
        var bytes = UsagePdfReport.Render(new UsageReport(Array.Empty<UsageSession>(), Array.Empty<UserDaySummary>(), Array.Empty<MachineDaySummary>()),
            "PC\\kid", new DateOnly(2026, 12, 1), new DateOnly(2026, 12, 1), TimeZoneInfo.Utc, DateTimeOffset.UnixEpoch);
        Assert.True(bytes.Length > 300);
    }

    [Fact]
    public async Task Export_handler_returns_pdf_when_a_renderer_is_wired()
    {
        var store = new Mock<IUsageStore>();
        store.Setup(s => s.ReadEventsAsync(It.IsAny<DateTimeOffset>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<RawEventRow>());
        var q = new UsageQueryService(store.Object, new FakeClock(), TimeZoneInfo.Utc);
        var h = new UsageExportHandler(q, (r, scope, f, t) => UsagePdfReport.Render(r, scope, f, t, TimeZoneInfo.Utc, DateTimeOffset.UnixEpoch));
        var result = await h.HandleAsync(new RequestContext(Ids.Caller(Ids.Owner),
            new IpcRequest { Args = new JsonObject { ["format"] = "pdf" } }), default);
        Assert.EndsWith(".pdf", result!["fileName"]!.GetValue<string>());
        Assert.StartsWith("%PDF", Encoding.Latin1.GetString(Convert.FromBase64String(result["contentBase64"]!.GetValue<string>())));
    }
}

public class AuditListTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pg-audit-" + Guid.NewGuid().ToString("N"));
    private readonly FakeClock _clock = new();

    public AuditListTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static RawEventRow Row(long id, string type, string detail) =>
        new(id, DateTimeOffset.UnixEpoch.AddMinutes(id), 0, type, Ids.Owner, null, null, detail, "", "");

    [Fact]
    public void Detail_round_trips_severity_category_and_command()
    {
        var e = new AuditEntry(DateTimeOffset.UnixEpoch, "AccessDenied", "Rejected PC\\kid: not the owner", AuditSeverity.Warning, Ids.OtherUser, 7, "action.schedule");
        var parsed = AuditDetail.Parse(Row(1, UsageEventTypes.Audit, AuditDetail.Format(e)));
        Assert.Equal(AuditSeverity.Warning, parsed.Severity);
        Assert.Equal("AccessDenied", parsed.Category);
        Assert.Equal("Rejected PC\\kid: not the owner", parsed.Message);
        Assert.Equal("action.schedule", parsed.Command);
    }

    [Fact]
    public void Old_rows_without_severity_parse_as_info()
    {
        var parsed = AuditDetail.Parse(Row(1, UsageEventTypes.Audit, "Paused: Automatic triggers paused. [pause.set]"));
        Assert.Equal(AuditSeverity.Info, parsed.Severity);
        Assert.Equal("Paused", parsed.Category);
        Assert.Equal("pause.set", parsed.Command);
    }

    [Fact]
    public async Task Lists_newest_first_from_the_store_with_filters()
    {
        using var store = new SqliteUsageStore(Path.Combine(_dir, "usage.db"));
        _clock.UtcNow = DateTimeOffset.UtcNow;
        var t = _clock.UtcNow.AddHours(-1);
        await store.AppendAsync(new[]
        {
            new UsageEvent(t, TimeSpan.Zero, UsageEventTypes.Logon, Ids.OtherUser, "kid", 2, null),
            new UsageEvent(t.AddMinutes(1), TimeSpan.Zero, UsageEventTypes.Audit, Ids.Owner, null, null,
                AuditDetail.Format(new AuditEntry(t, "ActionScheduled", "Shutdown in 5 min", Command: "action.schedule"))),
            new UsageEvent(t.AddMinutes(2), TimeSpan.Zero, UsageEventTypes.Audit, Ids.OtherUser, null, null,
                AuditDetail.Format(new AuditEntry(t, "AccessDenied", "Not the owner", AuditSeverity.Warning))),
            new UsageEvent(t.AddMinutes(3), TimeSpan.Zero, UsageEventTypes.Warning, Ids.OtherUser, "kid", 2, "5 minutes left"),
        });
        var accounts = new Mock<IAccountResolver>();
        accounts.Setup(a => a.TryGetName(Ids.OtherUser)).Returns("PC\\kid");
        var h = new AuditListHandler(store, new InMemoryAuditLog(), accounts.Object, _clock);

        var all = await h.HandleAsync(new RequestContext(Ids.Caller(Ids.Owner), new IpcRequest()), default);
        var entries = all!["entries"]!.AsArray();
        Assert.Equal("usage.db", all["source"]!.GetValue<string>());
        Assert.Equal(new[] { "WarningShown", "AccessDenied", "ActionScheduled" }, entries.Select(e => e!["category"]!.GetValue<string>()));
        Assert.Equal("PC\\kid", entries[1]!["user"]!.GetValue<string>());

        var warnings = await h.HandleAsync(new RequestContext(Ids.Caller(Ids.Owner),
            new IpcRequest { Args = new JsonObject { ["severity"] = "warning" } }), default);
        Assert.Single(warnings!["entries"]!.AsArray());

        var text = await h.HandleAsync(new RequestContext(Ids.Caller(Ids.Owner),
            new IpcRequest { Args = new JsonObject { ["text"] = "shutdown", ["max"] = 5 } }), default);
        Assert.Equal("ActionScheduled", text!["entries"]![0]!["category"]!.GetValue<string>());
    }

    [Fact]
    public async Task Falls_back_to_memory_when_the_store_fails_and_rejects_bad_args()
    {
        var store = new Mock<IUsageStore>();
        store.Setup(s => s.ReadEventsAsync(It.IsAny<DateTimeOffset>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new IOException("locked"));
        var memory = new InMemoryAuditLog();
        memory.Write(new AuditEntry(_clock.UtcNow, "Paused", "x"));
        var h = new AuditListHandler(store.Object, memory, Mock.Of<IAccountResolver>(), _clock);
        var r = await h.HandleAsync(new RequestContext(Ids.Caller(Ids.Owner), new IpcRequest()), default);
        Assert.Equal("memory", r!["source"]!.GetValue<string>());
        Assert.Equal(1, r["count"]!.GetValue<int>());

        var ex = await Assert.ThrowsAsync<IpcCommandException>(() => h.HandleAsync(new RequestContext(Ids.Caller(Ids.Owner),
            new IpcRequest { Args = new JsonObject { ["max"] = 501 } }), default));
        Assert.Equal(IpcErrorCodes.BadRequest, ex.Code);
    }

    [Fact]
    public void Audit_list_is_owner_only()
    {
        Assert.Equal(AuthorizationOutcome.Allowed, OwnerAuthorizer.Authorize(Ids.Caller(Ids.Owner), Ids.Owner, Commands.AuditList));
        Assert.NotEqual(AuthorizationOutcome.Allowed, OwnerAuthorizer.Authorize(Ids.Caller(Ids.OtherUser), Ids.Owner, Commands.AuditList));
    }
}

public class CredentialGateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pg-cred-" + Guid.NewGuid().ToString("N"));
    private readonly InMemoryAuditLog _audit = new();
    private readonly Mock<ICredentialVerifier> _verifier = new();
    private readonly ConfigStore _config;

    public CredentialGateTests()
    {
        Directory.CreateDirectory(_dir);
        _config = new ConfigStore(Path.Combine(_dir, "config.json"), Mock.Of<IFileAclManager>(),
            new PowerGuardConfig { OwnerSid = Ids.Owner, RequireCredentialPrompt = true });
        _verifier.Setup(v => v.Verify(It.IsAny<string>(), "right", Ids.Owner)).Returns(true);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private CredentialGate Gate()
    {
        var accounts = new Mock<IAccountResolver>();
        accounts.Setup(a => a.TryGetName(Ids.Owner)).Returns("PC\\owner");
        return new CredentialGate(_config, _verifier.Object, accounts.Object, _audit, new FakeClock());
    }

    private static RequestContext Ctx(string command, JsonObject? args) =>
        new(Ids.Caller(Ids.Owner, elevated: true), new IpcRequest { Command = command, Args = args });

    [Fact]
    public void Off_by_default_lets_requests_through()
    {
        var next = _config.Snapshot();
        next.RequireCredentialPrompt = false;
        Assert.Empty(_config.TryApply(next));
        Gate().Demand(Ctx(Commands.OwnerSet, null), "x");
        _verifier.VerifyNoOtherCalls();
    }

    [Fact]
    public void Missing_password_returns_CredentialRequired()
    {
        var ex = Assert.Throws<IpcCommandException>(() => Gate().Demand(Ctx(Commands.OwnerSet, new JsonObject()), "transfer ownership"));
        Assert.Equal(IpcErrorCodes.CredentialRequired, ex.Code);
    }

    [Fact]
    public void Wrong_password_is_rejected_and_audited()
    {
        var args = new JsonObject { ["credential"] = new JsonObject { ["password"] = "wrong" } };
        var ex = Assert.Throws<IpcCommandException>(() => Gate().Demand(Ctx(Commands.OwnerSet, args), "transfer ownership"));
        Assert.Equal(IpcErrorCodes.Unauthorized, ex.Code);
        Assert.Contains(_audit.Recent(), e => e.Category == "CredentialRejected" && !e.Message.Contains("wrong"));
        _verifier.Verify(v => v.Verify("PC\\owner", "wrong", Ids.Owner));
    }

    [Fact]
    public void Right_password_passes_and_is_removed_from_the_request()
    {
        var args = new JsonObject { ["account"] = "PC\\other", ["credential"] = new JsonObject { ["password"] = "right" } };
        Gate().Demand(Ctx(Commands.OwnerSet, args), "transfer ownership");
        Assert.False(args.ContainsKey("credential"));
        Assert.Contains(_audit.Recent(), e => e.Category == "CredentialConfirmed");
    }

    [Fact]
    public async Task Log_off_all_demands_the_password_but_other_actions_do_not()
    {
        var sessions = new Mock<ISessionManager>();
        sessions.Setup(s => s.GetSessionsAsync(It.IsAny<CancellationToken>())).ReturnsAsync(Array.Empty<SessionInfo>());
        var coordinator = new ActionCoordinator(sessions.Object, Mock.Of<IPowerManager>(), Mock.Of<INotifier>(), _audit,
            new FakeClock(), _config.Snapshot);
        var h = new ActionScheduleHandler(coordinator, Gate());

        var ex = await Assert.ThrowsAsync<IpcCommandException>(() => h.HandleAsync(Ctx(Commands.ActionSchedule,
            new JsonObject { ["action"] = "LogoffAll", ["delaySeconds"] = 60, ["target"] = new JsonObject { ["all"] = true } }), default));
        Assert.Equal(IpcErrorCodes.CredentialRequired, ex.Code);

        var ok = await h.HandleAsync(Ctx(Commands.ActionSchedule, new JsonObject { ["action"] = "Shutdown", ["delaySeconds"] = 600 }), default);
        Assert.NotNull(ok!["pendingAction"]);
        await coordinator.CancelAsync(null, Ids.Owner);
    }

    [Fact]
    public void Owner_set_demands_the_password()
    {
        var accounts = new Mock<IAccountResolver>();
        string sid = Ids.OtherUser, name = "PC\\other";
        accounts.Setup(a => a.TryResolveUser("PC\\other", out sid, out name)).Returns(true);
        var h = new OwnerSetHandler(_config, accounts.Object, _audit, new FakeClock(), Gate());
        var ex = Assert.ThrowsAsync<IpcCommandException>(() => h.HandleAsync(Ctx(Commands.OwnerSet, new JsonObject { ["account"] = "PC\\other" }), default));
        Assert.Equal(IpcErrorCodes.CredentialRequired, ex.Result.Code);
        Assert.Equal(Ids.Owner, _config.OwnerSid);
    }

    [WindowsFact]
    public void Windows_verifier_rejects_a_bogus_password()
    {
        var me = System.Security.Principal.WindowsIdentity.GetCurrent();
        Assert.False(new WindowsCredentialVerifier().Verify(me.Name, Guid.NewGuid().ToString(), me.User!.Value));
    }

    [Fact]
    public void Service_dacl_grants_system_owner_admin_and_interactive()
    {
        var sddl = ServiceDaclManager.BuildSddl(Ids.Owner);
        Assert.StartsWith("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)", sddl);
        Assert.Contains($";;;{Ids.Owner})", sddl);
        Assert.Contains("(A;;CCLCSWLOCRRC;;;IU)", sddl); // query only
        Assert.DoesNotContain("WD", sddl.Split(Ids.Owner)[0].Split("(A;;").Last()); // owner can't change the DACL
    }
}

public class UsageDashboardTests
{
    private static readonly TimeZoneInfo Tz = TimeZoneInfo.Utc;

    private static UsageSession Session(DateTimeOffset start, params (double Minutes, SegmentState State)[] parts)
    {
        var segs = new List<UsageSegment>();
        var t = start;
        foreach (var (m, st) in parts)
        {
            segs.Add(new UsageSegment(t, t.AddMinutes(m), st));
            t = t.AddMinutes(m);
        }
        return new UsageSession(Ids.OtherUser, "PC\\kid", 2, start, t, false, false, segs);
    }

    [Fact]
    public void Lanes_split_at_midnight_and_are_newest_first()
    {
        var s = Session(new DateTimeOffset(2026, 12, 10, 23, 0, 0, TimeSpan.Zero), (90, SegmentState.Active), (30, SegmentState.Idle));
        var lanes = UsageDashboard.Lanes(new[] { s }, new DateOnly(2026, 12, 10), new DateOnly(2026, 12, 11), Tz);
        Assert.Equal(2, lanes.Count);
        Assert.Equal(new DateOnly(2026, 12, 11), lanes[0].Day);
        Assert.Equal(23, lanes[1].Blocks.Single().StartHour, 3);
        Assert.Equal(24, lanes[1].Blocks.Single().EndHour, 3);
        Assert.Equal(new[] { (0.0, 0.5), (0.5, 1.0) }, lanes[0].Blocks.Select(b => (Math.Round(b.StartHour, 3), Math.Round(b.EndHour, 3))));
        Assert.Equal(SegmentState.Idle, lanes[0].Blocks[1].State);
    }

    [Fact]
    public void Lanes_outside_the_range_are_dropped()
    {
        var s = Session(new DateTimeOffset(2026, 12, 10, 23, 0, 0, TimeSpan.Zero), (120, SegmentState.Active));
        var lanes = UsageDashboard.Lanes(new[] { s }, new DateOnly(2026, 12, 11), new DateOnly(2026, 12, 11), Tz);
        Assert.Single(lanes);
        Assert.Equal(1, lanes[0].Blocks[0].EndHour, 3);
    }

    [Fact]
    public void Cards_and_heatmap_follow_the_basis()
    {
        var today = new DateOnly(2026, 12, 12); // Saturday; week starts Monday 7th
        UserDaySummary D(DateOnly d, double logged, double active, int sessions, double longest) =>
            new(d, Ids.OtherUser, "PC\\kid", null, null, logged, active, logged - active, 0, sessions, longest, false);
        var days = new List<UserDaySummary>
        {
            D(new DateOnly(2026, 12, 1), 100, 50, 1, 100),
            D(new DateOnly(2026, 12, 8), 200, 150, 2, 120),
            D(today, 60, 30, 1, 60),
        };
        var cards = UsageDashboard.Cards(days, Array.Empty<UsageSession>(), new DateOnly(2026, 12, 7), today, today, activeOnly: false);
        Assert.Equal(60, cards.TodayMinutes);
        Assert.Equal(260, cards.WeekMinutes);
        Assert.Equal(360, cards.MonthMinutes);
        Assert.Equal(3, cards.SessionCount);
        Assert.Equal(260 / 3.0, cards.AverageSessionMinutes, 3);
        Assert.Equal(120, cards.LongestSessionMinutes);

        var active = UsageDashboard.Cards(days, Array.Empty<UsageSession>(), new DateOnly(2026, 12, 7), today, today, activeOnly: true);
        Assert.Equal(180, active.WeekMinutes);

        var heat = UsageDashboard.Heatmap(days, new DateOnly(2026, 12, 7), today, false);
        Assert.Equal(6, heat.Count);
        Assert.Equal(1.0, heat.Single(c => c.Day == new DateOnly(2026, 12, 8)).Intensity);
        Assert.Equal(0.3, heat.Single(c => c.Day == today).Intensity, 3);
        Assert.Equal(0, heat.Single(c => c.Day == new DateOnly(2026, 12, 9)).Minutes);

        Assert.Equal((new DateOnly(2026, 12, 1), today), UsageDashboard.QueryRange(new DateOnly(2026, 12, 10), new DateOnly(2026, 12, 11), today));
    }
}

public class ReportPlannerTests
{
    [Fact]
    public void Plans_yesterday_and_last_week_once()
    {
        var cfg = new ScheduledReportsConfig { Daily = true, Weekly = true, Format = "pdf" };
        var today = new DateOnly(2026, 12, 14); // Monday
        var due = ReportPlanner.Due(cfg, today, new HashSet<string>());
        Assert.Equal(new[] { "powerguard-daily-20261213-20261213.pdf", "powerguard-weekly-20261207-20261213.pdf" }, due.Select(d => d.FileName));

        var again = ReportPlanner.Due(cfg, today, due.Select(d => d.FileName).ToHashSet());
        Assert.Empty(again);
        Assert.Empty(ReportPlanner.Due(new ScheduledReportsConfig(), today, new HashSet<string>()));
    }

    [Fact]
    public void Expires_only_old_report_files()
    {
        var files = new[] { "powerguard-daily-20260101-20260101.pdf", "powerguard-daily-20261210-20261210.pdf", "notes.txt" };
        Assert.Equal(new[] { files[0] }, ReportPlanner.Expired(files, new DateOnly(2026, 12, 14), 90));
    }

    [Fact]
    public void Validator_checks_report_settings()
    {
        var c = new PowerGuardConfig { OwnerSid = Ids.Owner };
        c.UsageLogging.Reports.Format = "docx";
        c.UsageLogging.Reports.KeepDays = 1;
        var errors = ConfigValidator.Validate(c);
        Assert.Contains(errors, e => e.Contains("reports.format"));
        Assert.Contains(errors, e => e.Contains("reports.keepDays"));
    }
}

public class Phase7CliTests
{
    [Fact]
    public void Parses_audit_with_filters()
    {
        var cmd = CliParser.Parse(new[] { "audit", "--max", "20", "--severity", "warning", "--text", "denied" });
        Assert.Equal(Commands.AuditList, cmd.Command);
        Assert.Equal(20, cmd.Args!["max"]!.GetValue<int>());
        Assert.Equal("warning", cmd.Args["severity"]!.GetValue<string>());
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "audit", "--max", "9999" }));
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "audit", "--severity", "loud" }));
    }
}
