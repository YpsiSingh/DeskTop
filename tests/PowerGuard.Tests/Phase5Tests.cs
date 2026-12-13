using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Ipc.Handlers;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;
using PowerGuard.Core.Usage;
using PowerGuard.Service.Hosting;
using PowerGuard.Service.Usage;

namespace PowerGuard.Tests;

public class SqliteUsageStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pg-usage-" + Guid.NewGuid().ToString("N"));
    private string Db => Path.Combine(_dir, "usage.db");

    public SqliteUsageStoreTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static UsageEvent E(DateTimeOffset t, string type, int? session = 2, string? detail = null) =>
        new(t, TimeSpan.FromHours(-5), type, Ids.OtherUser, "kid", session, detail);

    private static readonly DateTimeOffset T0 = new(2026, 12, 10, 14, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Appends_in_batches_reads_back_and_verifies_across_reopen()
    {
        using (var s = new SqliteUsageStore(Db))
        {
            await s.AppendAsync(new[] { E(T0, UsageEventTypes.Logon), E(T0.AddMinutes(30), UsageEventTypes.Lock) });
            await s.AppendAsync(new[] { E(T0.AddMinutes(45), UsageEventTypes.Unlock) });
        }
        using var reopened = new SqliteUsageStore(Db);
        await reopened.AppendAsync(new[] { E(T0.AddHours(1), UsageEventTypes.Logoff) });

        var rows = await reopened.ReadEventsAsync(T0.AddDays(-1), T0.AddDays(1));
        Assert.Equal(new long[] { 1, 2, 3, 4 }, rows.Select(r => r.Id));
        Assert.Equal(T0.AddMinutes(30), rows[1].TimestampUtc);
        Assert.Equal(-300, rows[1].LocalOffsetMinutes);
        var v = await reopened.VerifyAsync();
        Assert.True(v.Verified, v.Reason);
        Assert.Equal(4, v.RowCount);
    }

    [Fact]
    public async Task Updates_and_deletes_are_blocked_by_triggers()
    {
        using var s = new SqliteUsageStore(Db);
        await s.AppendAsync(new[] { E(T0, UsageEventTypes.Logon) });
        var cmd = s.ConnectionForTests.CreateCommand();
        cmd.CommandText = "UPDATE RawEvents SET Detail = 'x'";
        Assert.Contains("append-only", Assert.Throws<SqliteException>(() => cmd.ExecuteNonQuery()).Message);
        cmd.CommandText = "DELETE FROM RawEvents";
        Assert.Contains("append-only", Assert.Throws<SqliteException>(() => cmd.ExecuteNonQuery()).Message);
    }

    [Fact]
    public async Task Verify_detects_modified_and_deleted_rows_even_if_triggers_are_dropped()
    {
        using var s = new SqliteUsageStore(Db);
        await s.AppendAsync(Enumerable.Range(0, 10).Select(i => E(T0.AddMinutes(i), UsageEventTypes.IdleStart, detail: $"r{i}")));
        var cmd = s.ConnectionForTests.CreateCommand();
        cmd.CommandText = "DROP TRIGGER RawEvents_NoUpdate; DROP TRIGGER RawEvents_NoDelete; UPDATE RawEvents SET Detail = 'edited' WHERE Id = 4;";
        cmd.ExecuteNonQuery();
        var r = await s.VerifyAsync();
        Assert.False(r.Verified);
        Assert.Equal(4, r.BrokenAtRow);

        cmd.CommandText = "UPDATE RawEvents SET Detail = 'r3' WHERE Id = 4; DELETE FROM RawEvents WHERE Id = 7;";
        cmd.ExecuteNonQuery();
        r = await s.VerifyAsync();
        Assert.False(r.Verified);
        Assert.Equal(7, r.BrokenAtRow);
    }

    [Fact]
    public async Task Archive_and_purge_keep_the_chain_verifiable()
    {
        using var s = new SqliteUsageStore(Db);
        var old = new DateTimeOffset(2025, 10, 5, 12, 0, 0, TimeSpan.Zero);
        await s.AppendAsync(Enumerable.Range(0, 5).Select(i => E(old.AddDays(i), UsageEventTypes.Logon)));
        await s.AppendAsync(Enumerable.Range(0, 5).Select(i => E(T0.AddMinutes(i), UsageEventTypes.Logon)));

        var deleted = await s.ArchiveAndPurgeAsync(Path.Combine(_dir, "archive"), 365, T0.AddDays(1));
        Assert.Equal(5, deleted);
        Assert.True(File.Exists(Path.Combine(_dir, "archive", "usage-2025-10.csv.gz")));
        var v = await s.VerifyAsync();
        Assert.True(v.Verified, v.Reason);

        await s.AppendAsync(new[] { E(T0.AddHours(2), UsageEventTypes.Logoff) });
        Assert.True((await s.VerifyAsync()).Verified);
    }

    [Fact]
    public async Task Derived_tables_get_new_revisions_not_edits()
    {
        using var s = new SqliteUsageStore(Db);
        await s.AppendAsync(new[] { E(T0, UsageEventTypes.Logon), E(T0.AddHours(1), UsageEventTypes.Logoff) });
        var tz = TimeZoneInfo.Utc;
        var report = UsageReconstructor.Build(await s.ReadEventsAsync(T0.AddDays(-1), T0.AddDays(1)), T0.AddDays(1), tz,
            new DateOnly(2026, 12, 10), new DateOnly(2026, 12, 10));
        await s.SaveDerivedAsync(report, tz);
        await s.SaveDerivedAsync(report, tz);
        var cmd = s.ConnectionForTests.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*), COUNT(DISTINCT Revision) FROM DailySummary WHERE UserSid IS NOT NULL";
        using var r = cmd.ExecuteReader();
        r.Read();
        Assert.Equal(2, r.GetInt64(0));
        Assert.Equal(2, r.GetInt64(1));
    }

    [Fact]
    public async Task Query_service_and_handlers_produce_today_and_csv()
    {
        using var s = new SqliteUsageStore(Db);
        var clock = new FakeClock { UtcNow = T0.AddHours(3) };
        await s.AppendAsync(new[] { E(T0, UsageEventTypes.Logon), E(T0.AddHours(2), UsageEventTypes.Logoff) });
        var q = new UsageQueryService(s, clock, TimeZoneInfo.Utc);

        var today = await new UsageTodayHandler(q).HandleAsync(new RequestContext(Ids.Caller(Ids.Owner), new IpcRequest()), default);
        Assert.Equal(120, today!["users"]![0]!["loggedInMinutes"]!.GetValue<double>());
        Assert.Contains("kid", today["text"]!.GetValue<string>());

        var export = await new UsageExportHandler(q).HandleAsync(new RequestContext(Ids.Caller(Ids.Owner), new IpcRequest
        {
            Args = new JsonObject { ["format"] = "csv", ["fromDate"] = "2026-12-10", ["toDate"] = "2026-12-10", ["user"] = "kid" },
        }), default);
        var csv = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(export!["contentBase64"]!.GetValue<string>()));
        Assert.Contains("2026-12-10,kid,", csv);

        var bad = new RequestContext(Ids.Caller(Ids.Owner), new IpcRequest { Args = new JsonObject { ["fromDate"] = "2026-12-10", ["toDate"] = "2026-12-01" } });
        Assert.Equal(IpcErrorCodes.BadRequest, (await Assert.ThrowsAsync<IpcCommandException>(() => new UsageQueryHandler(q).HandleAsync(bad, default))).Code);
    }
}

public class UsageAuthorizationTests
{
    [Theory]
    [InlineData(Commands.UsageToday)]
    [InlineData(Commands.UsageQuery)]
    [InlineData(Commands.UsageExport)]
    [InlineData(Commands.UsageVerify)]
    public async Task Non_owner_cannot_call_usage_endpoints(string command)
    {
        var handler = new Mock<IRequestHandler>();
        handler.SetupGet(h => h.Command).Returns(command);
        var audit = new InMemoryAuditLog();
        var d = new RequestDispatcher(new[] { handler.Object }, () => Ids.Owner, audit, new FakeClock());

        var r = await d.DispatchAsync(Ids.Caller(Ids.OtherUser), new IpcRequest { Command = command }, default);

        Assert.Equal(IpcErrorCodes.Unauthorized, r.Error!.Code);
        handler.Verify(h => h.HandleAsync(It.IsAny<RequestContext>(), It.IsAny<CancellationToken>()), Times.Never);
        Assert.Equal(command, Assert.Single(audit.Recent()).Command);
    }

    [WindowsFact]
    public void Usage_db_lives_in_the_secured_data_folder()
    {
        var paths = new ServicePaths();
        Assert.Equal(Path.Combine(paths.Root, "usage.db"), paths.UsageDb);
        var sec = PowerGuard.Service.Security.WindowsFileAclManager.BuildDirectorySecurity(Ids.Owner);
        Assert.True(sec.AreAccessRulesProtected);
    }
}

public class ServiceCompositionTests
{
    [Fact]
    public void Every_service_registration_can_be_constructed()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IHostEnvironment>(Mock.Of<IHostEnvironment>());
        PowerGuard.Service.Program.ConfigureServices(services, new ServicePaths(Path.GetTempPath()));
        // ValidateOnBuild checks every constructor's dependencies are registered (factories aren't run).
        using var sp = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
        Assert.NotNull(sp);
    }
}
