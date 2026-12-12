using PowerGuard.Cli;
using PowerGuard.Core.Ipc;

namespace PowerGuard.Tests;

public class CliParserTests
{
    [Fact]
    public void Shutdown_with_delay_and_force()
    {
        var p = CliParser.Parse(new[] { "shutdown", "--in", "10m", "--force" });
        Assert.Equal(Commands.ActionSchedule, p.Command);
        Assert.Equal("Shutdown", p.Args!["action"]!.GetValue<string>());
        Assert.Equal(600, p.Args["delaySeconds"]!.GetValue<int>());
        Assert.True(p.Args["force"]!.GetValue<bool>());
    }

    [Fact]
    public void Logoff_variants()
    {
        Assert.Equal(3, CliParser.Parse(new[] { "logoff", "--me" }, currentSessionId: 3).Args!["target"]!["sessionId"]!.GetValue<int>());
        Assert.Equal("bob", CliParser.Parse(new[] { "logoff", "--user", "bob" }).Args!["target"]!["userName"]!.GetValue<string>());
        Assert.Equal("LogoffAll", CliParser.Parse(new[] { "logoff", "--all" }).Args!["action"]!.GetValue<string>());
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "logoff" }));
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "logoff", "--me", "--all" }));
    }

    [Theory]
    [InlineData("30s", 30)]
    [InlineData("10m", 600)]
    [InlineData("2h", 7200)]
    [InlineData("1h30m", 5400)]
    [InlineData("15", 900)]
    public void Durations(string text, int seconds) => Assert.Equal(seconds, (int)CliParser.ParseDuration(text).TotalSeconds);

    [Fact]
    public void Bad_duration_is_rejected() => Assert.Throws<CliUsageException>(() => CliParser.ParseDuration("soon"));

    [Fact]
    public void Pause_and_set_owner()
    {
        Assert.Equal(120, CliParser.Parse(new[] { "pause", "--for", "2h" }).Args!["minutes"]!.GetValue<int>());
        Assert.Equal(@"PC\bob", CliParser.Parse(new[] { "set-owner", @"PC\bob" }).Args!["account"]!.GetValue<string>());
    }

    [Fact]
    public void Usage_commands()
    {
        Assert.Equal(Commands.UsageToday, CliParser.Parse(new[] { "usage", "today" }).Command);
        Assert.Equal(Commands.UsageVerify, CliParser.Parse(new[] { "usage", "verify" }).Command);

        var q = CliParser.Parse(new[] { "usage", "--from", "2026-12-01", "--to", "2026-12-12", "--user", "bob" });
        Assert.Equal(Commands.UsageQuery, q.Command);
        Assert.Equal("2026-12-01", q.Args!["fromDate"]!.GetValue<string>());
        Assert.Equal("bob", q.Args["user"]!.GetValue<string>());

        var e = CliParser.Parse(new[] { "usage", "export", "--format", "csv", "--out", @"C:\r.csv" });
        Assert.Equal(Commands.UsageExport, e.Command);
        Assert.Equal(@"C:\r.csv", e.OutputPath);

        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "usage", "--from", "2026-12-12", "--to", "2026-12-01" }));
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "usage", "export", "--format", "xml", "--out", "x" }));
    }

    [Fact]
    public void Config_set_reads_file_locally()
    {
        var p = CliParser.Parse(new[] { "config", "set", "--file", "c.json" });
        Assert.Equal(Commands.ConfigSet, p.Command);
        Assert.Equal("c.json", p.ConfigFile);
    }

    [Fact]
    public void Rejects_unknown_and_extra_arguments()
    {
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "explode" }));
        Assert.Throws<CliUsageException>(() => CliParser.Parse(new[] { "status", "--verbose" }));
        Assert.Throws<CliUsageException>(() => CliParser.Parse(Array.Empty<string>()));
    }
}
