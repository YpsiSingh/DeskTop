using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Tests;

public class ConfigValidatorTests
{
    private static PowerGuardConfig Valid() => new() { OwnerSid = Ids.Owner };

    [Fact]
    public void Defaults_with_owner_are_valid_and_match_spec()
    {
        var c = Valid();
        Assert.Empty(ConfigValidator.Validate(c));
        Assert.Equal(60, c.DefaultSessionLimitMinutes);
        Assert.Equal(new[] { 10, 5, 1 }, c.WarningMinutes);
        Assert.Equal(60, c.GracePeriodSeconds);
        Assert.Equal(LimitBasis.LoggedIn, c.LimitBasis);
        Assert.Equal(5, c.UsageLogging.IdleThresholdMinutes);
        Assert.False(c.UsageLogging.TrackForegroundApps);
        Assert.Equal(365, c.UsageLogging.RetentionDays);
        Assert.Equal("Ctrl+Alt+Shift+S", c.Hotkeys.QuickMenu);
    }

    [Fact]
    public void Missing_owner_is_invalid() =>
        Assert.Contains(ConfigValidator.Validate(new PowerGuardConfig()), e => e.Contains("ownerSid"));

    [Theory]
    [InlineData(0)]
    [InlineData(1441)]
    public void Session_limit_out_of_range_is_invalid(int minutes)
    {
        var c = Valid();
        c.DefaultSessionLimitMinutes = minutes;
        Assert.Contains(ConfigValidator.Validate(c), e => e.Contains("defaultSessionLimitMinutes"));
    }

    [Fact]
    public void Collects_every_error_not_just_the_first()
    {
        var c = Valid();
        c.GracePeriodSeconds = -1;
        c.WarningMinutes = new() { 5, 5 };
        c.PerUserLimits.Add(new PerUserLimit { Sid = "bob", Minutes = 30 });
        c.Schedules.Add(new ScheduleConfig { Time = "25:99" });
        c.UsageLogging.RetentionDays = 1;
        var errors = ConfigValidator.Validate(c);
        Assert.True(errors.Count >= 5, string.Join("\n", errors));
    }

    [Fact]
    public void Duplicate_per_user_limits_are_invalid()
    {
        var c = Valid();
        c.PerUserLimits.Add(new PerUserLimit { Sid = Ids.OtherUser, Minutes = 30 });
        c.PerUserLimits.Add(new PerUserLimit { Sid = Ids.OtherUser, Minutes = 45 });
        Assert.Contains(ConfigValidator.Validate(c), e => e.Contains("more than once"));
    }

    [Fact]
    public void LogoffUser_trigger_without_target_is_invalid_unless_session_scoped()
    {
        var c = Valid();
        c.Triggers.Add(new TriggerConfig { Type = TriggerType.SystemIdle, Action = PowerAction.LogoffUser,
            Parameters = new() { ["minutes"] = System.Text.Json.JsonSerializer.SerializeToElement(30) } });
        Assert.Contains(ConfigValidator.Validate(c), e => e.Contains("needs a target"));

        c.Triggers[0].Type = TriggerType.WorkstationLocked;
        Assert.Empty(ConfigValidator.Validate(c));
    }

    [Theory]
    [InlineData("Ctrl+Alt+Shift+S", true)]
    [InlineData("Win+F12", true)]
    [InlineData("Shift+S", false)]
    [InlineData("Ctrl+Alt", false)]
    [InlineData("Ctrl+S+T", false)]
    [InlineData("", false)]
    public void Hotkey_gestures(string text, bool ok) => Assert.Equal(ok, HotkeyGesture.TryParse(text, out _));
}

public class ConfigSerializerTests
{
    [Fact]
    public void Round_trips_with_camelCase_and_string_enums()
    {
        var c = new PowerGuardConfig { OwnerSid = Ids.Owner, LimitBasis = LimitBasis.Active };
        c.Triggers.Add(new TriggerConfig { Id = "t1", Type = TriggerType.BatteryLow, Action = PowerAction.Hibernate,
            Parameters = new() { ["percent"] = System.Text.Json.JsonSerializer.SerializeToElement(10) } });
        c.Schedules.Add(new ScheduleConfig { Days = new() { DayOfWeek.Monday } });

        var json = ConfigSerializer.Serialize(c);
        Assert.Contains("\"limitBasis\": \"Active\"", json);
        Assert.Contains("\"BatteryLow\"", json);
        Assert.Contains("\"Monday\"", json);

        var back = ConfigSerializer.Deserialize(json);
        Assert.Equal(LimitBasis.Active, back.LimitBasis);
        Assert.Equal(PowerAction.Hibernate, back.Triggers.Single().Action);
        Assert.Empty(ConfigValidator.Validate(back));
    }

    [Fact]
    public void Partial_file_gets_safe_defaults()
    {
        var c = ConfigSerializer.Deserialize($$"""{ "schemaVersion": 1, "ownerSid": "{{Ids.Owner}}" }""");
        Assert.Equal(60, c.DefaultSessionLimitMinutes);
        Assert.Empty(ConfigValidator.Validate(c));
    }

    [Fact]
    public void Migrates_pre_release_files()
    {
        var c = ConfigSerializer.Deserialize($$"""{ "ownerSid": "{{Ids.Owner}}", "sessionLimitMinutes": 45 }""");
        Assert.Equal(1, c.SchemaVersion);
        Assert.Equal(45, c.DefaultSessionLimitMinutes);
    }

    [Fact]
    public void Rejects_newer_schema_and_bad_json()
    {
        Assert.Throws<ConfigException>(() => ConfigSerializer.Deserialize("""{ "schemaVersion": 99 }"""));
        Assert.Throws<ConfigException>(() => ConfigSerializer.Deserialize("{ not json"));
        Assert.Throws<ConfigException>(() => ConfigSerializer.Deserialize("""{ "limitBasis": "Sometimes" }"""));
    }
}

public class ConfigStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pg-tests-" + Guid.NewGuid().ToString("N"));
    private string ConfigPath => Path.Combine(_dir, "config.json");

    public ConfigStoreTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Missing_file_uses_installer_owner()
    {
        var (cfg, warning) = ConfigStore.LoadOrCreate(ConfigPath, Ids.Owner);
        Assert.Null(warning);
        Assert.Equal(Ids.Owner, cfg.OwnerSid);
    }

    [Fact]
    public void Corrupt_file_is_moved_aside_and_owner_kept_when_readable()
    {
        File.WriteAllText(ConfigPath, $$"""{ "schemaVersion": 1, "ownerSid": "{{Ids.Owner}}", "gracePeriodSeconds": -5 }""");
        var (cfg, warning) = ConfigStore.LoadOrCreate(ConfigPath, bootstrapOwnerSid: Ids.OtherUser);
        Assert.NotNull(warning);
        Assert.Equal(Ids.Owner, cfg.OwnerSid);
        Assert.Equal(60, cfg.GracePeriodSeconds);
        Assert.False(File.Exists(ConfigPath));
        Assert.Single(Directory.GetFiles(_dir, "config.json.invalid-*"));
    }

    [Fact]
    public void TryApply_validates_writes_atomically_secures_and_notifies()
    {
        var acl = new Mock<IFileAclManager>();
        var store = new ConfigStore(ConfigPath, acl.Object, new PowerGuardConfig { OwnerSid = Ids.Owner });
        PowerGuardConfig? seen = null;
        store.Changed += c => seen = c;

        var bad = store.Snapshot();
        bad.DefaultSessionLimitMinutes = 0;
        Assert.NotEmpty(store.TryApply(bad));
        Assert.False(File.Exists(ConfigPath));
        Assert.Null(seen);

        var good = store.Snapshot();
        good.DefaultSessionLimitMinutes = 90;
        Assert.Empty(store.TryApply(good));
        Assert.Equal(90, ConfigSerializer.Deserialize(File.ReadAllText(ConfigPath)).DefaultSessionLimitMinutes);
        Assert.Equal(90, seen!.DefaultSessionLimitMinutes);
        Assert.False(File.Exists(ConfigPath + ".tmp"));
        acl.Verify(a => a.SecureFile(It.IsAny<string>(), Ids.Owner), Times.Once);
    }

    [Fact]
    public void Snapshot_is_a_copy()
    {
        var store = new ConfigStore(ConfigPath, Mock.Of<IFileAclManager>(), new PowerGuardConfig { OwnerSid = Ids.Owner });
        store.Snapshot().DefaultSessionLimitMinutes = 5;
        Assert.Equal(60, store.Snapshot().DefaultSessionLimitMinutes);
    }
}
