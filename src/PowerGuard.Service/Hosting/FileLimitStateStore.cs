using System.Globalization;
using System.Text.Json;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Limits;

namespace PowerGuard.Service.Hosting;

/// <summary>Daily allowance counters in %ProgramData%\PowerGuard\limits-state.json (SYSTEM + owner ACL).</summary>
public sealed class FileLimitStateStore : ILimitStateStore
{
    private readonly string _path;
    private readonly IFileAclManager _acl;
    private readonly ConfigStore _config;
    private DateTime _lastWrite = DateTime.MinValue;

    public FileLimitStateStore(ServicePaths paths, IFileAclManager acl, ConfigStore config)
    {
        _path = Path.Combine(paths.Root, "limits-state.json");
        _acl = acl;
        _config = config;
    }

    private sealed record Row(string Sid, string Day, double LoggedInSeconds, double ActiveSeconds);

    public Dictionary<DailyUsageKey, DailyUsage> Load()
    {
        try
        {
            if (!File.Exists(_path)) return new();
            var rows = JsonSerializer.Deserialize<List<Row>>(File.ReadAllText(_path)) ?? new();
            return rows.ToDictionary(
                r => new DailyUsageKey(r.Sid, DateOnly.ParseExact(r.Day, "yyyy-MM-dd", CultureInfo.InvariantCulture)),
                r => new DailyUsage { LoggedIn = TimeSpan.FromSeconds(r.LoggedInSeconds), Active = TimeSpan.FromSeconds(r.ActiveSeconds) });
        }
        catch (Exception ex) when (ex is IOException or JsonException or FormatException)
        {
            return new();
        }
    }

    public void Save(IReadOnlyDictionary<DailyUsageKey, DailyUsage> state)
    {
        // At most once a minute: enough to survive a crash without hammering the disk.
        if (DateTime.UtcNow - _lastWrite < TimeSpan.FromMinutes(1)) return;
        _lastWrite = DateTime.UtcNow;
        var rows = state.Select(kv => new Row(kv.Key.UserSid, kv.Key.Day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            kv.Value.LoggedIn.TotalSeconds, kv.Value.Active.TotalSeconds)).ToList();
        var temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(rows));
        if (ConfigValidator.IsValidSid(_config.OwnerSid)) _acl.SecureFile(temp, _config.OwnerSid);
        File.Move(temp, _path, overwrite: true);
    }
}
