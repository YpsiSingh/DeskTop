using PowerGuard.Core.Abstractions;

namespace PowerGuard.Core.Config;

/// <summary>
/// Thread-safe owner of config.json. Only the service writes the file; writes are atomic
/// (temp file + replace) and the file is re-secured after each write.
/// </summary>
public sealed class ConfigStore
{
    private readonly string _path;
    private readonly IFileAclManager _acl;
    private readonly object _gate = new();
    private PowerGuardConfig _current;

    public ConfigStore(string path, IFileAclManager acl, PowerGuardConfig initial)
    {
        _path = path;
        _acl = acl;
        _current = initial;
    }

    public string Path => _path;

    /// <summary>Raised after a new configuration is applied.</summary>
    public event Action<PowerGuardConfig>? Changed;

    /// <summary>A copy of the current configuration; callers may modify it freely.</summary>
    public PowerGuardConfig Snapshot()
    {
        lock (_gate) return _current.Clone();
    }

    public string OwnerSid
    {
        get { lock (_gate) return _current.OwnerSid; }
    }

    /// <summary>
    /// Loads config from disk, or returns a default config with <paramref name="bootstrapOwnerSid"/>
    /// if the file is missing. A corrupt file is renamed aside and replaced with defaults so the
    /// service still starts in a safe state.
    /// </summary>
    public static (PowerGuardConfig Config, string? Warning) LoadOrCreate(string path, string? bootstrapOwnerSid)
    {
        if (File.Exists(path))
        {
            try
            {
                var cfg = ConfigSerializer.Deserialize(File.ReadAllText(path));
                var errors = ConfigValidator.Validate(cfg);
                if (errors.Count == 0) return (cfg, null);
                return (SafeDefaults(cfg.OwnerSid, bootstrapOwnerSid, path),
                    "config.json failed validation and was replaced with defaults: " + string.Join(" ", errors));
            }
            catch (ConfigException ex)
            {
                return (SafeDefaults(null, bootstrapOwnerSid, path),
                    "config.json could not be read and was replaced with defaults: " + ex.Message);
            }
        }

        return (new PowerGuardConfig { OwnerSid = bootstrapOwnerSid ?? "" }, null);
    }

    private static PowerGuardConfig SafeDefaults(string? fileOwner, string? bootstrapOwner, string path)
    {
        // Keep the bad file for the owner to inspect.
        var aside = path + ".invalid-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss");
        try { File.Move(path, aside); } catch (IOException) { }
        var owner = ConfigValidator.IsValidSid(fileOwner) ? fileOwner! : bootstrapOwner ?? "";
        return new PowerGuardConfig { OwnerSid = owner };
    }

    /// <summary>Validates and applies a new configuration. Returns validation errors (empty on success).</summary>
    public IReadOnlyList<string> TryApply(PowerGuardConfig next)
    {
        var errors = ConfigValidator.Validate(next);
        if (errors.Count > 0) return errors;

        lock (_gate)
        {
            Save(next);
            _current = next.Clone();
        }
        Changed?.Invoke(next.Clone());
        return errors;
    }

    /// <summary>Writes the current configuration (used at first start).</summary>
    public void Persist()
    {
        lock (_gate) Save(_current);
    }

    private void Save(PowerGuardConfig cfg)
    {
        var dir = System.IO.Path.GetDirectoryName(_path)!;
        Directory.CreateDirectory(dir);
        var temp = _path + ".tmp";
        File.WriteAllText(temp, ConfigSerializer.Serialize(cfg));
        if (ConfigValidator.IsValidSid(cfg.OwnerSid)) _acl.SecureFile(temp, cfg.OwnerSid);
        File.Move(temp, _path, overwrite: true);
    }
}
