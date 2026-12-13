using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace PowerGuard.Core.Config;

/// <summary>Reads and writes config.json, migrating older schema versions forward.</summary>
public static class ConfigSerializer
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Serialize(PowerGuardConfig config) => JsonSerializer.Serialize(config, Options);

    /// <summary>
    /// Parses config JSON. Throws <see cref="ConfigException"/> for malformed JSON or a schema
    /// version newer than this build understands.
    /// </summary>
    public static PowerGuardConfig Deserialize(string json)
    {
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });
        }
        catch (JsonException ex)
        {
            throw new ConfigException($"config.json is not valid JSON: {ex.Message}", ex);
        }

        if (node is not JsonObject obj)
            throw new ConfigException("config.json must contain a JSON object.");

        var version = obj["schemaVersion"]?.GetValue<int>() ?? 0;
        if (version > PowerGuardConfig.CurrentSchemaVersion)
            throw new ConfigException(
                $"config.json schemaVersion {version} is newer than supported ({PowerGuardConfig.CurrentSchemaVersion}).");

        Migrate(obj, version);

        try
        {
            return obj.Deserialize<PowerGuardConfig>(Options)
                   ?? throw new ConfigException("config.json deserialized to null.");
        }
        catch (JsonException ex)
        {
            throw new ConfigException($"config.json has an invalid value: {ex.Message}", ex);
        }
    }

    /// <summary>Upgrades a raw config object in place, one version at a time.</summary>
    private static void Migrate(JsonObject obj, int fromVersion)
    {
        // Version 0 = files written before schemaVersion existed (pre-release builds).
        if (fromVersion < 1)
        {
            // pre-release name for the session limit
            if (obj["sessionLimitMinutes"] is { } legacy && obj["defaultSessionLimitMinutes"] is null)
            {
                obj.Remove("sessionLimitMinutes");
                obj["defaultSessionLimitMinutes"] = legacy;
            }
            obj["schemaVersion"] = 1;
        }
        // Future migrations: if (fromVersion < 2) { ... obj["schemaVersion"] = 2; }
    }
}

public sealed class ConfigException : Exception
{
    public ConfigException(string message, Exception? inner = null) : base(message, inner) { }
}
