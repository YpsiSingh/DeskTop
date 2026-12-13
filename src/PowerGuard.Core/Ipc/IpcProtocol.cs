using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace PowerGuard.Core.Ipc;

public static class IpcConstants
{
    /// <summary>Pipe name; full path is \\.\pipe\PowerGuard.</summary>
    public const string PipeName = "PowerGuard";
    public const int ProtocolVersion = 1;
    public const int MaxFrameBytes = 1024 * 1024;
    public static readonly TimeSpan RequestReadTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan IdleConnectionTimeout = TimeSpan.FromSeconds(30);
}

/// <summary>Command names. See docs/DESIGN.md for args and results.</summary>
public static class Commands
{
    public const string Ping = "ping";
    public const string Status = "status";
    public const string ConfigGet = "config.get";
    public const string ConfigSet = "config.set";
    public const string OwnerSet = "owner.set";
    public const string SessionsList = "sessions.list";
    public const string ActionSchedule = "action.schedule";
    public const string ActionCancel = "action.cancel";
    public const string ActionExtend = "action.extend";
    public const string PauseSet = "pause.set";
    public const string EventsSubscribe = "events.subscribe";
    public const string UsageQuery = "usage.query";
    public const string UsageToday = "usage.today";
    public const string UsageExport = "usage.export";
    public const string UsageVerify = "usage.verify";
    public const string AuditList = "audit.list";
    public const string LimitsStatus = "limits.status";
    public const string LimitsCancel = "limits.cancel";
}

public static class IpcErrorCodes
{
    public const string BadRequest = "BadRequest";
    public const string UnsupportedVersion = "UnsupportedVersion";
    public const string UnknownCommand = "UnknownCommand";
    public const string Unauthorized = "Unauthorized";
    public const string ElevationRequired = "ElevationRequired";
    public const string ValidationFailed = "ValidationFailed";
    public const string Conflict = "Conflict";
    public const string NotFound = "NotFound";
    public const string CredentialRequired = "CredentialRequired";
    public const string Internal = "Internal";
}

public sealed class IpcRequest
{
    [JsonPropertyName("v")] public int Version { get; set; } = IpcConstants.ProtocolVersion;
    [JsonPropertyName("id")] public string Id { get; set; } = Guid.NewGuid().ToString("N");
    [JsonPropertyName("command")] public string Command { get; set; } = "";
    [JsonPropertyName("args")] public JsonObject? Args { get; set; }
}

public sealed class IpcError
{
    [JsonPropertyName("code")] public string Code { get; set; } = "";
    [JsonPropertyName("message")] public string Message { get; set; } = "";
    [JsonPropertyName("details")] public List<string>? Details { get; set; }
}

public sealed class IpcResponse
{
    [JsonPropertyName("v")] public int Version { get; set; } = IpcConstants.ProtocolVersion;
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("result")] public JsonNode? Result { get; set; }
    [JsonPropertyName("error")] public IpcError? Error { get; set; }

    public static IpcResponse Success(string id, JsonNode? result) => new() { Id = id, Ok = true, Result = result };

    public static IpcResponse Failure(string id, string code, string message, List<string>? details = null) =>
        new() { Id = id, Ok = false, Error = new IpcError { Code = code, Message = message, Details = details } };
}

public static class IpcJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    public static JsonNode? ToNode<T>(T value) => JsonSerializer.SerializeToNode(value, Options);

    public static T? FromNode<T>(JsonNode? node) => node is null ? default : node.Deserialize<T>(Options);
}

/// <summary>Length-prefixed (uint32 LE) UTF-8 JSON frames.</summary>
public static class IpcFraming
{
    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, IpcJson.Options);
        if (payload.Length > IpcConstants.MaxFrameBytes)
            throw new IpcProtocolException($"Message of {payload.Length} bytes exceeds the {IpcConstants.MaxFrameBytes}-byte limit.");
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)payload.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Reads one frame. Returns default when the peer closed the stream cleanly before a header.</summary>
    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        if (!await ReadExactlyOrEofAsync(stream, header, ct).ConfigureAwait(false)) return default;
        var length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length == 0 || length > IpcConstants.MaxFrameBytes)
            throw new IpcProtocolException($"Invalid frame length {length}.");
        var payload = new byte[length];
        if (!await ReadExactlyOrEofAsync(stream, payload, ct).ConfigureAwait(false))
            throw new IpcProtocolException("Stream ended inside a frame.");
        try
        {
            return JsonSerializer.Deserialize<T>(payload, IpcJson.Options);
        }
        catch (JsonException ex)
        {
            throw new IpcProtocolException("Frame is not valid JSON: " + ex.Message);
        }
    }

    private static async Task<bool> ReadExactlyOrEofAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (read == 0) return false;
                throw new IpcProtocolException("Stream ended inside a frame.");
            }
            read += n;
        }
        return true;
    }
}

public sealed class IpcProtocolException : Exception
{
    public IpcProtocolException(string message) : base(message) { }
}
