using System.Text.Json.Serialization;

namespace PowerGuard.Core.Ipc;

/// <summary>
/// Messages between the service and the per-session helper (PowerGuard.Tray.exe --session-helper),
/// framed like the main pipe but carried on inherited anonymous pipes. The helper can only report
/// and display; it can't request actions.
/// </summary>
public sealed class HelperMessage
{
    public const string Report = "report";       // helper -> service: idleMs, foreground*
    public const string Notify = "notify";       // service -> helper: title, message, seconds
    public const string Lock = "lock";           // service -> helper: LockWorkStation
    public const string Configure = "configure"; // service -> helper: sampleForeground, reportSeconds
    public const string Exit = "exit";           // service -> helper

    [JsonPropertyName("type")] public string Type { get; set; } = "";
    [JsonPropertyName("idleMs")] public long? IdleMs { get; set; }
    [JsonPropertyName("foregroundApp")] public string? ForegroundApp { get; set; }
    [JsonPropertyName("foregroundTitle")] public string? ForegroundTitle { get; set; }
    [JsonPropertyName("title")] public string? Title { get; set; }
    [JsonPropertyName("message")] public string? Message { get; set; }
    [JsonPropertyName("seconds")] public int? Seconds { get; set; }
    [JsonPropertyName("sampleForeground")] public bool? SampleForeground { get; set; }
    [JsonPropertyName("reportSeconds")] public int? ReportSeconds { get; set; }
}
