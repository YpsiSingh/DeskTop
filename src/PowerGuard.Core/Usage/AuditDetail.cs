using System.Text.RegularExpressions;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Usage;

/// <summary>
/// Encodes an audit entry into the Detail column of an "Audit" raw event and back:
/// <c>[Warning/]Category: message [command]</c>. Info severity carries no prefix, so rows written
/// before severity was stored still parse.
/// </summary>
public static partial class AuditDetail
{
    public static string Format(AuditEntry e) =>
        (e.Severity == AuditSeverity.Info ? "" : e.Severity + "/") + $"{e.Category}: {e.Message}" +
        (e.Command is null ? "" : $" [{e.Command}]");

    public static AuditEntry Parse(RawEventRow row)
    {
        var detail = row.Detail ?? "";
        var severity = AuditSeverity.Info;
        var slash = detail.IndexOf('/');
        var colon = detail.IndexOf(": ", StringComparison.Ordinal);
        if (slash > 0 && (colon < 0 || slash < colon) && Enum.TryParse<AuditSeverity>(detail[..slash], out var sev))
        {
            severity = sev;
            detail = detail[(slash + 1)..];
            colon = detail.IndexOf(": ", StringComparison.Ordinal);
        }
        string category = row.Type == UsageEventTypes.Warning ? "WarningShown" : "Audit", message = detail;
        if (colon > 0 && row.Type == UsageEventTypes.Audit)
        {
            category = detail[..colon];
            message = detail[(colon + 2)..];
        }
        string? command = null;
        var m = CommandSuffix().Match(message);
        if (m.Success)
        {
            command = m.Groups[1].Value;
            message = message[..m.Index];
        }
        return new AuditEntry(row.TimestampUtc, category, message, severity, row.UserSid, null, command);
    }

    [GeneratedRegex(@" \[([a-z]+(?:\.[a-z]+)*)\]$")]
    private static partial Regex CommandSuffix();
}
