using PowerGuard.Core.Models;
using Serilog.Events;

namespace PowerGuard.Service.Hosting;

/// <summary>Forwards audit entries to Serilog (rolling file + Windows Event Log).</summary>
public static class SerilogAuditSink
{
    public static void Write(AuditEntry e)
    {
        var level = e.Severity switch
        {
            AuditSeverity.Error => LogEventLevel.Error,
            AuditSeverity.Warning => LogEventLevel.Warning,
            _ => LogEventLevel.Information,
        };
        Serilog.Log.ForContext("Audit", true)
            .Write(level, "[{Category}] {Message} (caller {CallerSid}, pid {CallerPid}, command {Command})",
                e.Category, e.Message, e.CallerSid, e.CallerProcessId, e.Command);
    }
}
