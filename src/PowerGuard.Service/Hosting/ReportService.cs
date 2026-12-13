using System.Text;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;
using PowerGuard.Core.Reports;
using PowerGuard.Core.Usage;

namespace PowerGuard.Service.Hosting;

/// <summary>Saves scheduled daily/weekly usage reports into %ProgramData%\PowerGuard\Reports (checks every 15 min).</summary>
public sealed class ReportService : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);
    private readonly ConfigStore _config;
    private readonly UsageQueryService _usage;
    private readonly ServicePaths _paths;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly ILogger<ReportService> _log;

    public ReportService(ConfigStore config, UsageQueryService usage, ServicePaths paths, IAuditLog audit, IClock clock, ILogger<ReportService> log)
    {
        _config = config;
        _usage = usage;
        _paths = paths;
        _audit = audit;
        _clock = clock;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromMinutes(2), ct).ConfigureAwait(false); // let start-up finish
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _log.LogWarning(ex, "Scheduled report failed");
            }
            await Task.Delay(Interval, ct).ConfigureAwait(false);
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        var cfg = _config.Snapshot().UsageLogging;
        if (!cfg.Enabled || !(cfg.Reports.Daily || cfg.Reports.Weekly)) return;

        Directory.CreateDirectory(_paths.ReportsDir); // inherits the SYSTEM + owner ACL of the data folder
        var existing = Directory.EnumerateFiles(_paths.ReportsDir).Select(Path.GetFileName).OfType<string>()
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var today = _usage.Today;

        foreach (var report in ReportPlanner.Due(cfg.Reports, today, existing))
        {
            var r = await _usage.QueryAsync(report.From, report.To, ct: ct).ConfigureAwait(false);
            var bytes = cfg.Reports.Format == "csv"
                ? Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(UsageReconstructor.ToCsv(r, _usage.TimeZone))).ToArray()
                : UsagePdfReport.Render(r, "All users", report.From, report.To, _usage.TimeZone, _clock.UtcNow);
            var path = Path.Combine(_paths.ReportsDir, report.FileName);
            var tmp = path + ".tmp";
            await File.WriteAllBytesAsync(tmp, bytes, ct).ConfigureAwait(false);
            File.Move(tmp, path, overwrite: true);
            _audit.Write(new AuditEntry(_clock.UtcNow, "ReportSaved", $"Saved {report.Kind} usage report {report.FileName}."));
        }

        foreach (var old in ReportPlanner.Expired(existing, today, cfg.Reports.KeepDays))
            File.Delete(Path.Combine(_paths.ReportsDir, old));
    }
}
