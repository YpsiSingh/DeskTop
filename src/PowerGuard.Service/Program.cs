using Microsoft.Win32;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Ipc.Handlers;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;
using PowerGuard.Service.Hosting;
using PowerGuard.Service.Ipc;
using PowerGuard.Service.Security;
using PowerGuard.Service.Win32;
using PowerGuard.Service.Helpers;
using PowerGuard.Core.Usage;
using PowerGuard.Core.Limits;
using PowerGuard.Service.Usage;
using PowerGuard.Core.Triggers;
using Serilog;
using Serilog.Events;

namespace PowerGuard.Service;

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 2 && args[0] == "--reset-owner")
            return ResetOwner(args[1]);

        var paths = new ServicePaths();
        Directory.CreateDirectory(paths.LogsDir);

        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Information()
            .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
            .Enrich.FromLogContext()
            .WriteTo.File(Path.Combine(paths.LogsDir, "powerguard-.log"),
                rollingInterval: RollingInterval.Day, retainedFileCountLimit: 30,
                outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {SourceContext} {Message:lj}{NewLine}{Exception}")
            .WriteTo.EventLog("PowerGuard", manageEventSource: false, restrictedToMinimumLevel: LogEventLevel.Information)
            .CreateLogger();

        try
        {
            var builder = Host.CreateApplicationBuilder(args);
            builder.Services.AddWindowsService(o => o.ServiceName = "PowerGuard");
            if (Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
                builder.Services.AddSingleton<IHostLifetime, PowerGuardServiceLifetime>();
            builder.Services.AddSerilog();
            ConfigureServices(builder.Services, paths);
            builder.Build().Run();
            return 0;
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "PowerGuard service terminated unexpectedly");
            return 1;
        }
        finally
        {
            Log.CloseAndFlush();
        }
    }

    internal static void ConfigureServices(IServiceCollection services, ServicePaths paths)
    {
        services.AddSingleton(paths);
        services.AddSingleton<IClock>(SystemClock.Instance);
        services.AddSingleton<IFileAclManager, WindowsFileAclManager>();
        services.AddSingleton<IAccountResolver, WindowsAccountResolver>();
        services.AddSingleton<ICredentialVerifier, WindowsCredentialVerifier>();
        services.AddSingleton<CredentialGate>();
        // Audit entries go to Serilog (file + Event Log), memory (last 500), and the hash-chained usage log.
        services.AddSingleton<IAuditLog>(sp => new UsageAuditLog(new InMemoryAuditLog(500, SerilogAuditSink.Write),
            new Lazy<UsageRecorder>(sp.GetRequiredService<UsageRecorder>)));
        services.AddSingleton(sp => CreateConfigStore(paths, sp.GetRequiredService<IFileAclManager>()));

        services.AddSingleton<SystemEventSource>();
        services.AddSingleton<ISystemEventSource>(sp => sp.GetRequiredService<SystemEventSource>());
        services.AddSingleton<EventHub>();
        services.AddSingleton<ISessionManager, WindowsSessionManager>();
        services.AddSingleton<WtsNotifier>();
        services.AddSingleton<IdleTracker>();
        services.AddSingleton<IIdleMonitor>(sp => sp.GetRequiredService<IdleTracker>());
        services.AddSingleton<HelperLauncher>();
        services.AddSingleton<SessionHelperManager>();
        services.AddHostedService(sp => sp.GetRequiredService<SessionHelperManager>());
        services.AddSingleton<INotifier>(sp => new RecordingNotifier(sp.GetRequiredService<SessionHelperManager>(),
            new Lazy<UsageRecorder>(sp.GetRequiredService<UsageRecorder>)));
        services.AddSingleton<IUsageStore>(sp =>
        {
            sp.GetRequiredService<ConfigStore>(); // folder is created and secured first
            return new SqliteUsageStore(paths.UsageDb);
        });
        services.AddSingleton(sp => new UsageQueryService(sp.GetRequiredService<IUsageStore>(), sp.GetRequiredService<IClock>()));
        services.AddSingleton<UsageRecorder>();
        services.AddHostedService(sp => sp.GetRequiredService<UsageRecorder>());
        services.AddSingleton<IRequestHandler, UsageTodayHandler>();
        services.AddSingleton<IRequestHandler, UsageQueryHandler>();
        services.AddSingleton<IRequestHandler, UsageVerifyHandler>();
        services.AddSingleton<IRequestHandler, AuditListHandler>();
        services.AddSingleton<IRequestHandler>(sp => new UsageExportHandler(sp.GetRequiredService<UsageQueryService>(),
            (r, scope, f, t) => PowerGuard.Core.Reports.UsagePdfReport.Render(r, scope, f, t, TimeZoneInfo.Local, DateTimeOffset.UtcNow)));
        services.AddSingleton<ISessionLocker>(sp => sp.GetRequiredService<SessionHelperManager>());
        services.AddSingleton<IPowerManager, WindowsPowerManager>();
        services.AddSingleton(sp =>
        {
            var config = sp.GetRequiredService<ConfigStore>();
            return new ActionCoordinator(sp.GetRequiredService<ISessionManager>(), sp.GetRequiredService<IPowerManager>(),
                sp.GetRequiredService<INotifier>(), sp.GetRequiredService<IAuditLog>(), sp.GetRequiredService<IClock>(),
                config.Snapshot);
        });

        services.AddSingleton<IRequestHandler, PingHandler>();
        services.AddSingleton<IRequestHandler>(sp => new StatusHandler(sp.GetRequiredService<ConfigStore>(),
            sp.GetRequiredService<IAccountResolver>(), sp.GetRequiredService<IClock>(),
            () => sp.GetRequiredService<ActionCoordinator>().Pending, sp.GetRequiredService<PauseState>()));
        services.AddSingleton<IRequestHandler, SessionsListHandler>();
        services.AddSingleton<IRequestHandler, ActionScheduleHandler>();
        services.AddSingleton<IRequestHandler, ActionCancelHandler>();
        services.AddSingleton<PauseState>();
        services.AddSingleton<ISystemProbe, WindowsSystemProbe>();
        services.AddSingleton(sp => new TriggerEngine(sp.GetRequiredService<ActionCoordinator>(), sp.GetRequiredService<ISessionManager>(),
            sp.GetRequiredService<IIdleMonitor>(), sp.GetRequiredService<ISystemProbe>(), sp.GetRequiredService<SessionLimitTracker>(),
            sp.GetRequiredService<PauseState>(), sp.GetRequiredService<IAuditLog>(), sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<ConfigStore>().Snapshot));
        services.AddHostedService<TriggerService>();
        services.AddSingleton<IRequestHandler, PauseHandler>();
        services.AddSingleton<ILimitStateStore, FileLimitStateStore>();
        services.AddSingleton(sp =>
        {
            var config = sp.GetRequiredService<ConfigStore>();
            return new SessionLimitTracker(sp.GetRequiredService<ISessionManager>(), sp.GetRequiredService<IIdleMonitor>(),
                sp.GetRequiredService<INotifier>(), sp.GetRequiredService<IAuditLog>(), sp.GetRequiredService<IClock>(),
                config.Snapshot, sp.GetRequiredService<ILimitStateStore>(), pause: sp.GetRequiredService<PauseState>());
        });
        services.AddSingleton(sp => new ScheduleRunner(sp.GetRequiredService<ActionCoordinator>(), sp.GetRequiredService<IAuditLog>(),
            sp.GetRequiredService<IClock>(), sp.GetRequiredService<ConfigStore>().Snapshot, pause: sp.GetRequiredService<PauseState>()));
        services.AddHostedService<LimitsService>();
        services.AddHostedService<ReportService>();
        services.AddSingleton<IRequestHandler>(sp =>
        {
            var limits = sp.GetRequiredService<SessionLimitTracker>();
            return new ActionExtendHandler(sp.GetRequiredService<ActionCoordinator>(),
                (id, minutes, sid, _) => Task.FromResult(limits.Extend(id, TimeSpan.FromMinutes(minutes), sid)));
        });
        services.AddSingleton<IRequestHandler, LimitsStatusHandler>();
        services.AddSingleton<IRequestHandler, LimitsCancelHandler>();
        services.AddSingleton<IRequestHandler, EventsSubscribeHandler>();
        services.AddSingleton<IRequestHandler, ConfigGetHandler>();
        services.AddSingleton<IRequestHandler, ConfigSetHandler>();
        services.AddSingleton<IRequestHandler, OwnerSetHandler>();
        services.AddSingleton(sp =>
        {
            var config = sp.GetRequiredService<ConfigStore>();
            return new RequestDispatcher(sp.GetServices<IRequestHandler>(), () => config.OwnerSid,
                sp.GetRequiredService<IAuditLog>(), sp.GetRequiredService<IClock>());
        });

        services.AddHostedService<EventPublisher>();
        services.AddHostedService<PipeServer>();
    }

    private static ConfigStore CreateConfigStore(ServicePaths paths, IFileAclManager acl)
    {
        var installOwner = OwnerBootstrap.ReadInstallOwnerSid();
        var (config, warning) = ConfigStore.LoadOrCreate(paths.ConfigFile, installOwner);
        if (warning is not null) Log.Warning("{Warning}", warning);

        // Administrator recovery: --reset-owner left a pending owner in HKLM.
        var pending = OwnerBootstrap.TakePendingResetOwner();
        if (pending is not null)
        {
            Log.Warning("Ownership reset by administrator from {Old} to {New}", config.OwnerSid, pending);
            config.OwnerSid = pending;
        }

        if (!ConfigValidator.IsValidSid(config.OwnerSid))
            Log.Error("No owner is configured. Only SYSTEM can use PowerGuard until the installer sets {Key}\\{Value}.",
                OwnerBootstrap.RegistryKey, OwnerBootstrap.ValueName);
        else
        {
            acl.SecureDirectory(paths.Root, config.OwnerSid);
            TryApplyServiceDacl(config.OwnerSid);
        }

        var store = new ConfigStore(paths.ConfigFile, acl, config);
        if (ConfigValidator.IsValidSid(config.OwnerSid)) store.Persist();

        // Re-secure the data folder whenever ownership moves.
        string lastOwner = config.OwnerSid;
        store.Changed += cfg =>
        {
            if (string.Equals(cfg.OwnerSid, lastOwner, StringComparison.OrdinalIgnoreCase)) return;
            lastOwner = cfg.OwnerSid;
            acl.SecureDirectory(paths.Root, cfg.OwnerSid);
            TryApplyServiceDacl(cfg.OwnerSid);
        };
        return store;
    }

    private static void TryApplyServiceDacl(string ownerSid)
    {
        if (!Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService()) return;
        try
        {
            ServiceDaclManager.Apply("PowerGuard", ownerSid);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Could not apply the service DACL for owner {Owner}", ownerSid);
        }
    }

    /// <summary>
    /// Elevated administrator recovery when the owner account is lost. Records the new owner in
    /// HKLM; the service applies it (as SYSTEM) on next start.
    /// </summary>
    private static int ResetOwner(string account)
    {
        var resolver = new WindowsAccountResolver();
        if (!resolver.TryResolveUser(account, out var sid, out var name))
        {
            Console.Error.WriteLine($"'{account}' is not a known user account.");
            return 2;
        }
        try
        {
            OwnerBootstrap.SetPendingResetOwner(sid);
        }
        catch (UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Run this from an elevated (Administrator) prompt.");
            return 5;
        }
        Console.WriteLine($"New owner {name} ({sid}) will be applied when the PowerGuard service next starts.");
        Console.WriteLine("Restart it with: sc stop PowerGuard && sc start PowerGuard");
        return 0;
    }
}
