namespace PowerGuard.Service.Hosting;

/// <summary>Locations under %ProgramData%\PowerGuard.</summary>
public sealed class ServicePaths
{
    public ServicePaths(string? root = null)
    {
        Root = root ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PowerGuard");
    }

    public string Root { get; }
    public string ConfigFile => Path.Combine(Root, "config.json");
    public string UsageDb => Path.Combine(Root, "usage.db");
    public string LogsDir => Path.Combine(Root, "logs");
    public string ReportsDir => Path.Combine(Root, "Reports");
    public string CleanShutdownMarker => Path.Combine(Root, "clean-shutdown.marker");
}
