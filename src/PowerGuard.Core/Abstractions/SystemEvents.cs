namespace PowerGuard.Core.Abstractions;

/// <summary>Mirrors the WTS_* session change reasons delivered with SERVICE_CONTROL_SESSIONCHANGE.</summary>
public enum SessionChangeKind
{
    ConsoleConnect = 1,
    ConsoleDisconnect = 2,
    RemoteConnect = 3,
    RemoteDisconnect = 4,
    SessionLogon = 5,
    SessionLogoff = 6,
    SessionLock = 7,
    SessionUnlock = 8,
    SessionRemoteControl = 9,
}

/// <summary>Power broadcast events the service cares about (PBT_*).</summary>
public enum PowerEventKind
{
    Suspend,
    ResumeAutomatic,
    ResumeSuspend,
    PowerStatusChange,
}

/// <summary>SCM notifications routed out of the Windows service host.</summary>
public interface ISystemEventSource
{
    event Action<SessionChangeKind, int>? SessionChanged;
    event Action<PowerEventKind>? PowerChanged;
    /// <summary>Raised from OnShutdown (the machine is shutting down, not just the service stopping).</summary>
    event Action? SystemShutdown;
}

/// <summary>Settable source for tests and for the service host to forward into.</summary>
public sealed class SystemEventSource : ISystemEventSource
{
    public event Action<SessionChangeKind, int>? SessionChanged;
    public event Action<PowerEventKind>? PowerChanged;
    public event Action? SystemShutdown;

    public void RaiseSession(SessionChangeKind kind, int sessionId) => SessionChanged?.Invoke(kind, sessionId);
    public void RaisePower(PowerEventKind kind) => PowerChanged?.Invoke(kind);
    public void RaiseShutdown() => SystemShutdown?.Invoke();
}
