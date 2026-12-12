using System.Text.Json.Serialization;

namespace PowerGuard.Core.Models;

/// <summary>System or session action PowerGuard can perform.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<PowerAction>))]
public enum PowerAction
{
    Shutdown,
    Restart,
    LogoffUser,
    LogoffAll,
    Sleep,
    Hibernate,
    Lock,
}

/// <summary>What the session limit counts.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<LimitBasis>))]
public enum LimitBasis
{
    LoggedIn,
    Active,
}

[JsonConverter(typeof(JsonStringEnumConverter<TriggerType>))]
public enum TriggerType
{
    Manual,
    Countdown,
    Scheduled,
    SessionDuration,
    DailyAllowance,
    SystemIdle,
    BatteryLow,
    CpuLow,
    ProcessExit,
    NetworkDisconnected,
    NetworkSlow,
    RemoteDisconnected,
    WorkstationLocked,
}
