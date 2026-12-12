using PowerGuard.Core.Models;

namespace PowerGuard.Core.Actions;

/// <summary>Who an action applies to. Null target = the whole machine (shutdown, sleep, ...).</summary>
public sealed record ActionTarget(int? SessionId = null, string? UserName = null, string? UserSid = null, bool All = false)
{
    public override string ToString() =>
        All ? "all users" : SessionId is { } id ? $"session {id}" : UserName ?? UserSid ?? "machine";
}

public sealed record ActionRequest(
    PowerAction Action,
    TimeSpan Delay,
    bool Force,
    ActionTarget? Target,
    string Source,
    string? RequestedBySid,
    bool Silent = false);

public sealed record PendingAction(
    string Id,
    PowerAction Action,
    ActionTarget? Target,
    bool Force,
    DateTimeOffset CreatedUtc,
    DateTimeOffset DeadlineUtc,
    string Source,
    string? RequestedBySid,
    bool Silent);

public enum ActionOutcome { Executed, Cancelled, Failed, Superseded }

public sealed record ActionCompleted(PendingAction Action, ActionOutcome Outcome, string? Detail);

public sealed class ActionConflictException : Exception
{
    public ActionConflictException(PendingAction existing)
        : base($"Another action is already pending: {existing.Action} at {existing.DeadlineUtc:u}. Cancel it first.")
        => Existing = existing;

    public PendingAction Existing { get; }
}

public sealed class ActionTargetException : Exception
{
    public ActionTargetException(string message) : base(message) { }
}
