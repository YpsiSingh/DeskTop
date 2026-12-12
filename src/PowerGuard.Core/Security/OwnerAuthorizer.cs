using PowerGuard.Core.Ipc;

namespace PowerGuard.Core.Security;

public enum AuthorizationOutcome
{
    Allowed,
    /// <summary>Caller is not the owner (or SYSTEM), or its tokens disagree.</summary>
    NotOwner,
    /// <summary>Caller is the owner but the command needs an elevated token.</summary>
    ElevationRequired,
    /// <summary>No owner is configured yet; only ping is served.</summary>
    NoOwnerConfigured,
}

/// <summary>Second gate after the pipe DACL: decides per request whether the caller may run a command.</summary>
public static class OwnerAuthorizer
{
    /// <summary>Commands that work without an owner check (no information disclosed).</summary>
    private static readonly HashSet<string> Anonymous = new(StringComparer.Ordinal) { Commands.Ping };

    /// <summary>Commands that need the caller's token to be elevated.</summary>
    private static readonly HashSet<string> NeedsElevation = new(StringComparer.Ordinal) { Commands.OwnerSet };

    public static AuthorizationOutcome Authorize(ClientIdentity caller, string? ownerSid, string command)
    {
        if (Anonymous.Contains(command)) return AuthorizationOutcome.Allowed;

        var sid = caller.VerifiedSid;
        if (sid is null) return AuthorizationOutcome.NotOwner;

        if (string.Equals(sid, WellKnownSids.LocalSystem, StringComparison.OrdinalIgnoreCase))
            return AuthorizationOutcome.Allowed;

        if (string.IsNullOrEmpty(ownerSid)) return AuthorizationOutcome.NoOwnerConfigured;

        if (!string.Equals(sid, ownerSid, StringComparison.OrdinalIgnoreCase))
            return AuthorizationOutcome.NotOwner;

        if (NeedsElevation.Contains(command) && !caller.IsElevated)
            return AuthorizationOutcome.ElevationRequired;

        return AuthorizationOutcome.Allowed;
    }
}
