namespace PowerGuard.Core.Security;

/// <summary>
/// Who is on the other end of a pipe connection, as established by the service from the
/// client's impersonation token and its process token.
/// </summary>
/// <param name="ThreadTokenSid">User SID from ImpersonateNamedPipeClient.</param>
/// <param name="ProcessTokenSid">User SID of the client process's primary token (GetNamedPipeClientProcessId).</param>
/// <param name="ProcessId">Client process id.</param>
/// <param name="IsElevated">TokenElevation of the client process.</param>
/// <param name="UserName">DOMAIN\user for display and audit only.</param>
public sealed record ClientIdentity(
    string? ThreadTokenSid,
    string? ProcessTokenSid,
    int ProcessId,
    bool IsElevated,
    string? UserName)
{
    /// <summary>The verified SID, or null when the two tokens disagree or either is missing.</summary>
    public string? VerifiedSid =>
        !string.IsNullOrEmpty(ThreadTokenSid) &&
        string.Equals(ThreadTokenSid, ProcessTokenSid, StringComparison.OrdinalIgnoreCase)
            ? ThreadTokenSid
            : null;
}

public static class WellKnownSids
{
    public const string LocalSystem = "S-1-5-18";
    public const string Network = "S-1-5-2";
    public const string BuiltinAdministrators = "S-1-5-32-544";
}
