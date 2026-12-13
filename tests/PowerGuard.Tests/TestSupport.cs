using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Security;

namespace PowerGuard.Tests;

/// <summary>Runs only on Windows (real pipes, ACLs, tokens); skipped elsewhere.</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows()) Skip = "Requires Windows.";
    }
}

public sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 12, 9, 0, 0, TimeSpan.Zero);
}

public static class Ids
{
    public const string Owner = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    public const string OtherUser = "S-1-5-21-1111111111-2222222222-3333333333-1002";

    public static ClientIdentity Caller(string sid, bool elevated = false, int pid = 4242) =>
        new(sid, sid, pid, elevated, "PC\\" + (sid == Owner ? "owner" : "someone"));
}
