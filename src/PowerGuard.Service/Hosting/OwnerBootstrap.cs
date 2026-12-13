using Microsoft.Win32;
using PowerGuard.Core.Config;

namespace PowerGuard.Service.Hosting;

/// <summary>Reads the owner SID the installer recorded under HKLM\SOFTWARE\PowerGuard.</summary>
public static class OwnerBootstrap
{
    public const string RegistryKey = @"SOFTWARE\PowerGuard";
    public const string ValueName = "InstallOwnerSid";

    public static string? ReadInstallOwnerSid()
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryKey, writable: false);
        var value = key?.GetValue(ValueName) as string;
        return ConfigValidator.IsValidSid(value) ? value : null;
    }

    public const string PendingResetValueName = "PendingResetOwnerSid";

    /// <summary>Called by an elevated administrator (PowerGuard.Service.exe --reset-owner).</summary>
    public static void SetPendingResetOwner(string sid)
    {
        using var key = Registry.LocalMachine.CreateSubKey(RegistryKey, writable: true);
        key.SetValue(PendingResetValueName, sid, RegistryValueKind.String);
    }

    /// <summary>Returns and clears a pending owner reset, if any.</summary>
    public static string? TakePendingResetOwner()
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryKey, writable: true);
        if (key?.GetValue(PendingResetValueName) is not string sid) return null;
        key.DeleteValue(PendingResetValueName, throwOnMissingValue: false);
        key.SetValue(ValueName, sid, RegistryValueKind.String);
        return ConfigValidator.IsValidSid(sid) ? sid : null;
    }
}

