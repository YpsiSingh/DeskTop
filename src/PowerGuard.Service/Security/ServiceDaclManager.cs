using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

namespace PowerGuard.Service.Security;

/// <summary>
/// Applies the PowerGuard service object's DACL: SYSTEM full, owner start/stop/query, Administrators
/// query + change permissions (for recovery), interactive users query only. Re-applied at start-up and
/// whenever ownership changes so the installer's SDDL never goes stale.
/// </summary>
public static partial class ServiceDaclManager
{
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint READ_CONTROL = 0x00020000, WRITE_DAC = 0x00040000;
    private const uint DACL_SECURITY_INFORMATION = 0x4;

    public static string BuildSddl(string ownerSid) =>
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)" +
        $"(A;;CCDCLCSWRPWPDTLOCRRC;;;{ownerSid})" +
        "(A;;CCLCSWLOCRRCWD;;;BA)" +
        "(A;;CCLCSWLOCRRC;;;IU)";

    public static void Apply(string serviceName, string ownerSid)
    {
        var sd = new RawSecurityDescriptor(BuildSddl(ownerSid));
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);

        var scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var svc = OpenServiceW(scm, serviceName, READ_CONTROL | WRITE_DAC);
            if (svc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                if (!SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, bytes))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenServiceW(IntPtr scm, string name, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetServiceObjectSecurity(IntPtr service, uint securityInformation, byte[] descriptor);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr handle);
}
