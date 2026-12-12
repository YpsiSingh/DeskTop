using System.Security.AccessControl;
using System.Security.Principal;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Security;

namespace PowerGuard.Service.Security;

/// <summary>
/// Applies a protected DACL (no inheritance from ProgramData) granting full control to
/// SYSTEM and the owner only. The object owner is set to SYSTEM so the owner can't hand out access.
/// </summary>
public sealed class WindowsFileAclManager : IFileAclManager
{
    private static readonly SecurityIdentifier System = new(WellKnownSids.LocalSystem);

    public void SecureDirectory(string path, string ownerSid)
    {
        var dir = new DirectoryInfo(path);
        if (!dir.Exists) dir.Create();
        dir.SetAccessControl(BuildDirectorySecurity(ownerSid));

        // Children created before the folder was locked down may carry explicit ACEs; reset them.
        foreach (var sub in dir.EnumerateDirectories("*", SearchOption.AllDirectories))
            ResetToInherited(sub);
        foreach (var file in dir.EnumerateFiles("*", SearchOption.AllDirectories))
            ResetToInherited(file);
    }

    /// <summary>The protected SYSTEM + owner DACL applied to %ProgramData%\PowerGuard.</summary>
    public static DirectorySecurity BuildDirectorySecurity(string ownerSid)
    {
        var owner = new SecurityIdentifier(ownerSid);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(System);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, inherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl, inherit,
            PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    public void SecureFile(string path, string ownerSid)
    {
        var owner = new SecurityIdentifier(ownerSid);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(System);
        security.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    private static void ResetToInherited(FileSystemInfo item)
    {
        if (item is DirectoryInfo d)
        {
            var s = new DirectorySecurity();
            s.SetAccessRuleProtection(false, false);
            s.SetOwner(System);
            d.SetAccessControl(s);
        }
        else if (item is FileInfo f)
        {
            var s = new FileSecurity();
            s.SetAccessRuleProtection(false, false);
            s.SetOwner(System);
            f.SetAccessControl(s);
        }
    }
}
