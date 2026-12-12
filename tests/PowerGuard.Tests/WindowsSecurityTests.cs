using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using PowerGuard.Core.Security;
using PowerGuard.Service.Security;

namespace PowerGuard.Tests;

/// <summary>Real Win32 behaviour. Skipped on non-Windows build agents.</summary>
public class WindowsSecurityTests
{
    [WindowsFact]
    public void Data_folder_acl_is_protected_and_lists_only_system_and_owner()
    {
        var sec = WindowsFileAclManager.BuildDirectorySecurity(Ids.Owner);
        Assert.True(sec.AreAccessRulesProtected);
        var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.Equal(new[] { WellKnownSids.LocalSystem, Ids.Owner }.OrderBy(s => s),
            rules.Select(r => r.IdentityReference.Value).OrderBy(s => s));
        Assert.All(rules, r => Assert.Equal(AccessControlType.Allow, r.AccessControlType));
    }

    [WindowsFact]
    public void Pipe_acl_denies_network_and_allows_only_owner_and_system()
    {
        var sec = PipeSecurityFactory.Create(Ids.Owner);
        var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();
        Assert.Contains(rules, r => r.IdentityReference.Value == WellKnownSids.Network && r.AccessControlType == AccessControlType.Deny);
        var allowed = rules.Where(r => r.AccessControlType == AccessControlType.Allow).Select(r => r.IdentityReference.Value).OrderBy(s => s);
        Assert.Equal(new[] { WellKnownSids.LocalSystem, Ids.Owner }.OrderBy(s => s), allowed);
    }

    [WindowsFact]
    public async Task Non_owner_cannot_open_the_pipe()
    {
        // The test user is not the (fictional) owner, so the DACL must refuse the connection.
        var name = "PowerGuardTest-" + Guid.NewGuid().ToString("N");
        using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 0, 0, PipeSecurityFactory.Create(Ids.Owner));
        _ = server.WaitForConnectionAsync();

        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => client.ConnectAsync(2000));
    }

    [WindowsFact]
    public async Task Owner_connects_and_is_identified_by_both_tokens()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var name = "PowerGuardTest-" + Guid.NewGuid().ToString("N");
        using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 0, 0, PipeSecurityFactory.Create(me));
        var accept = server.WaitForConnectionAsync();

        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await client.ConnectAsync(2000);
        await accept;
        // Impersonation needs at least one byte read from the client first.
        await client.WriteAsync(new byte[] { 1 });
        Assert.Equal(1, await server.ReadAsync(new byte[1]));

        var id = WindowsClientIdentityResolver.Resolve(server);
        Assert.Equal(me, id.VerifiedSid);
        Assert.Equal(Environment.ProcessId, id.ProcessId);
    }
}
