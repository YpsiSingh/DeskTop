using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace PowerGuard.Tray.Services;

/// <summary>
/// Windows Security password prompt (CredUIPromptForWindowsCredentials) limited to the signed-in account.
/// The password goes straight to the service, which verifies it with LogonUser; it is never stored.
/// </summary>
public static partial class CredentialPrompt
{
    private const uint CREDUIWIN_ENUMERATE_CURRENT_USER = 0x200;
    private const uint CRED_PACK_PROTECTED_CREDENTIALS = 0x1;
    private const int ERROR_CANCELLED = 1223;

    /// <summary>Returns (user, password), or null if cancelled.</summary>
    public static (string User, string Password)? Ask(string message, Window? owner = null)
    {
        var caption = Marshal.StringToHGlobalUni("PowerGuard");
        var text = Marshal.StringToHGlobalUni(message);
        try
        {
            var info = new CREDUI_INFOW
            {
                cbSize = Marshal.SizeOf<CREDUI_INFOW>(),
                hwndParent = owner is null ? IntPtr.Zero : new WindowInteropHelper(owner).Handle,
                pszMessageText = text,
                pszCaptionText = caption,
            };
            uint package = 0;
            bool save = false;
            var rc = CredUIPromptForWindowsCredentialsW(ref info, 0, ref package, IntPtr.Zero, 0,
                out var buffer, out var size, ref save, CREDUIWIN_ENUMERATE_CURRENT_USER);
            if (rc == ERROR_CANCELLED || rc != 0) return null;
            try
            {
                int userLen = 514, domainLen = 338, passLen = 514;
                var user = new char[userLen];
                var domain = new char[domainLen];
                var pass = new char[passLen];
                try
                {
                    unsafe
                    {
                        fixed (char* u = user, d = domain, p = pass)
                        {
                            if (!CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, buffer, size, u, ref userLen, d, ref domainLen, p, ref passLen))
                                return null;
                        }
                    }
                    return (new string(user, 0, Math.Max(0, userLen - 1)), new string(pass, 0, Math.Max(0, passLen - 1)));
                }
                finally
                {
                    Array.Clear(pass);
                }
            }
            finally
            {
                // Wipe the packed credential before freeing it.
                Marshal.Copy(new byte[size], 0, buffer, (int)size);
                Marshal.FreeCoTaskMem(buffer);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(caption);
            Marshal.FreeHGlobal(text);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CREDUI_INFOW
    {
        public int cbSize;
        public IntPtr hwndParent;
        public IntPtr pszMessageText;
        public IntPtr pszCaptionText;
        public IntPtr hbmBanner;
    }

    [LibraryImport("credui.dll")]
    private static partial int CredUIPromptForWindowsCredentialsW(ref CREDUI_INFOW info, int authError, ref uint authPackage,
        IntPtr inAuthBuffer, uint inAuthBufferSize, out IntPtr outAuthBuffer, out uint outAuthBufferSize,
        [MarshalAs(UnmanagedType.Bool)] ref bool save, uint flags);

    [LibraryImport("credui.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CredUnPackAuthenticationBufferW(uint flags, IntPtr authBuffer, uint authBufferSize,
        char* userName, ref int maxUserName, char* domainName, ref int maxDomainName,
        char* password, ref int maxPassword);
}
