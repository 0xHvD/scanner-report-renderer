using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace ADSecurityScanner.Report;

/// <summary>
/// The report names accounts and weaknesses of the directory. After writing it, only the current user (and SYSTEM on Windows) may
/// read it: on Windows the inherited permissions are removed, on other systems the mode is set to 600.
/// </summary>
public static class OutputProtection
{
    /// <summary>Restricts the file; failures are reported to stderr and never stop the run.</summary>
    public static void Restrict(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                RestrictWindows(path);
            }
            else
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException or InvalidOperationException)
        {
            Console.Error.WriteLine($"[WARNING] The permissions of '{path}' could not be restricted: {ex.Message}. Protect the file yourself.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RestrictWindows(string path)
    {
        var info = new FileInfo(path);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);   // drop the permissions inherited from the folder
        if (WindowsIdentity.GetCurrent().User is { } user)
        {
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        info.SetAccessControl(security);
    }
}
