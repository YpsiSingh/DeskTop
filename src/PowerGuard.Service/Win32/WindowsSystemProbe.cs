using System.Diagnostics;
using System.Net.NetworkInformation;
using PowerGuard.Core.Triggers;
using Windows.Win32;
using Windows.Win32.Foundation;
using FILETIME = System.Runtime.InteropServices.ComTypes.FILETIME;
using Windows.Win32.System.Power;

namespace PowerGuard.Service.Win32;

public sealed class WindowsSystemProbe : ISystemProbe
{
    public (bool OnBattery, int Percent)? GetBattery()
    {
        if (!PInvoke.GetSystemPowerStatus(out SYSTEM_POWER_STATUS s)) return null;
        // BatteryFlag 128 = no system battery; 255 = unknown. BatteryLifePercent 255 = unknown.
        if ((s.BatteryFlag & 128) != 0 || s.BatteryFlag == 255 || s.BatteryLifePercent == 255) return null;
        return (s.ACLineStatus == 0, s.BatteryLifePercent);
    }

    public unsafe (TimeSpan Idle, TimeSpan Kernel, TimeSpan User) GetCpuTimes()
    {
        FILETIME idle, kernel, user;
        if (!PInvoke.GetSystemTimes(&idle, &kernel, &user)) return default;
        static TimeSpan T(FILETIME f) => TimeSpan.FromTicks(((long)f.dwHighDateTime << 32) | (uint)f.dwLowDateTime);
        return (T(idle), T(kernel), T(user));
    }

    public bool IsNetworkAvailable() => NetworkInterface.GetIsNetworkAvailable()
        && NetworkInterface.GetAllNetworkInterfaces().Any(n => n.OperationalStatus == OperationalStatus.Up
            && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel));

    public long GetBytesReceived() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .Sum(n =>
        {
            try { return n.GetIPStatistics().BytesReceived; }
            catch (NetworkInformationException) { return 0L; }
        });

    public bool IsProcessRunning(string name)
    {
        var procs = Process.GetProcessesByName(name);
        foreach (var p in procs) p.Dispose();
        return procs.Length > 0;
    }
}
