# Whether Windows waits until its disk confirms that what was written outlives a loss of power. The disk of a machine is a
# file, so each time is a commit of the host's file system, and installing updates asks for it all the time. A build that
# loses power begins again anyway. The finished image has to ask: an activation counts only once it is on the disk.
param([Parameter(Mandatory)][ValidateSet('on', 'off')][string]$Mode)
$ErrorActionPreference = 'Stop'
Add-Type @'
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class Flush {
  // DISK_CACHE_SETTING, IOCTL_DISK_GET_CACHE_SETTING and IOCTL_DISK_SET_CACHE_SETTING of ntdddisk.h. Windows keeps it over restarts.
  [StructLayout(LayoutKind.Sequential)] public struct Setting { public int Version, State; [MarshalAs(UnmanagedType.U1)] public bool PowerProtected; }
  const uint Get = 0x740E0, Set = 0x7C0E4;
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string name, uint access, int share, IntPtr security, int how, int flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle disk, uint code, ref Setting give, int gives, ref Setting take, int takes, out int size, IntPtr o);
  static void Must(bool ok) { if (!ok) throw new Win32Exception(); }
  public static bool IsOff(uint number, bool off) {
    using (var disk = CreateFileW(@"\\.\PhysicalDrive" + number, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      Must(!disk.IsInvalid);
      int n = Marshal.SizeOf(typeof(Setting)), size;
      var s = new Setting { Version = n, State = 0, PowerProtected = off };
      Must(DeviceIoControl(disk, Set, ref s, n, ref s, 0, out size, IntPtr.Zero));
      s = new Setting();
      Must(DeviceIoControl(disk, Get, ref s, 0, ref s, n, out size, IntPtr.Zero));
      return s.PowerProtected;
    }
  }
}
'@
$off = $Mode -eq 'off'
if ([Flush]::IsOff((Get-Disk | Where-Object IsBoot).Number, $off) -ne $off) { throw "the disk does not take it: $Mode" }
"flush $Mode"
