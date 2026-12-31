# In the machine that becomes the image: a display of 1920x1080 for machines without a graphics adapter.
# The publisher is trusted while the package is installed and not after it.
$ErrorActionPreference = 'Stop'
$from = 'C:\sentinel\vdd'; $publisher = '3CF8CF26D8BA266C3A483AB7D26D4A818E317D76'
foreach ($f in 'MttVDD.cat', 'MttVDD.dll') {
  $s = Get-AuthenticodeSignature "$from\$f"
  if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne $publisher) { throw "$f is signed by $($s.SignerCertificate.Subject): $($s.Status)" }
}
$settings = 'C:\Program Files\Sentinel\display'   # only administrators write there
New-Item -ItemType Directory -Force $settings | Out-Null
$xml = [xml](Get-Content -Raw "$from\vdd_settings.xml")
$sizes = $xml.vdd_settings.resolutions
@($sizes.resolution) | Where-Object { $_.width -ne '1920' } | ForEach-Object { [void]$sizes.RemoveChild($_) }
if ($xml.vdd_settings.logging.logging -ne 'false' -or $xml.vdd_settings.logging.debuglogging -ne 'false' -or $xml.vdd_settings.monitors.count -ne '1') { throw 'the settings are not the expected ones' }
$xml.Save("$settings\vdd_settings.xml")
New-Item HKLM:\SOFTWARE\MikeTheTech\VirtualDisplayDriver -Force | Out-Null
Set-ItemProperty HKLM:\SOFTWARE\MikeTheTech\VirtualDisplayDriver VDDPATH $settings

Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices; using System.Text;
public static class Device {
  [StructLayout(LayoutKind.Sequential)] struct Info { public int Size; public Guid Class; public int Node; public IntPtr Reserved; }
  [DllImport("setupapi.dll", SetLastError=true)] static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid c, IntPtr w);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool SetupDiCreateDeviceInfoW(IntPtr s, string n, ref Guid c, string d, IntPtr w, int f, ref Info i);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr s, ref Info i, int p, byte[] b, int n);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiCallClassInstaller(int f, IntPtr s, ref Info i);
  [DllImport("newdev.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr w, string id, string inf, int f, out bool reboot);
  static void Must(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static bool Install(string id, string inf) {
    var display = new Guid("4D36E968-E325-11CE-BFC1-08002BE10318"); var set = SetupDiCreateDeviceInfoList(ref display, IntPtr.Zero);
    var info = new Info(); info.Size = Marshal.SizeOf(info);
    Must(SetupDiCreateDeviceInfoW(set, "Display", ref display, null, IntPtr.Zero, 1, ref info));
    var ids = Encoding.Unicode.GetBytes(id + "\0\0"); Must(SetupDiSetDeviceRegistryPropertyW(set, ref info, 1, ids, ids.Length));
    Must(SetupDiCallClassInstaller(0x19, set, ref info));
    bool reboot; Must(UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, id, inf, 1, out reboot)); return reboot;
  }
}
'@
$store = New-Object Security.Cryptography.X509Certificates.X509Store 'TrustedPublisher', 'LocalMachine'
$store.Open('ReadWrite'); $certificate = (Get-AuthenticodeSignature "$from\MttVDD.cat").SignerCertificate
try { $store.Add($certificate); "installed, restart wanted: $([Device]::Install('Root\MttVDD', "$from\MttVDD.inf"))" } finally { $store.Remove($certificate); $store.Close() }
if (Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $publisher) { throw 'the publisher is still trusted' }
if (bcdedit /enum '{current}' | Select-String 'testsigning|nointegritychecks') { throw 'signatures are not enforced' }
Remove-Item -Recurse $from
'display done'
