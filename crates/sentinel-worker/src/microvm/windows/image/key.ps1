# Before each script of an activation: where Windows leaves a product key beside its licence store, which only it reads.
$ErrorActionPreference = 'Stop'
trap { "Error: $_"; exit 1 }
$protection = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform'
# The key is in 15 bytes of these, coded and not encrypted, and every user may read them.
function Get-Coded {
  foreach ($root in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
    foreach ($place in 'Windows NT\CurrentVersion', 'Windows NT\CurrentVersion\DefaultProductKey', 'Windows NT\CurrentVersion\DefaultProductKey2', 'Internet Explorer\Registration') {
      $path = "$root\Microsoft\$place"
      if (!(Test-Path $path)) { continue }
      foreach ($one in @(@('DigitalProductId', 52), @('DigitalProductId4', 808))) {
        $value = (Get-Item $path).GetValue($one[0])
        if ($value -is [byte[]] -and $value.Length -ge $one[1] + 15 -and ($value[$one[1]..($one[1] + 14)] | Where-Object { $_ })) {
          [pscustomobject]@{ Path = $path; Name = $one[0]; At = $one[1]; Value = $value }
        }
      }
    }
  }
}
function Clear-Key {
  cscript.exe //nologo C:\Windows\System32\slmgr.vbs /cpky
  foreach ($one in Get-Coded) {
    foreach ($i in $one.At..($one.At + 14)) { $one.Value[$i] = 0 }
    Set-ItemProperty $one.Path $one.Name $one.Value -Type Binary
  }
  Remove-ItemProperty $protection BackupProductKeyDefault -ErrorAction Ignore
}
function Assert-NoKey {
  $left = @(Get-Coded | ForEach-Object { "$($_.Path)\$($_.Name)" })
  if ((Get-Item $protection).GetValue('BackupProductKeyDefault')) { $left += 'BackupProductKeyDefault' }
  if ($left) { throw "a product key is still in $($left -join ', ')" }
}
