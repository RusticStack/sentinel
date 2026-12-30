$ErrorActionPreference = 'Stop'
# Windows would activate itself as soon as it has a network. It is asked to, once.
$protection = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform\Activation'
if (!(Test-Path $protection)) { New-Item $protection | Out-Null }
Set-ItemProperty $protection Manual 1 -Type DWord
$log = 'C:\Windows\Temp\sentinel-dism.log'
$said = & dism.exe /English /Online /Set-Edition:$env:SENTINEL_EDITION /ProductKey:$env:SENTINEL_KEY /AcceptEula /Quiet /NoRestart /LogLevel:1 /LogPath:$log 2>&1 | Out-String
$code = $LASTEXITCODE
if (Test-Path $log) {
  # Quiet, it says what went wrong only there.
  $said += (Get-Content $log | Where-Object { $_ -match 'Error' } | Select-Object -Last 3 | ForEach-Object { ($_ -split 'DISM ', 2)[-1] }) -join ' '
  Remove-Item $log
}
if ($code -in 0, 3010) { exit 0 }
'Error: DISM ended with 0x{0:X}: {1}' -f $code, $said
exit 1
