$ErrorActionPreference = 'Stop'
# Windows would activate itself as soon as it has a network. It is asked to, once.
$activation = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform\Activation'
if (!(Test-Path $activation)) { New-Item $activation | Out-Null }
Set-ItemProperty $activation Manual 1 -Type DWord
