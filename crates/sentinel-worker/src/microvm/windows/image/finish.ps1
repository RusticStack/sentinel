# The last step: from the next start on, the agent's port is the only way in.
$ErrorActionPreference = 'Stop'
$licence = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'"
if (@($licence).Count -ne 1) { throw "there are $(@($licence).Count) licences" }
'licence {0} {1} {2}' -f $licence.LicenseStatus, $licence.GracePeriodRemaining, $licence.Description
New-NetFirewallRule -Name SentinelAgent -DisplayName 'Sentinel agent' -Direction Inbound -Protocol TCP -LocalPort 1024 -Action Allow | Out-Null
Get-NetFirewallRule -Direction Inbound -Enabled True | Where-Object Name -ne SentinelAgent | Disable-NetFirewallRule
Set-Service sshd -StartupType Disabled
Remove-Item C:\ProgramData\ssh\administrators_authorized_keys, C:\ProgramData\ssh\ssh_host_*
Remove-Item -Recurse HKLM:\SOFTWARE\OpenSSH
Disable-LocalUser Administrator
# What the operator's updates were installed from.
Stop-Service wuauserv, UsoSvc, BITS, DoSvc -Force -ErrorAction Ignore
Remove-Item -Recurse -Force C:\Windows\SoftwareDistribution\Download\* -ErrorAction Ignore
& C:\sentinel\flush.ps1 on
Remove-Item -Recurse C:\sentinel, C:\Windows\Setup\Scripts
'finish done'
# This cuts the connection the script was started through; what it did shows after the next start (build.sh).
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen False
Stop-Computer -Force
