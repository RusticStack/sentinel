# What an image is closed with, a new one and one that was changed: updates, installers and scripts may have opened a port,
# switched a service on or left files.
$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -Direction Inbound -Enabled True | Where-Object Name -ne SentinelAgent | Disable-NetFirewallRule
Get-Service sshd -ErrorAction Ignore | Set-Service -StartupType Disabled
Get-LocalUser Administrator -ErrorAction Ignore | Disable-LocalUser
Stop-Service wuauserv, UsoSvc, BITS, DoSvc -Force -ErrorAction Ignore
Set-Service wuauserv -StartupType Disabled
# What updates were installed from.
Remove-Item -Recurse -Force C:\Windows\SoftwareDistribution\Download\* -ErrorAction Ignore
