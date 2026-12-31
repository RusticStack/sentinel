# Runs once, as the system, when Windows has set itself up. ssh is there only while the image is built (finish.ps1).
function Say($t){ Write-Output "$(Get-Date -Format o) $t" }
Say 'begin'
# Without it everything only takes longer.
try { & C:\sentinel\flush.ps1 off } catch { Say "$_" }
$n = Get-NetAdapter | Select-Object -First 1
Set-NetIPInterface -InterfaceIndex $n.ifIndex -Dhcp Disabled
New-NetIPAddress -InterfaceIndex $n.ifIndex -IPAddress 10.211.0.2 -PrefixLength 30 -DefaultGateway 10.211.0.1 | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -ServerAddresses 192.0.2.53
Set-NetFirewallProfile -All -Enabled False
Add-LocalGroupMember -SID 'S-1-5-32-555' -Member job
Set-LocalUser job -PasswordNeverExpires $true; Set-LocalUser Administrator -PasswordNeverExpires $true
$k='C:\ProgramData\ssh'; New-Item -ItemType Directory -Force $k | Out-Null
Copy-Item C:\sentinel\key.pub "$k\administrators_authorized_keys"
icacls "$k\administrators_authorized_keys" /inheritance:r /grant 'SYSTEM:F' /grant 'Administrators:F'
New-Item -Path HKLM:\SOFTWARE\OpenSSH -Force | Out-Null
New-ItemProperty HKLM:\SOFTWARE\OpenSSH DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Force | Out-Null
Set-Service sshd -StartupType Automatic; Start-Service sshd
Say "sshd $((Get-Service sshd).Status)"
Set-Service wuauserv -StartupType Disabled; Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' NoAutoUpdate 1
Get-ScheduledTask ServerManager | Disable-ScheduledTask | Out-Null
powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c; powercfg /hibernate off
powercfg /change monitor-timeout-ac 0; powercfg /change standby-timeout-ac 0
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Reliability' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Reliability' ShutdownReasonOn 0
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' DisablePrivacyExperience 1
Say 'agent'
$a='C:\Program Files\Sentinel'; New-Item -ItemType Directory -Force $a | Out-Null
Copy-Item C:\sentinel\sentinel-agent.exe $a
New-Service SentinelAgent -BinaryPathName "`"$a\sentinel-agent.exe`"" -DisplayName 'Sentinel agent' -StartupType Automatic | Out-Null
sc.exe qc SentinelAgent
Say 'desktop'
$w='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $w AutoAdminLogon '1'; Set-ItemProperty $w ForceAutoLogon '1'; Set-ItemProperty $w DefaultUserName 'job'; Set-ItemProperty $w DefaultDomainName 'SENTINEL'
Set-ItemProperty $w DefaultPassword (Get-Content C:\sentinel\job.pw -Raw).Trim()
New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Force -ErrorAction SilentlyContinue | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' EnableFirstLogonAnimation 0
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' DisableCAD 1
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' LongPathsEnabled 1
# Any user may make symbolic links. Windows lets them only in this mode, and only programs that ask for it.
$d='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
New-Item $d -Force | Out-Null; Set-ItemProperty $d AllowDevelopmentWithoutDevLicense 1 -Type DWord
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' RealTimeIsUniversal 1 -Type DWord
Say 'defender'
Uninstall-WindowsFeature Windows-Defender | Out-String | Write-Output
# Nobody can be asked for the time: the agent sets it.
Stop-Service w32time; Set-Service w32time -StartupType Disabled
Say 'activate the evaluation'
cscript //nologo C:\Windows\System32\slmgr.vbs /ato
Remove-Item C:\sentinel\job.pw,C:\sentinel\unattend.xml,C:\sentinel\sentinel-agent.exe,C:\Windows\Panther\unattend.xml -ErrorAction SilentlyContinue
Say 'done'
Restart-Computer -Force
