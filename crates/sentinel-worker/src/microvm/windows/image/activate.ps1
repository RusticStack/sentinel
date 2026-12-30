$ErrorActionPreference = 'Stop'
cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato
# The key itself is not needed again, and a job could read it.
cscript.exe //nologo C:\Windows\System32\slmgr.vbs /cpky
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform' BackupProductKeyDefault -ErrorAction Ignore
