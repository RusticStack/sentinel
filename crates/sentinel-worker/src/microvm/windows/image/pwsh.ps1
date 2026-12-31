# PowerShell 7, which runs the steps of jobs.
$ErrorActionPreference = 'Stop'
$to = 'C:\Program Files\PowerShell\7'
New-Item -ItemType Directory -Force $to | Out-Null
tar.exe -xf C:\sentinel\pwsh.zip -C $to
if ($LASTEXITCODE) { throw "tar ended with $LASTEXITCODE" }
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
[Environment]::SetEnvironmentVariable('Path', "$path;$to", 'Machine')
[Environment]::SetEnvironmentVariable('POWERSHELL_TELEMETRY_OPTOUT', '1', 'Machine')
[Environment]::SetEnvironmentVariable('POWERSHELL_UPDATECHECK', 'Off', 'Machine')
& "$to\pwsh.exe" -NoLogo -NoProfile -Command 'exit 41'
if ($LASTEXITCODE -ne 41) { throw "PowerShell ended with $LASTEXITCODE" }
Remove-Item C:\sentinel\pwsh.zip
'pwsh done'
