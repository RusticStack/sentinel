# The Build Tools, from what an earlier build has kept: the second disk holds Microsoft's own layout, whose files their
# installer checks against the signed catalog of the release.
$ErrorActionPreference = 'Stop'
$add = '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended'
function Run($program, $arguments) {
  $p = Start-Process -Wait -PassThru $program -ArgumentList $arguments
  if ($p.ExitCode -notin 0, 3010) {
    # What it says itself is in files.
    Get-ChildItem "$env:TEMP\dd_*_errors.log" | Sort-Object LastWriteTime | Select-Object -Last 2 | ForEach-Object { Get-Content $_ -Tail 15 }
    throw "$program $arguments ended with $($p.ExitCode)"
  }
}
# Windows Server leaves a disk that has a file system already offline.
Get-Disk | Where-Object IsOffline | Set-Disk -IsOffline $false
Get-Disk | Where-Object IsReadOnly | Set-Disk -IsReadOnly $false
Update-HostStorageCache
$volume = Get-Volume -FileSystemLabel sentinel-kept -ErrorAction SilentlyContinue
if (!$volume) {
  $disk = @(Get-Disk | Where-Object PartitionStyle -eq RAW)
  if ($disk.Count -ne 1) { throw "there are $($disk.Count) empty disks" }
  $volume = $disk[0] | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter |
    Format-Volume -FileSystem NTFS -NewFileSystemLabel sentinel-kept
}
$kept = "$($volume.DriveLetter):\vs"
# A machine that was switched off can leave files of the right length with other contents. --layout passes over those and
# still ends with 0; --fix fetches them again.
if (Test-Path "$kept\complete") {
  try { Run "$kept\vs_BuildTools.exe" ('--layout', $kept, '--fix', '--quiet', '--wait'); 'Build Tools: the kept files are whole' }
  catch { Remove-Item "$kept\complete"; "Build Tools: $_" }
}
if (!(Test-Path "$kept\complete")) {
  if (Test-Path $kept) { Remove-Item -Recurse -Force -LiteralPath $kept }
  Run 'C:\sentinel\vs_BuildTools.exe' (@('--layout', $kept, '--lang', 'en-US', '--quiet', '--wait') + $add)
  Write-VolumeCache $volume.DriveLetter
  Set-Content "$kept\complete" ''
  Write-VolumeCache $volume.DriveLetter
  "Build Tools: fetched $([math]::Round((Get-ChildItem -Recurse $kept | Measure-Object Length -Sum).Sum / 1GB, 1)) GB"
}
Run "$kept\vs_BuildTools.exe" (@('--quiet', '--wait', '--norestart', '--nocache', '--noWeb') + $add)
Remove-Item C:\sentinel\vs_BuildTools.exe
'build tools done'
