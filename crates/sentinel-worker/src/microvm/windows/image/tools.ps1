# The Build Tools, from what an earlier build has kept: the second disk holds Microsoft's own layout, whose files their
# installer checks against the signed catalog of the release.
$ErrorActionPreference = 'Stop'
$add = '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended', '--lang', 'en-US'
function Run($program, $arguments) {
  $p = Start-Process -Wait -PassThru $program -ArgumentList $arguments
  if ($p.ExitCode -notin 0, 3010) { throw "$program $arguments ended with $($p.ExitCode)" }
}
$volume = Get-Volume -FileSystemLabel sentinel-kept -ErrorAction SilentlyContinue
if (!$volume) {
  $disk = @(Get-Disk | Where-Object PartitionStyle -eq RAW)
  if ($disk.Count -ne 1) { throw "there are $($disk.Count) empty disks" }
  $volume = $disk[0] | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter |
    Format-Volume -FileSystem NTFS -NewFileSystemLabel sentinel-kept
}
$kept = "$($volume.DriveLetter):\vs"
if (Test-Path "$kept\complete") {
  try { Run "$kept\vs_BuildTools.exe" ('--layout', $kept, '--verify', '--quiet', '--wait'); 'Build Tools: the kept files are whole' }
  catch { Remove-Item "$kept\complete"; "Build Tools: $_" }
}
if (!(Test-Path "$kept\complete")) {
  Run 'C:\sentinel\vs_BuildTools.exe' (@('--layout', $kept, '--quiet', '--wait') + $add)
  Set-Content "$kept\complete" ''
  "Build Tools: fetched $([math]::Round((Get-ChildItem -Recurse $kept | Measure-Object Length -Sum).Sum / 1GB, 1)) GB"
}
Run "$kept\vs_BuildTools.exe" (@('--quiet', '--wait', '--norestart', '--nocache', '--noWeb') + $add)
Remove-Item C:\sentinel\vs_BuildTools.exe
'build tools done'
