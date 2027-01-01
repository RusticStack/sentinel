# The Build Tools, from what an earlier build has kept: the second disk holds Microsoft's own layout, whose files their
# installer checks against the signed catalog of the release. In an image that is changed they come from Microsoft's servers
# (-Online), where only what differs is fetched.
param([switch]$Online)
$ErrorActionPreference = 'Stop'
$add = '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended'
# Microsoft gives no digest for its newest installer, and whatever runs here changes the image of every job. A valid signature
# alone can be anybody's: this one has to be of the company, under a root of the company's own.
$publisher = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
$roots = @(
  '3B1EFD3A66EA28B16697394703A72CA340A05BD5' # Microsoft Root Certificate Authority 2010
  '8F43288AD272F3103B6FB1428485EA3014C0BCFE' # Microsoft Root Certificate Authority 2011
)
function Assert-Microsoft($program) {
  $signature = Get-AuthenticodeSignature -LiteralPath $program
  if ($signature.Status -ne 'Valid') { throw "$program is not run: its signature is $($signature.Status)" }
  $signer = $signature.SignerCertificate
  if ($signer.Subject -cne $publisher) { throw "$program is not run: it is signed by $($signer.Subject)" }
  $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
  [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid '1.3.6.1.5.5.7.3.3'))
  $chain.ChainPolicy.RevocationMode = 'Online'
  # The status above already holds the certificate against the time of the signature. A list of revoked ones that cannot be
  # had refuses nothing, one that names a certificate does.
  $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid, IgnoreEndRevocationUnknown, IgnoreCertificateAuthorityRevocationUnknown'
  if (!$chain.Build($signer)) { throw "$program is not run: $(($chain.ChainStatus | ForEach-Object Status) -join ', ')" }
  $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
  if ($root.Thumbprint -notin $roots) { throw "$program is not run: its signature comes from $($root.Subject)" }
}
function Run($program, $arguments) {
  Assert-Microsoft $program
  $p = Start-Process -Wait -PassThru $program -ArgumentList $arguments
  if ($p.ExitCode -notin 0, 3010) {
    # What it says itself is in files.
    Get-ChildItem "$env:TEMP\dd_*_errors.log" | Sort-Object LastWriteTime | Select-Object -Last 2 | ForEach-Object { Get-Content $_ -Tail 15 }
    throw "$program $arguments ended with $($p.ExitCode)"
  }
}
if ($Online) {
  New-Item -ItemType Directory -Force C:\sentinel | Out-Null
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  (New-Object Net.WebClient).DownloadFile('https://aka.ms/vs/17/release/vs_BuildTools.exe', 'C:\sentinel\vs_BuildTools.exe')
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  $there = if (Test-Path $vswhere) { & $vswhere -products Microsoft.VisualStudio.Product.BuildTools -version '[17,18)' -latest -property installationPath }
  # Without the channel they would be looked for in the layout they came from, which is not there any more
  # (learn.microsoft.com/visualstudio/install/update-a-network-installation-of-visual-studio).
  $do = if ($there) { 'update', '--installPath', "`"$there`"", '--channelUri', 'https://aka.ms/vs/17/release/channel' } else { @('--nocache') + $add }
  Run 'C:\sentinel\vs_BuildTools.exe' (@($do) + @('--quiet', '--wait', '--norestart'))
  Remove-Item C:\sentinel\vs_BuildTools.exe
  'build tools done'
  return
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
