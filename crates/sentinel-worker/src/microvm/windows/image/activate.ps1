# The one machine with a way to Microsoft. Until the question whatever fails ends the script with "not asked". After it nothing
# may end it any more, because the activation may be used.
function Get-Answer([string]$name) {
  $ask = [Net.WebRequest]::CreateHttp("https://$name/")
  $ask.Timeout = 20000
  $ask.AllowAutoRedirect = $false
  try { $answer = $ask.GetResponse() } catch {
    # Also a 403 is an answer.
    $why = $_.Exception
    while ($why -and $why -isnot [Net.WebException]) { $why = $why.InnerException }
    $answer = $why.Response
    if (!$answer) { throw ('{0} does not answer over TLS, and the clock of Windows says {1:u}: {2}' -f $name, [DateTime]::UtcNow, $_.Exception.GetBaseException().Message) }
  }
  try { $answer.Headers['Date'] } finally { $answer.Close() }
}
function Assert-Ready {
  foreach ($name in 'ClipSVC', 'LicenseManager', 'sppsvc', 'wlidsvc') {
    $service = Get-Service $name
    if ($service.StartType -eq 'Disabled') { throw "the service $name is disabled" }
    if ($service.Status -eq 'Running') { continue }
    $why = 'it takes too long'
    # Something else may have started it in between, so only its state counts.
    try { $service.Start() } catch { $why = $_.Exception.GetBaseException().Message }
    try { $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(60)) } catch { throw "the service $name does not start: $why" }
  }
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  foreach ($name in 'activation.sls', 'activation-v2.sls', 'validation.sls', 'validation-v2.sls', 'licensing.mp', 'purchase.mp', 'displaycatalog.mp') {
    $date = Get-Answer "$name.microsoft.com"
  }
  Get-Answer 'login.live.com' | Out-Null
  if (!$date) { throw 'Microsoft does not say what time it is' }
  $off = ([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse($date, [Globalization.CultureInfo]::InvariantCulture)).TotalMinutes
  if ([Math]::Abs($off) -gt 5) { throw ('the clock of Windows is {0:0} minutes off' -f $off) }
}
# After DISM has changed the edition with the key, Windows has a Retail key of its own for the edition, also when the one it was
# given is a volume key. So it gets the key again as if it were entered now, and has to name its last group before Microsoft is
# asked. slmgr would take it as an argument.
# "To prevent instability in the license service, the system should be restarted or the Software Protection Service should be
# restarted" (slmgr /ipk, learn.microsoft.com/windows-server/get-started/activation-slmgr-vbs-options).
function Set-Key {
  Get-CimInstance SoftwareLicensingService | Invoke-CimMethod -MethodName InstallProductKey -Arguments @{ ProductKey = $env:SENTINEL_KEY } | Out-Null
  Restart-Service sppsvc -Force -WarningAction SilentlyContinue
  $held = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL AND ApplicationID=''55c92734-d682-4d71-983e-d6ec3f16059f''')
  if ($held.Count -ne 1 -or $held[0].PartialProductKey -ne ($env:SENTINEL_KEY -split '-')[-1]) { throw 'Windows did not take the product key' }
}
try {
  Assert-Ready
  Set-Key
} catch {
  'not asked'
  "Error: $_"
  try { Clear-Key | Out-Null } catch { }
  exit 0
}
$ErrorActionPreference = 'Continue'
# What Microsoft describes as an error of its own service, without a word about the key (support.microsoft.com/help/10738).
# 0x87E10BC6: "An error occurred with our activation server or licensing service. Please wait a few minutes and then try".
# The others: "If the activation server is temporarily unavailable, your copy of Windows will automatically be activated when
# the service comes back online".
$ours = '0x87E10BC6', '0xC004C012', '0xC004C013', '0xC004C014', '0xC0000272', '0xD0000272'
# What Windows says when the connection broke or no answer came: 12002, 12007, 12029, 12030 and 12152 of
# learn.microsoft.com/windows/win32/winhttp/error-messages. Microsoft may have granted an activation without Windows hearing of
# it, so it is this machine that asks again and not another one, which Microsoft could take for a second computer.
$unheard = '0x80072EE2', '0x80072EE7', '0x80072EFD', '0x80072EFE', '0x80072F78'
Clear-DnsClientCache -ErrorAction SilentlyContinue
$start = Get-Date
$watch = [Diagnostics.Stopwatch]::StartNew()
$asked = 0
do {
  if ($asked) { Start-Sleep 300 }
  $asked++
  $last = [Diagnostics.Stopwatch]::StartNew()
  $said = cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato | Out-String
  # In every language of Windows a refusal has a code and a success has none.
  $code = if ($said -match '0x[0-9A-Fa-f]{8}') { $Matches[0] }
  $took = $last.Elapsed.TotalSeconds
  $names = (Get-DnsClientCache -ErrorAction SilentlyContinue).Entry | Where-Object { $_ -like '*.microsoft.com' -or $_ -like '*.live.com' } | Select-Object -Unique -First 6
} while ($code -in ($ours + $unheard) -and $watch.Elapsed.TotalMinutes -lt 25)
$said
if ($code) { 'refused' }
# What it learned is on the disk before anything else can go wrong.
try { Write-VolumeCache C } catch { "the disk was not flushed: $_" }
try { Clear-Key | Out-Null } catch { "the product key was not removed: $_" }
if (!$code) { exit 0 }
try {
  $kind = (Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL AND ApplicationID=''55c92734-d682-4d71-983e-d6ec3f16059f''').ProductKeyChannel
  'Asked {0} times in {1:0} minutes with a key of the kind {2}.' -f $asked, $watch.Elapsed.TotalMinutes, $kind
} catch { "Asked $asked times." }
'The last took {0:0} seconds and looked for {1}.' -f $took, ($(if ($names) { $names -join ', ' } else { 'no server of Microsoft' }))
foreach ($log in 'Application', 'Microsoft-Client-Licensing-Platform/Admin', 'Microsoft-Windows-Store/Operational') {
  $wanted = @{ LogName = $log; StartTime = $start }
  if ($log -eq 'Application') { $wanted.ProviderName = 'Microsoft-Windows-Security-SPP' }
  # Not every Windows has each.
  try { $events = @(Get-WinEvent -FilterHashtable $wanted -MaxEvents 100 -ErrorAction Stop) } catch { continue }
  # 1003 lists the state of every licence, with codes that are no error.
  $events = $events | Where-Object Id -ne 1003
  foreach ($one in $events | Where-Object { $_.Level -in 1, 2, 3 -or $_.Message -match '0x(?!0{8})[0-9A-Fa-f]{8}' } | Select-Object -First 2) { 'log: {0} {1}: {2}' -f ($one.ProviderName -replace '^Microsoft-(Windows-)?'), $one.Id, ($one.Message -replace '\s+', ' ') }
}
exit 0
