# One round of Windows updates, with a restart after it that is not made here. Says "offered COUNT", and for each that it took
# "installed KB..." or "failed KB... CODE".
# The Windows Update Agent downloads and installs nothing for a caller that came over the network, as the one of a build does
# (learn.microsoft.com/windows/win32/wua_sdk/using-wua-from-a-remote-computer). So a task of the system does it.
$ErrorActionPreference = 'Stop'
$at = 'C:\sentinel'; $out = "$at\updates.txt"; $task = 'sentinel-updates'
New-Item -ItemType Directory -Force $at | Out-Null
Remove-Item $out -ErrorAction Ignore
Set-Content "$at\round.ps1" @'
$ErrorActionPreference = 'Stop'
function Get-Name($update) {
  if ($update.KBArticleIDs.Count) { "KB$($update.KBArticleIDs.Item(0))" } else { $name = $update.Title -replace '[^\w .()-]'; $name.Substring(0, [Math]::Min(60, $name.Length)) }
}
$said = & {
  try {
    $session = New-Object -ComObject Microsoft.Update.Session
    # BrowseOnly=1 are the optional ones, and so are previews. What they have comes with the next that is not.
    $all = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0").Updates
    $found = @(for ($i = 0; $i -lt $all.Count; $i++) {
      $one = $all.Item($i)
      $kinds = @(for ($n = 0; $n -lt $one.Categories.Count; $n++) { $one.Categories.Item($n).CategoryID })
      # The classification "Upgrades": another Windows is no update, and could want another licence.
      if ($kinds -notcontains '3689bdc8-b205-4af4-8d4a-a63924c5e9d5') { $one }
    })
    "offered $($found.Count)"
    # Impact 2 is an update that has to be installed alone.
    $some = @($found | Where-Object { $_.InstallationBehavior.Impact -ne 2 })
    if (!$some) { $some = @($found | Select-Object -First 1) }
    foreach ($one in $some) { if (!$one.EulaAccepted) { $one.AcceptEula() } }
    if ($some) {
      # Gigabytes come over the network here, and a next round would be another installation and restart.
      $why = @{}
      foreach ($attempt in 1..3) {
        $wanted = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($one in $some) { if (!$one.IsDownloaded) { [void]$wanted.Add($one) } }
        if (!$wanted.Count) { break }
        if ($attempt -gt 1) { Start-Sleep 30 }
        $from = $session.CreateUpdateDownloader(); $from.Updates = $wanted
        try {
          $ended = $from.Download()
          for ($i = 0; $i -lt $wanted.Count; $i++) { $why[$wanted.Item($i).Identity.UpdateID] = $ended.GetUpdateResult($i).HResult }
        } catch { foreach ($one in $some) { if (!$one.IsDownloaded) { $why[$one.Identity.UpdateID] = $_.Exception.HResult } } }
      }
      $ready = New-Object -ComObject Microsoft.Update.UpdateColl
      foreach ($one in $some) {
        if ($one.IsDownloaded) { [void]$ready.Add($one) } else { 'failed {0} download 0x{1:X8}' -f (Get-Name $one), $why[$one.Identity.UpdateID] }
      }
      if ($ready.Count) {
        $to = $session.CreateUpdateInstaller(); $to.Updates = $ready; $ended = $to.Install()
        for ($i = 0; $i -lt $ready.Count; $i++) {
          $result = $ended.GetUpdateResult($i); $name = Get-Name $ready.Item($i)
          # orcSucceeded
          if ($result.ResultCode -eq 2) { "installed $name" } else { 'failed {0} 0x{1:X8}' -f $name, $result.HResult }
        }
      }
    }
    'round done'
  } catch { "Error: $_" }
}
$said | Set-Content C:\sentinel\updates.new
Rename-Item C:\sentinel\updates.new updates.txt
'@
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $at\round.ps1"
$system = New-ScheduledTaskPrincipal -UserId S-1-5-18 -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 100)
Set-Service wuauserv -StartupType Manual
Register-ScheduledTask $task -Action $action -Principal $system -Settings $settings -Force | Out-Null
try {
  Start-ScheduledTask $task
  # One that ended without a word is not waited for.
  for ($idle = 0; !(Test-Path $out) -and $idle -lt 12; $idle++) {
    Start-Sleep 5
    if ((Get-ScheduledTask $task).State -eq 'Running') { $idle = 0 }
  }
} finally {
  Stop-ScheduledTask $task -ErrorAction Ignore
  Unregister-ScheduledTask $task -Confirm:$false -ErrorAction Ignore
  Stop-Service wuauserv -Force -ErrorAction Ignore
  Set-Service wuauserv -StartupType Disabled
}
if (!(Test-Path $out)) { throw 'the task that installs the updates said nothing' }
$said = @(Get-Content $out)
Remove-Item $out, "$at\round.ps1"
$said
if ($said[-1] -ne 'round done') { exit 1 }
'updates done'
