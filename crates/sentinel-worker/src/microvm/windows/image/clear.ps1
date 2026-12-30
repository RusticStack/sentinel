# After the restart, still without a network: nothing keeps the key but Windows' licence store.
Clear-Key
$key = $env:SENTINEL_KEY
$forms = $key, ($key.ToCharArray() -join "`0")
$places = 'C:\Windows\Panther', 'C:\Windows\Logs', 'C:\Windows\Temp', 'C:\Windows\debug', 'C:\Windows\INF', 'C:\Windows\Setup', 'C:\Windows\System32\Sysprep', 'C:\Windows\System32\LogFiles', 'C:\Windows\System32\winevt\Logs', 'C:\ProgramData', 'C:\Users'
function Get-Holding {
  $files = @(Get-ChildItem C:\ -File -Force) + @(Get-ChildItem $places -File -Recurse -Force -ErrorAction Ignore)
  foreach ($file in $files) {
    if ($file.Name -in 'pagefile.sys', 'swapfile.sys' -or $file.Length -gt 256MB) { continue }
    try { $open = [IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite, Delete') } catch { continue }
    try { $text = [IO.StreamReader]::new($open, [Text.Encoding]::GetEncoding(28591), $false).ReadToEnd() } finally { $open.Dispose() }
    if ($forms | Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) { $file.FullName }
  }
}
Get-Holding | ForEach-Object { Remove-Item -LiteralPath $_ -Force -ErrorAction Ignore }
$left = @(Get-Holding)
if ($left) { throw "the product key is still in $($left -join ', ')" }
Assert-NoKey
