# The size of the screens in the session of the user who is signed in.
$out = 'C:\Users\Public\screen.txt'; $look = 'C:\Users\Public\look.ps1'
Remove-Item $out -ErrorAction SilentlyContinue
Set-Content $look 'Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.Screen]::AllScreens | ForEach-Object { "$($_.DeviceName) $($_.Bounds.Width)x$($_.Bounds.Height)" } | Set-Content C:\Users\Public\screen.txt'
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File $look"
Register-ScheduledTask screen -Action $action -Principal (New-ScheduledTaskPrincipal -UserId job -LogonType Interactive) -Force | Out-Null
Start-ScheduledTask screen
for ($i = 0; $i -lt 60 -and -not (Test-Path $out); $i++) { Start-Sleep 1 }
Start-Sleep 1; Get-Content $out
Unregister-ScheduledTask screen -Confirm:$false; Remove-Item $out, $look
'screen done'
