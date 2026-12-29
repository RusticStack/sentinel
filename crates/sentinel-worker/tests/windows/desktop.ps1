# A real window in the job's session: seen, clicked, typed into and rendered. Ends with 1 when anything is not as it has to be.
$ErrorActionPreference = 'Stop'
$script:wrong = 0
function Check($what, $is, $want) {
  if ("$is" -ceq "$want") { "ok: $what is $is" } else { "WRONG: $what is '$is', not '$want'"; $script:wrong++ }
}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition (Get-Content -Raw desktop.cs)

"keyboards: $((Get-CimInstance Win32_Keyboard | ForEach-Object Name) -join '; '), type $([Desktop]::GetKeyboardType(0))"
"adapters: $((Get-CimInstance Win32_VideoController | ForEach-Object { "$($_.Name) $($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" }) -join '; ')"
"modes: $([Desktop]::Modes())"
Check 'session' ([Diagnostics.Process]::GetCurrentProcess().SessionId) ([Desktop]::WTSGetActiveConsoleSessionId())
$screen = [Windows.Forms.Screen]::PrimaryScreen.Bounds
Check 'screen' "$($screen.Width)x$($screen.Height)" '1920x1080'

[Desktop]::Show()
$element = [Windows.Automation.AutomationElement]
function Find($in, $scope, $name) {
  $in.FindFirst($scope, (New-Object Windows.Automation.PropertyCondition($element::NameProperty, $name)))
}
$window = Find $element::RootElement 'Children' 'sentinel-window'
$at = (Find $window 'Descendants' 'press').GetClickablePoint()
[Desktop]::Click($at.X, $at.Y)
Check 'clicks' ([Desktop]::Clicks) 1
$box = (Find $window 'Descendants' 'box').Current.BoundingRectangle
[Desktop]::Click($box.X + 10, $box.Y + 8)
Check 'focus after a click into the box' ([Desktop]::Focused()) 'box focused True'
Check 'window in front' ([Desktop]::GetForegroundWindow()) $window.Current.NativeWindowHandle
foreach ($how in 'key', 'scan', 'unicode') {
  Check "text typed by $how" ([Desktop]::Typed('hello', $how)) 'hello'
}
$bounds = $window.Current.BoundingRectangle
Check 'color of the window' ([Desktop]::Pixel($bounds.X + 400, $bounds.Y + 200)) '0,255,0'
Check 'color drawn by WARP' ([Desktop]::Rendered()) '255,0,255'
if ($script:wrong) { exit 1 }
