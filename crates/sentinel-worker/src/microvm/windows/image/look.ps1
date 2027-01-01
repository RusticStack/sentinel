# What a change of the image shows before and after it: the build of Windows, its update service and the tools.
$windows = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
'build {0}.{1}' -f $windows.CurrentBuildNumber, $windows.UBR
'updates {0}' -f (Get-Service wuauserv).StartType
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) { & $vswhere -products Microsoft.VisualStudio.Product.BuildTools -property catalog_productDisplayVersion | ForEach-Object { "tool Build Tools $_" } }
$rustc = 'C:\rust\cargo\bin\rustc.exe'
if (Test-Path $rustc) { "tool $(& $rustc --version)" }
