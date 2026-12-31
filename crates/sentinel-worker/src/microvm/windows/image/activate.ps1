# The one machine with a way to Microsoft. That Windows leaves no key when it starts was seen before (state.ps1), and is
# looked at again after this: here nothing may end the script any more, because the activation may be used.
$said = cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato | Out-String
$said
# In every language of Windows a refusal has a code and a success has none.
if ($said -match '0x[0-9A-Fa-f]{8}') { 'refused' }
# What it learned is on the disk before anything else can go wrong.
try { Write-VolumeCache C } catch { "the disk was not flushed: $_" }
try { Clear-Key } catch { "the product key was not removed: $_" }
exit 0
