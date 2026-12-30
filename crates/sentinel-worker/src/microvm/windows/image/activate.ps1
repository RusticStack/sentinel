# The one machine with a way to Microsoft. That Windows leaves no key when it starts was seen before (state.ps1), and is
# looked at again after this: here nothing may end the script any more, because the activation may be used.
cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato
try { Clear-Key } catch { "the product key was not removed: $_" }
exit 0
