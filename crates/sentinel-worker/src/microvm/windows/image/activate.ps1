# Windows may have written it down again when it started, and nothing was asked of Microsoft yet.
Assert-NoKey
cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato
Clear-Key
Assert-NoKey
exit 0
