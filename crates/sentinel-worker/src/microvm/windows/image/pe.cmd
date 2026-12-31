@echo off
set L=X:\log.txt
drvload X:\drv\viostor\viostor.inf
drvload X:\drv\NetKVM\netkvm.inf
echo PE started >> %L%
set M=
:find
echo rescan | diskpart > nul
for %%d in (C D E F G H I) do if exist %%d:\sentinel\unattend.xml set M=%%d:
if "%M%"=="" (ping -n 3 127.0.0.1 > nul & goto find)
copy X:\log.txt %M%\log.txt
set L=%M%\log.txt
echo media %M% >> %L%
echo list disk | diskpart >> %L%
diskpart /s X:\disk.txt >> %L%
if errorlevel 1 goto fail
echo applying %TIME% >> %L%
dism /Apply-Image /ImageFile:%M%\sources\install.swm /SWMFile:%M%\sources\install*.swm /Index:@INDEX@ /ApplyDir:W:\ > %M%\apply.log 2>&1
if errorlevel 1 goto fail
echo drivers %TIME% >> %L%
dism /Image:W:\ /Add-Driver /Driver:X:\drv /Recurse > %M%\drivers.log 2>&1
type %M%\drivers.log >> %L%
bcdboot W:\Windows /s S: /f UEFI >> %L% 2>&1
if errorlevel 1 goto fail
set B=S:\EFI\Microsoft\Boot\BCD
bcdedit /store %B% /timeout 0 >> %L%
bcdedit /store %B% /set {default} recoveryenabled no >> %L%
bcdedit /store %B% /set {default} bootstatuspolicy ignoreallfailures >> %L%
bcdedit /store %B% /emssettings EMSPORT:1 EMSBAUDRATE:115200 >> %L%
bcdedit /store %B% /set {bootmgr} bootems on >> %L%
bcdedit /store %B% /set {default} bootems on >> %L%
mkdir W:\Windows\Panther
copy %M%\sentinel\unattend.xml W:\Windows\Panther\unattend.xml >> %L%
mkdir W:\Windows\Setup\Scripts
copy %M%\sentinel\SetupComplete.cmd W:\Windows\Setup\Scripts\ >> %L%
xcopy /e /i /y %M%\sentinel W:\sentinel >> %L%
echo PE done %TIME% >> %L%
wpeutil shutdown
:wait
goto wait
:fail
echo PE FAILED >> %L%
type %M%\apply.log >> %L%
wpeutil shutdown
goto wait
