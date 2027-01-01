# Rust from files that were checked before they came here: C:\sentinel\rust is a copy of its server. In an image that is
# changed there is none, and rustup checks what it fetches itself. A version that was there stays beside the new one, which
# becomes the default.
param($version)
$ErrorActionPreference = 'Stop'
if (Test-Path C:\sentinel\rust) { $env:RUSTUP_DIST_SERVER = 'file:///C:/sentinel/rust' } else {
  New-Item -ItemType Directory C:\sentinel\rust | Out-Null
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  $from = New-Object Net.WebClient; $url = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
  $from.DownloadFile($url, 'C:\sentinel\rust\rustup-init.exe')
  if ((Get-FileHash C:\sentinel\rust\rustup-init.exe).Hash -ne (-split $from.DownloadString("$url.sha256"))[0]) { throw 'rustup-init.exe is not the file that was published' }
}
$env:RUSTUP_HOME = 'C:\rust\rustup'; $env:CARGO_HOME = 'C:\rust\cargo'
# The Rust that is there is its own, not one in its way.
$env:RUSTUP_INIT_SKIP_PATH_CHECK = 'yes'
cmd /c "C:\sentinel\rust\rustup-init.exe -y --no-modify-path --profile minimal --default-toolchain $version 2>&1"
if ($LASTEXITCODE) { exit 1 }
[Environment]::SetEnvironmentVariable('RUSTUP_HOME', $env:RUSTUP_HOME, 'Machine')
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ('C:\rust\cargo\bin' -notin ($path -split ';')) { [Environment]::SetEnvironmentVariable('Path', "$path;C:\rust\cargo\bin", 'Machine') }
$now = & C:\rust\cargo\bin\rustc.exe --version
if ($now -notlike "rustc $version *") { throw "the Rust of the image is $now" }
Remove-Item -Recurse C:\sentinel\rust
'rust done'
