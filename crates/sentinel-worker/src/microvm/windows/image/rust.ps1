# Rust from files that were checked before they came here: C:\sentinel\rust is a copy of its server.
param($version)
$ErrorActionPreference = 'Stop'
$env:RUSTUP_DIST_SERVER = 'file:///C:/sentinel/rust'
$env:RUSTUP_HOME = 'C:\rust\rustup'; $env:CARGO_HOME = 'C:\rust\cargo'
cmd /c "C:\sentinel\rust\rustup-init.exe -y --no-modify-path --profile minimal --default-toolchain $version 2>&1"
if ($LASTEXITCODE) { exit 1 }
[Environment]::SetEnvironmentVariable('RUSTUP_HOME', $env:RUSTUP_HOME, 'Machine')
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
[Environment]::SetEnvironmentVariable('Path', "$path;C:\rust\cargo\bin", 'Machine')
Remove-Item -Recurse C:\sentinel\rust
'rust done'
