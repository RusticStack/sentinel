<#
.SYNOPSIS
Build and package the Windows x86_64 Sentinel CLI and the agent for the machines of Windows jobs (docs/releasing.md).

.DESCRIPTION
Runs `cargo build --locked --release` for both from the checkout this script is
in and writes sentinel-<version>-x86_64-windows-cli.zip and
sentinel-<version>-x86_64-windows-agent.zip into -Out, each with one top directory
named like the archive holding bin\sentinel.exe or bin\sentinel-agent.exe, LICENSE,
THIRD-PARTY-LICENSES.md and BUILD-INFO. Entries use forward slashes and the
commit's timestamp. It does not write SHA256SUMS: copy the archive next to the
Linux packages and run `scripts/release/package.sh assemble` in the same
checkout, which puts the agent into the Linux worker. -Binary packages an existing
sentinel.exe and no agent instead of building them.
#>
param(
    [string]$Out,
    [string]$Binary,
    [switch]$AllowDirty
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim()
if ($LASTEXITCODE -ne 0) { throw 'not inside a git checkout' }
Set-Location $root
$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
if (-not $Out) { $Out = Join-Path $targetDir 'dist' }

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
if ($arch -ne 'X64') { throw "the Windows CLI is released for x86_64; this host is $arch" }

$dirty = [bool](& git status --porcelain --untracked-files=no)
if ($dirty -and -not $AllowDirty) {
    throw 'the working tree has uncommitted changes; commit them, or pass -AllowDirty for a development package'
}
$version = $null
$inPackage = $false
foreach ($line in Get-Content (Join-Path $root 'Cargo.toml')) {
    if ($line -match '^\[workspace\.package\]') { $inPackage = $true; continue }
    if ($line -match '^\[') { $inPackage = $false }
    if ($inPackage -and $line -match '^version\s*=\s*"(.*)"') { $version = $Matches[1]; break }
}
if (-not $version) { throw 'no workspace version in Cargo.toml' }
$commit = (& git rev-parse HEAD).Trim()
$epoch = [DateTimeOffset]::FromUnixTimeSeconds([long](& git log -1 --format=%ct))

function Write-Package {
    param([string]$Kind, [string]$Program)
    if (-not (Test-Path -LiteralPath $Program -PathType Leaf)) { throw "$Program does not exist" }
    $name = "sentinel-$version-x86_64-windows-$Kind"
    $buildInfo = @(
        "package: $Kind"
        "version: $version"
        "commit: $commit"
        "dirty: $($dirty.ToString().ToLowerInvariant())"
        'arch: x86_64'
        "rustc: $((& rustc --version).Trim())"
    ) -join "`n"
    $entries = [ordered]@{
        "$name/BUILD-INFO"              = [System.Text.Encoding]::UTF8.GetBytes($buildInfo + "`n")
        "$name/LICENSE"                 = [System.IO.File]::ReadAllBytes((Join-Path $root 'LICENSE'))
        "$name/THIRD-PARTY-LICENSES.md" = [System.IO.File]::ReadAllBytes((Join-Path $root 'THIRD-PARTY-LICENSES.md'))
        "$name/bin/$(Split-Path -Leaf $Program)" = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Program))
    }

    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $zipPath = Join-Path (Resolve-Path $Out) "$name.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath }
    Add-Type -AssemblyName System.IO.Compression
    $stream = [System.IO.File]::Create($zipPath)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($entryName in $entries.Keys) {
                $entry = $zip.CreateEntry($entryName, [System.IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = $epoch
                $entryStream = $entry.Open()
                try { $entryStream.Write($entries[$entryName], 0, $entries[$entryName].Length) }
                finally { $entryStream.Dispose() }
            }
        }
        finally { $zip.Dispose() }
    }
    finally { $stream.Dispose() }
    Write-Host "packaged $name.zip in $Out"
}

if ($Binary) {
    Write-Package cli $Binary
    return
}
& cargo build --locked --release -p sentinel
if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
Write-Package cli (Join-Path $targetDir 'release\sentinel.exe')
# Named, so that .cargo/config.toml gives it its own C runtime: a machine that was just installed has none.
& cargo build --locked --release -p sentinel-agent --target x86_64-pc-windows-msvc
if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
Write-Package agent (Join-Path $targetDir 'x86_64-pc-windows-msvc\release\sentinel-agent.exe')
