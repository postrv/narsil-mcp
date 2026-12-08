# Exercise the shipping Windows installer against local archive fixtures.
[CmdletBinding()]
param([string]$Binary)

$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ("narsil-installer-" + [guid]::NewGuid())
$source = Join-Path $root 'source'
$script:case = 'valid'
$originalTemp = $env:TEMP

# Import the production download function without running global installation or editing PATH.
$installer = Join-Path $PSScriptRoot '../install.ps1'
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw $parseErrors[0] }
# Evaluate the shipping parameter binding and initialization under a different
# PowerShell location, leaving the process working directory untouched.
$definitions = $ast.Extent.Text.Substring(0, $ast.EndBlock.Statements[-1].Extent.StartOffset)
[void][IO.Directory]::CreateDirectory($root)
$originalCargoInstallRoot = $env:CARGO_INSTALL_ROOT
Push-Location -LiteralPath $root
try {
    $env:CARGO_INSTALL_ROOT = $root
    . ([scriptblock]::Create($definitions)) -InstallDir './installation'
} finally {
    $env:CARGO_INSTALL_ROOT = $originalCargoInstallRoot
    Pop-Location
}

function Write-Info([string]$Message) { Write-Verbose $Message }
function Write-Success([string]$Message) { Write-Verbose $Message }
function Invoke-WebRequest {
    [CmdletBinding()]
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    if ($script:case -eq 'unavailable') { throw 'archive unavailable' }
    if ($Uri.EndsWith('.sha256')) {
        if ($script:case -eq 'missing checksum') { throw 'missing sidecar' }
        $digest = if ($script:case -eq 'bad checksum') { '0' * 64 } else { $script:hash }
        [IO.File]::WriteAllText($OutFile, "$digest  $([IO.Path]::GetFileName($Uri.Substring(0, $Uri.Length - 7)))")
    } else {
        Copy-Item -LiteralPath $script:archive -Destination $OutFile
    }
}

try {
    if ($InstallDir -ne (Join-Path $root 'installation')) {
        throw "Relative -InstallDir resolved to '$InstallDir' instead of the installation directory under '$root'"
    }
    [void][IO.Directory]::CreateDirectory($source)
    $env:TEMP = $root
    [void][IO.Directory]::CreateDirectory($InstallDir)
    $fixture = Join-Path $source $BinaryName
    if ($Binary) {
        Copy-Item -LiteralPath $Binary -Destination $fixture
    } elseif ($env:OS -ne 'Windows_NT') {
        [IO.File]::WriteAllText($fixture, "#!/bin/sh`necho 'narsil-mcp 1.2.3'`n")
        chmod 755 $fixture
    } else {
        throw 'Pass the path of the built native executable with -Binary.'
    }
    $banner = & $fixture --version
    if ($LASTEXITCODE -ne 0 -or $banner -notmatch '^narsil-mcp (\S+)$') { throw "Invalid fixture: $banner" }
    $version = "v" + $Matches[1]
    $script:archive = Join-Path $root 'release.zip'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($source, $script:archive, [IO.Compression.CompressionLevel]::NoCompression, $false)
    $script:hash = (Get-FileHash -LiteralPath $script:archive -Algorithm SHA256).Hash

    $installed = Join-Path $InstallDir $BinaryName
    [IO.File]::WriteAllText($installed, 'previous installation')
    $original = (Get-FileHash -LiteralPath $installed).Hash
    foreach ($failure in @('bad checksum', 'missing checksum', 'wrong version')) {
        $script:case = $failure
        $requested = if ($failure -eq 'wrong version') { 'v0.0.0-fixture' } else { $version }
        $rejected = $false
        # An integrity failure must terminate installation rather than enable a fallback.
        try { [void](Install-Binary -Version $requested -Architecture 'x86_64') }
        catch { $rejected = $true }
        if (-not $rejected -or (Get-FileHash -LiteralPath $installed).Hash -ne $original) {
            throw "$failure replaced an existing installation or reported success"
        }
    }

    $script:case = 'unavailable'
    if (Install-Binary -Version $version -Architecture 'x86_64') { throw 'Missing archive reported success' }
    if ((Get-FileHash -LiteralPath $installed).Hash -ne $original) { throw 'Missing archive replaced the installation' }

    $script:case = 'valid'
    $expected = (Get-FileHash -LiteralPath $fixture).Hash
    foreach ($firstInstall in @($false, $true)) {
        if ($firstInstall) { Remove-Item -LiteralPath $installed }
        if (-not (Install-Binary -Version $version -Architecture 'x86_64')) { throw 'Valid install failed' }
        if ((Get-FileHash -LiteralPath $installed).Hash -ne $expected) { throw 'Installed file differs from the release' }
        if (@(Get-ChildItem -Force -LiteralPath $InstallDir).Count -ne 1) { throw 'Staging files were left behind' }
    }
    function Test-MSVCInstalled { return $true }
    function cargo {
        $script:cargoArgs = @($args)
        $rootIndex = [array]::IndexOf($script:cargoArgs, '--root')
        if ($rootIndex -lt 0) { throw 'Missing Cargo staging directory' }
        $bin = Join-Path $script:cargoArgs[$rootIndex + 1] 'bin'
        [void][IO.Directory]::CreateDirectory($bin)
        Copy-Item -LiteralPath $fixture -Destination (Join-Path $bin $BinaryName)
        $global:LASTEXITCODE = 0
    }
    [IO.File]::WriteAllText($installed, 'old command')
    if (-not (Install-FromSource -Version $version)) { throw 'Source fallback failed' }
    if ($script:cargoArgs -notcontains ("=" + $version.Substring(1)) -or $script:cargoArgs -contains '--git') {
        throw 'Source fallback did not request the exact release from crates.io'
    }
    if ((Get-FileHash -LiteralPath $installed).Hash -ne $expected) { throw 'Source fallback installed to the wrong path' }
    $rejected = $false
    try { [void](Install-FromSource -Version 'v0.0.0-mismatch') }
    catch { $rejected = $true }
    if (-not $rejected -or (Get-FileHash -LiteralPath $installed).Hash -ne $expected) {
        throw 'Incorrect source fallback version replaced a working binary or succeeded'
    }
    Write-Output 'PowerShell installer passed archive, upgrade, first install and pinned source fallback cases.'
} finally {
    $env:TEMP = $originalTemp
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
}
