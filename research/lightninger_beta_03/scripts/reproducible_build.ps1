<#
.SYNOPSIS
    Reproducible CPU-only release build script for LIGHTNINGER-BETA-03.
.DESCRIPTION
    Builds all five pinned LIGHTNINGER-BETA-03 release binaries sequentially with
    --release --locked -j 1 (CARGO_INCREMENTAL=0, 0 MiB discrete GPU VRAM) and prints
    lowercase SHA-256 digests and exact byte sizes:
      1. shz-batch01-worker   (unmodified WHIR-BATCH-01 prover worker)
      2. shz-batch01-verifier (unmodified WHIR-BATCH-01 pure-CPU verifier, 0 CUDA DLLs)
      3. shz-rc-service       (unmodified BETA-02 RC service daemon)
      4. shz-rc-cli           (unmodified BETA-02 RC operator CLI)
      5. shz-beta03           (BETA-03 sponsor qualification & demo CLI)
.PARAMETER TargetDir
    Optional Cargo target directory override. Defaults to $env:CARGO_TARGET_DIR if set,
    otherwise <repo-root>/target/beta03-reproducible.
.PARAMETER DigestOut
    Optional path to write a JSON build-digest manifest (contains binary filenames,
    byte sizes, and SHA-256 digests only; never embeds local filesystem paths).
.PARAMETER AllowUnlockSponsor
    Optional switch permitting initial Cargo.lock generation for sponsor_kit only if
    sponsor_kit/Cargo.lock does not yet exist. Default is strict --locked on all crates.
#>
[CmdletBinding()]
param(
    [string]$TargetDir = "",
    [string]$DigestOut = "",
    [switch]$AllowUnlockSponsor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "../../..")).Path

if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        $ResolvedTargetDir = $env:CARGO_TARGET_DIR
    } else {
        $ResolvedTargetDir = Join-Path $RepoRoot "target/beta03-reproducible"
    }
} else {
    $ResolvedTargetDir = $TargetDir
}

$env:CARGO_TARGET_DIR = $ResolvedTargetDir
$env:CARGO_INCREMENTAL = "0"

$RustcVersion = (& rustc --version).Trim()
$CargoVersion = (& cargo --version).Trim()
$GitCommit = "unknown"
try {
    $GitCommit = (& git -C $RepoRoot rev-parse HEAD 2>$null).Trim()
} catch {
    $GitCommit = "unknown"
}

Write-Host "========================================================================"
Write-Host " LIGHTNINGER-BETA-03 Reproducible CPU-Only Build (--locked -j 1)"
Write-Host "========================================================================"
Write-Host " rustc  : $RustcVersion"
Write-Host " cargo  : $CargoVersion"
Write-Host " commit : $GitCommit"
Write-Host " policy : custody_authorized=false | mainnet_allowed=false | testnet4_broadcast_locked=true"
Write-Host "========================================================================"

$ExeExt = if ($env:OS -eq "Windows_NT") { ".exe" } else { "" }

$BuildSpecs = @(
    @{
        Name     = "shz-batch01-worker"
        Manifest = Join-Path $RepoRoot "research/lightninger_whir_batch_01/batch_bench/Cargo.toml"
        Lockfile = Join-Path $RepoRoot "research/lightninger_whir_batch_01/batch_bench/Cargo.lock"
        Sponsor  = $false
    },
    @{
        Name     = "shz-batch01-verifier"
        Manifest = Join-Path $RepoRoot "research/lightninger_whir_batch_01/batch_bench/Cargo.toml"
        Lockfile = Join-Path $RepoRoot "research/lightninger_whir_batch_01/batch_bench/Cargo.lock"
        Sponsor  = $false
    },
    @{
        Name     = "shz-rc-service"
        Manifest = Join-Path $RepoRoot "research/lightninger_beta_02/rc_service/Cargo.toml"
        Lockfile = Join-Path $RepoRoot "research/lightninger_beta_02/rc_service/Cargo.lock"
        Sponsor  = $false
    },
    @{
        Name     = "shz-rc-cli"
        Manifest = Join-Path $RepoRoot "research/lightninger_beta_02/rc_service/Cargo.toml"
        Lockfile = Join-Path $RepoRoot "research/lightninger_beta_02/rc_service/Cargo.lock"
        Sponsor  = $false
    },
    @{
        Name     = "shz-beta03"
        Manifest = Join-Path $RepoRoot "research/lightninger_beta_03/sponsor_kit/Cargo.toml"
        Lockfile = Join-Path $RepoRoot "research/lightninger_beta_03/sponsor_kit/Cargo.lock"
        Sponsor  = $true
    }
)

$ReleaseDir = Join-Path $ResolvedTargetDir "release"
$Results = @()

foreach ($Spec in $BuildSpecs) {
    $BinName = $Spec.Name
    $ManifestPath = $Spec.Manifest
    $HasLock = Test-Path -LiteralPath $Spec.Lockfile

    $CargoArgs = @(
        "build",
        "--manifest-path", $ManifestPath,
        "--release",
        "-j", "1",
        "--bin", $BinName
    )

    if ($HasLock) {
        $CargoArgs += "--locked"
    } elseif ($Spec.Sponsor -and $AllowUnlockSponsor) {
        Write-Warning "sponsor_kit Cargo.lock missing; proceeding without --locked due to -AllowUnlockSponsor."
    } else {
        throw "FAIL-CLOSED: Missing Cargo.lock for $BinName; reproducible builds require a committed Cargo.lock."
    }

    Write-Host ""
    Write-Host "[BUILD] $BinName ..."
    & cargo @CargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL-CLOSED: cargo build failed for $BinName (exit code $LASTEXITCODE)."
    }

    $BinFile = Join-Path $ReleaseDir ($BinName + $ExeExt)
    if (-not (Test-Path -LiteralPath $BinFile)) {
        throw "FAIL-CLOSED: Expected binary artifact not found for $BinName."
    }

    $Info = Get-Item -LiteralPath $BinFile
    $Sha256 = (Get-FileHash -LiteralPath $BinFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $Results += [PSCustomObject]@{
        name   = $BinName
        bytes  = [int64]$Info.Length
        sha256 = $Sha256
    }
}

Write-Host ""
Write-Host "========================================================================"
Write-Host " Verified Release Binary SHA-256 Digests"
Write-Host "========================================================================"
foreach ($Row in $Results) {
    Write-Host (" {0,-22} {1,12} B  {2}" -f $Row.name, $Row.bytes, $Row.sha256)
}
Write-Host "========================================================================"

if (-not [string]::IsNullOrWhiteSpace($DigestOut)) {
    $Payload = [ordered]@{
        schema                    = "lightninger-beta-03/reproducible-build-digests/v1"
        git_commit                = $GitCommit
        rustc_version             = $RustcVersion
        cargo_version             = $CargoVersion
        custody_authorized        = $false
        mainnet_allowed           = $false
        testnet4_broadcast_locked = $true
        binaries                  = $Results
    }
    $ParentDir = Split-Path -Parent $DigestOut
    if (-not [string]::IsNullOrWhiteSpace($ParentDir) -and -not (Test-Path -LiteralPath $ParentDir)) {
        New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
    }
    $Payload | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $DigestOut -Encoding UTF8
    Write-Host "Wrote build digest manifest."
}
