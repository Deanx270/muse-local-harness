param(
    [string]$Version
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$CargoToml = Join-Path $RepoRoot "Cargo.toml"
$ExePath = Join-Path $RepoRoot "target\release\muse-local-harness.exe"
$IssPath = Join-Path $PSScriptRoot "muse-local-harness.iss"
$DistDir = Join-Path $RepoRoot "dist"

if (-not $Version) {
    $match = Select-String -Path $CargoToml -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if (-not $match) {
        throw "Could not read version from $CargoToml"
    }
    $Version = $match.Matches[0].Groups[1].Value
}

if (-not (Test-Path $ExePath)) {
    throw "Release binary not found at $ExePath. Run 'cargo build --release' first."
}

$IsccCandidates = @(
    (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
) | Where-Object { $_ -and (Test-Path $_) }

$Iscc = $IsccCandidates | Select-Object -First 1
if (-not $Iscc) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install JRSoftware.InnoSetup first."
}

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Compile Windows installer
& $Iscc "/DMyAppVersion=$Version" $IssPath
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

# Copy standalone portable executable alongside installer
$PortableDst = Join-Path $DistDir "muse-local-harness.exe"
Copy-Item $ExePath $PortableDst -Force

# Write SHA-256 checksums for both artifacts
foreach ($fileName in @("muse-local-harness-setup.exe", "muse-local-harness.exe")) {
    $filePath = Join-Path $DistDir $fileName
    if (-not (Test-Path $filePath)) {
        throw "Expected packaged file missing: $filePath"
    }
    $hash = (Get-FileHash $filePath -Algorithm SHA256).Hash.ToLower()
    "$hash  $fileName" | Set-Content -Encoding ascii "$filePath.sha256"
}

Write-Host "Packaged release artifacts for v$Version in ${DistDir}:"
Get-ChildItem $DistDir | Select-Object Name, Length | Format-Table -AutoSize
