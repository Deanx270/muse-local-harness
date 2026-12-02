<#
.SYNOPSIS
    Idempotently maps or removes the local hosts entry for Muse Local Harness
    (default: 127.0.0.1 musebridge.local).

.DESCRIPTION
    Muse's Chromium extension rejects direct navigation to 127.0.0.1 or localhost
    with `invalid_request`, but allows navigating to http://musebridge.local:18790.
    Run this script from an Administrator PowerShell window.

.PARAMETER Hostname
    Hostname alias to map to 127.0.0.1 (default: musebridge.local).

.PARAMETER Remove
    Removes the hostname entry added for Muse Local Harness.

.EXAMPLE
    .\setup-hosts.ps1
    .\setup-hosts.ps1 -Remove
#>
[CmdletBinding()]
param(
    [string]$Hostname = "musebridge.local",
    [switch]$Remove
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Administrator privileges are required to modify C:\Windows\System32\drivers\etc\hosts. Re-run PowerShell as Administrator."
    exit 1
}

$hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
if (-not (Test-Path $hostsPath)) {
    Write-Error "Hosts file not found at $hostsPath"
    exit 1
}

$escapedHost = [regex]::Escape($Hostname)
$entryPattern = "^\s*127\.0\.0\.1\s+$escapedHost(\s|$|#)"
$lines = Get-Content -Path $hostsPath -Encoding UTF8

if ($Remove) {
    $filtered = @($lines | Where-Object { $_ -notmatch $entryPattern })
    if ($filtered.Count -eq $lines.Count) {
        Write-Host "No '$Hostname' entry found in $hostsPath."
    } else {
        Set-Content -Path $hostsPath -Value $filtered -Encoding UTF8
        & ipconfig /flushdns | Out-Null
        Write-Host "Removed '$Hostname' from $hostsPath and flushed DNS cache."
    }
    exit 0
}

$alreadyPresent = $lines | Where-Object { $_ -match $entryPattern }
if ($alreadyPresent) {
    Write-Host "Entry for '$Hostname' already exists in $hostsPath. No changes made."
    exit 0
}

$newLine = "127.0.0.1`t$Hostname`t# muse-local-harness"
Add-Content -Path $hostsPath -Value $newLine -Encoding UTF8
& ipconfig /flushdns | Out-Null
Write-Host "Added '$newLine' to $hostsPath and flushed DNS cache."
