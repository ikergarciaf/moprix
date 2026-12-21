[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,

    [string]$OutputDirectory = ".\moprix-monitor",

    [string]$Ports = ""
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command moprix -ErrorAction SilentlyContinue)) {
    throw "moprix is not installed or is not available on PATH."
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$current = Join-Path $OutputDirectory "$timestamp.json"
$latest = Join-Path $OutputDirectory "latest.json"
$changes = Join-Path $OutputDirectory "$timestamp-changes.pdf"

# Subdomain discovery is explicit so recurring runs can track DNS assets.
# Use this script only when the target and discovered subdomains are in scope.
$arguments = @("all", $Target, "--profile", "standard", "--include-subdomains")
if ($Ports) {
    $arguments += @("-p", $Ports)
}
$arguments += @("-o", $current)
& moprix @arguments
if ($LASTEXITCODE -ne 0) {
    throw "The moprix assessment failed with exit code $LASTEXITCODE."
}

if (Test-Path $latest) {
    & moprix compare $latest $current -o $changes
    if ($LASTEXITCODE -ne 0) {
        throw "The moprix comparison failed with exit code $LASTEXITCODE."
    }
    Write-Output "Comparison report: $changes"
}
else {
    Write-Output "No previous baseline found; this run establishes the baseline."
}

Copy-Item -Path $current -Destination "$latest.tmp" -Force
Move-Item -Path "$latest.tmp" -Destination $latest -Force
Write-Output "Assessment saved: $current"
