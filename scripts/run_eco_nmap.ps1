Param(
  [string]$Cidr = "",
  [string]$JsonOut = ""
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPath = Join-Path $repoRoot 'venv'
$pythonExe = Join-Path $venvPath 'Scripts\python.exe'

if (-not (Test-Path $pythonExe)) {
  python -m venv $venvPath | Out-Null
  & $pythonExe -m pip install --quiet --disable-pip-version-check --upgrade pip | Out-Null
}

# Ensure minimal deps (eco_nmap.py will self-heal too)
& $pythonExe -m pip install --quiet --disable-pip-version-check python-nmap psutil rich | Out-Null

$scansDir = Join-Path $repoRoot 'eco_scans'
if (-not (Test-Path $scansDir)) { New-Item -ItemType Directory -Path $scansDir | Out-Null }

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
if ([string]::IsNullOrWhiteSpace($JsonOut)) {
  $JsonOut = Join-Path $scansDir "scan-$timestamp.json"
}

$argsList = @()
if (-not [string]::IsNullOrWhiteSpace($Cidr)) { $argsList += @('--cidr', $Cidr) }
$argsList += @('--json', $JsonOut)

& $pythonExe (Join-Path $repoRoot 'eco_nmap.py') @argsList