Param(
    [string]$TaskName = "ACIS-Network-Scan",
    [string]$ScheduleTime = "02:00",   # 24h HH:mm
    [switch]$Stealth,
    [switch]$UDP,
    [switch]$OSFingerprint,
    [string]$CIDR,
    [int]$HostConcurrency = 256,
    [int]$PortConcurrency = 128
)

<#
.SYNOPSIS
    Deploys the network scanner on Windows: sets up venv, installs deps, and registers a daily scheduled task.

.EXAMPLE
    .\deploy.ps1 -ScheduleTime 01:30 -OSFingerprint -UDP -CIDR 192.168.1.0/24

.NOTES
    Run in an elevated PowerShell prompt to register scheduled tasks for all users.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-PathStrict([string]$p) {
    $full = [System.IO.Path]::GetFullPath((Resolve-Path $p).Path)
    return $full
}

$root = Resolve-PathStrict "."
$venvDir = Join-Path $root "venv"
$pythonExe = Join-Path $venvDir "Scripts\python.exe"
$wrapper = Join-Path $root "scripts\run_netscan.ps1"
$scansDir = Join-Path $root "scans"

Write-Host "[1/4] Ensuring Python venv at $venvDir" -ForegroundColor Cyan
if (!(Test-Path $pythonExe)) {
    if (!(Get-Command python -ErrorAction SilentlyContinue)) {
        throw "Python not found in PATH. Please install Python 3.9+ first."
    }
    python -m venv $venvDir
}

Write-Host "[2/4] Installing dependencies" -ForegroundColor Cyan
& $pythonExe -m pip install --upgrade pip | Out-Null
if (Test-Path (Join-Path $root 'requirements.txt')) {
    & $pythonExe -m pip install -r (Join-Path $root 'requirements.txt')
}
# Ensure useful optional libs present
& $pythonExe -m pip install --upgrade rich psutil scapy | Out-Null

Write-Host "[3/4] Preparing wrapper and output folder" -ForegroundColor Cyan
if (!(Test-Path $wrapper)) {
    throw "Wrapper script $wrapper not found. Ensure repository files are intact."
}
if (!(Test-Path $scansDir)) { New-Item -ItemType Directory -Path $scansDir | Out-Null }

# Build arguments string passed to wrapper (which forwards to netscan.py)
$argsList = @()
if ($OSFingerprint) { $argsList += '--os-fingerprint' }
if ($UDP) { $argsList += '--udp' }
if ($Stealth) { $argsList += '--stealth' }
if ($CIDR) { $argsList += @('--cidr', $CIDR) }
if ($HostConcurrency) { $argsList += @('--host-concurrency', "$HostConcurrency") }
if ($PortConcurrency) { $argsList += @('--port-concurrency', "$PortConcurrency") }

$escapedArgs = ($argsList | ForEach-Object { '"' + ($_ -replace '"','\"') + '"' }) -join ' '

$psCmd = "-NoProfile -ExecutionPolicy Bypass -File `"$wrapper`" $escapedArgs"

Write-Host "[4/4] Registering Scheduled Task '$TaskName' at $ScheduleTime" -ForegroundColor Cyan
try {
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $psCmd
    $trigger = New-ScheduledTaskTrigger -Daily -At ([DateTime]::ParseExact($ScheduleTime, 'HH:mm', $null))
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Description "Daily ACIS network scan" -Force | Out-Null
    Write-Host "Scheduled task '$TaskName' created." -ForegroundColor Green
} catch {
    Write-Warning "Register-ScheduledTask failed, trying schtasks.exe fallback... ($_)."
    $null = schtasks /Create /TN "$TaskName" /SC DAILY /ST $ScheduleTime /F /TR "powershell.exe $psCmd"
}

Write-Host "Deployment complete. Results will appear in $scansDir and logs in %TEMP%\netscan.log" -ForegroundColor Green