Param(
    [Parameter(ValueFromRemainingArguments=$true)]
    [string[]]$ExtraArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root 'venv\Scripts\python.exe'
$scanner = Join-Path $root 'netscan.py'
$outDir = Join-Path $root 'scans'
if (!(Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$outJson = Join-Path $outDir ("scan-$ts.json")
$runLog = Join-Path $outDir ("run-$ts.log")

# Base arguments: OS heuristics + UDP + full JSON output. Allow overrides via $ExtraArgs.
$argsList = @('--os-fingerprint','--udp','--output','json','--output-path', $outJson)
if ($ExtraArgs) { $argsList += $ExtraArgs }

& $python $scanner @argsList 2>&1 | Tee-Object -FilePath $runLog
exit $LASTEXITCODE