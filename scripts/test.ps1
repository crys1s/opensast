<#
.SYNOPSIS
  Run OpenSAST's unit tests and a scan of the bundled samples, the checks to run after any
  change. Exit code 0 means everything passed.

    powershell -ExecutionPolicy Bypass -File scripts\test.ps1
    powershell -ExecutionPolicy Bypass -File scripts\test.ps1 -Verbose     # one line per test
#>
param([switch]$Verbose)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "No .venv: run scripts\setup.ps1 first." }

$failed = 0
Write-Host "== unit tests"
$testArgs = @("-m", "unittest", "discover", "-s", "tests")
if ($Verbose) { $testArgs += "-v" }
& $py @testArgs
if ($LASTEXITCODE -ne 0) { $failed++ }

Write-Host "`n== samples\vulnerable (every planted bug should be reported)"
& $py -m opensast scan samples\vulnerable --fail-on NEVER --no-secrets
if ($LASTEXITCODE -ne 0) { $failed++ }

Write-Host "`n== samples\safe (should report nothing)"
& $py -m opensast scan samples\safe --fail-on LOW --no-secrets
if ($LASTEXITCODE -ne 0) { Write-Host "samples\safe reported findings"; $failed++ }

Write-Host "`n== report formats"
foreach ($fmt in @("json", "sarif", "html", "markdown")) {
    $out = Join-Path $env:TEMP "opensast-test.$fmt"
    & $py -m opensast scan samples\vulnerable -f $fmt -o $out --fail-on NEVER | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $out)) { Write-Host "  $fmt FAILED"; $failed++ }
    else { Write-Host ("  {0,-9} {1,8:N0} bytes" -f $fmt, (Get-Item $out).Length) }
}

if ($failed) { Write-Host "`n$failed check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "`nAll checks passed" -ForegroundColor Green
