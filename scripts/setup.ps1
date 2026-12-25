<#
.SYNOPSIS
  Set up OpenSAST on Windows: a virtual environment in .venv, the package and its test extras,
  then a smoke test. Run from the repository folder:

    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -Bedrock      # also boto3 for the AI features

.PARAMETER Python
  The Python launcher to use (default: py -3, then python). Python 3.9 or newer.
.PARAMETER Bedrock
  Also install boto3 (Amazon Bedrock) for --triage and --ai-explain/--ai-summary.
.PARAMETER Recreate
  Delete and rebuild .venv.
#>
param(
    [string]$Python = "",
    [switch]$Bedrock,
    [switch]$Recreate
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Find-Python {
    if ($Python) { return $Python }
    foreach ($cand in @("py -3", "python", "python3")) {
        try {
            $v = & ([scriptblock]::Create("$cand --version")) 2>&1
            if ($LASTEXITCODE -eq 0 -and "$v" -match "Python 3\.(\d+)") {
                if ([int]$Matches[1] -ge 9) { return $cand }
            }
        } catch { }
    }
    throw "Python 3.9 or newer was not found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH') and run this again."
}

$py = Find-Python
Write-Host "Using $py ($(& ([scriptblock]::Create("$py --version"))))"

if ($Recreate -and (Test-Path .venv)) { Remove-Item -Recurse -Force .venv }
if (-not (Test-Path .venv\Scripts\python.exe)) {
    Write-Host "Creating .venv ..."
    & ([scriptblock]::Create("$py -m venv .venv"))
}
$venvPy = Join-Path $root ".venv\Scripts\python.exe"

Write-Host "Installing OpenSAST (editable) ..."
& $venvPy -m pip install --upgrade pip --quiet
$extras = "test"
if ($Bedrock) { $extras = "test,bedrock" }
& $venvPy -m pip install -e ".[$extras]" --quiet
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

Write-Host "`nSmoke test:"
& $venvPy -m opensast --version
& $venvPy -m opensast engines
& $venvPy -m opensast scan samples\vulnerable --fail-on NEVER -f text -o "$env:TEMP\opensast-smoke.txt" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "the smoke scan failed" }
$n = (Select-String -Path "$env:TEMP\opensast-smoke.txt" -Pattern "^\d+ finding" | Select-Object -First 1).Line
Write-Host "samples\vulnerable: $n"

Write-Host @"

Done. Next:
  .venv\Scripts\Activate.ps1                 # use opensast in this shell
  powershell -File scripts\test.ps1          # the unit tests
  powershell -File scripts\bench.ps1         # the default benchmark gate
  opensast scan C:\path\to\your\project -f html -o report.html
"@
