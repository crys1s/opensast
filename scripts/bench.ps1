<#
.SYNOPSIS
  Run OpenSAST's benchmarks on this machine. Sources are downloaded once into a cache folder
  (git clones pinned to a commit, and NIST zip suites from samate.nist.gov).

    powershell -File scripts\bench.ps1                         # default set + gate (about 3 min)
    powershell -File scripts\bench.ps1 -Set nist               # NIST suites from git mirrors (about 25 min)
    powershell -File scripts\bench.ps1 -Set full               # the complete NIST zip suites (hours, several GB)
    powershell -File scripts\bench.ps1 -Set all
    powershell -File scripts\bench.ps1 -Only Juliet-Java,GoVWA
    powershell -File scripts\bench.ps1 -Set full -Suite NIST-PHP-2022-full=D:\dl\php-sqli.zip   # a zip you downloaded
    powershell -File scripts\bench.ps1 -List

.PARAMETER Set
  default | nist | full | all. "default" is what CI gates on; "nist" adds the NIST suites the
  repository mirrors on GitHub (Juliet C#/Java/C, VTSG C#, PHP 103, the PHP 2022 sample); "full"
  downloads NIST's own zips (all CWEs of Juliet Java, C# and C/C++; all 248,592 PHP 2022 cases).
.PARAMETER Gate
  Compare with bench\baseline.json and fail on any drop (default on for -Set default).
.PARAMETER WriteBaseline
  Accept these scores into bench\baseline.json (other targets in the file are kept).
.PARAMETER Cache
  Where sources are kept (default %USERPROFILE%\opensast-bench). Needs about 1 GB for "nist"
  and 5-10 GB for "full" once unpacked.
#>
param(
    [ValidateSet("default", "nist", "full", "all")] [string]$Set = "default",
    [string]$Only = "",
    [string[]]$Suite = @(),
    [switch]$Gate,
    [switch]$WriteBaseline,
    [switch]$List,
    [string]$Cache = (Join-Path $env:USERPROFILE "opensast-bench")
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "No .venv: run scripts\setup.ps1 first." }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "git is needed to fetch the benchmark sources: install Git for Windows (https://git-scm.com/download/win)."
}
git config --global core.longpaths true 2>$null      # Juliet's paths exceed 260 characters

$env:OPENSAST_BENCH_CACHE = $Cache
New-Item -ItemType Directory -Force -Path $Cache | Out-Null
$pyArgs = @("-m", "bench.run")
if ($List) { & $py @pyArgs --list; exit $LASTEXITCODE }

$nist = "SARD-CSharp,SARD-PHP,Juliet-CSharp,SARD-PHP-2022,Juliet-Java,Juliet-C"
$full = "NIST-Juliet-Java-full,NIST-Juliet-CSharp-full,NIST-Juliet-C-full,NIST-PHP-2022-full"
$names = $Only
if (-not $names) {
    switch ($Set) {
        "nist" { $names = $nist }
        "full" { $names = $full }
        "all"  { $names = "BenchmarkJava,BenchmarkPython,DVWA,DSVW,DVPWA,PyGoat,JuiceShop,DVNA,NodeGoat,RailsGoat,GoVWA,$nist,$full" }
    }
}
if ($names) { $pyArgs += @("--only", $names) }
if ($Gate -or ($Set -eq "default" -and -not $Only -and -not $WriteBaseline)) { $pyArgs += "--gate" }
if ($WriteBaseline) { $pyArgs += "--write-baseline" }
foreach ($s in $Suite) { $pyArgs += @("--suite", $s) }

Write-Host "cache: $Cache"
Write-Host "running: python $($pyArgs -join ' ')`n"
$t0 = Get-Date
& $py @pyArgs
$code = $LASTEXITCODE
Write-Host ("`nfinished in {0:N0} min; per-target reports in bench\results\, scores in bench\results\latest.opensast.json" -f ((Get-Date) - $t0).TotalMinutes)
exit $code
