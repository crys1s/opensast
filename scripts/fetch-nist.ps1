<#
.SYNOPSIS
  Download NIST's full SARD test suites (zips from samate.nist.gov) into the benchmark cache, with
  resume, so bench.ps1 -Set full can run offline. bench.ps1 also downloads them itself; use this
  when you want to fetch first (or the download keeps failing through a proxy).

    powershell -File scripts\fetch-nist.ps1
    powershell -File scripts\fetch-nist.ps1 -Only NIST-PHP-2022-full
#>
param(
    [string]$Only = "",
    [string]$Cache = (Join-Path $env:USERPROFILE "opensast-bench")
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$corpus = Get-Content (Join-Path $root "bench\corpus.json") -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path $Cache | Out-Null
$wanted = if ($Only) { $Only.Split(",") } else { @() }
foreach ($t in $corpus.targets) {
    if (-not $t.archive) { continue }
    if ($wanted.Count -and -not ($wanted -contains $t.name)) { continue }
    $dest = Join-Path $Cache "$($t.name).zip"
    if (Test-Path $dest) { Write-Host "$($t.name): already downloaded ($dest)"; continue }
    Write-Host "$($t.name): $($t.archive) ($($t.size))"
    # curl.exe ships with Windows 10 1803+; -C - resumes a partial download
    & curl.exe -L --fail --retry 5 -C - -o "$dest.part" $t.archive
    if ($LASTEXITCODE -ne 0) { throw "download failed for $($t.name); run again to resume" }
    Move-Item "$dest.part" $dest
    $hash = (Get-FileHash $dest -Algorithm SHA256).Hash.ToLower()
    Write-Host "  sha256 $hash"
}
Write-Host "`nNow: powershell -File scripts\bench.ps1 -Set full"
