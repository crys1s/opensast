# Running OpenSAST and its benchmarks on your own machine

This is the full local setup: install, check that everything works, scan your code, and run every
benchmark, including NIST's complete test suites (which are too large to run in CI). The steps are
written for Windows (PowerShell); macOS and Linux commands follow each block where they differ.

## 1. What you need

| | Why | Get it |
|---|---|---|
| Python 3.9 or newer (3.12 or 3.13 recommended) | runs OpenSAST | python.org; tick **Add python.exe to PATH** |
| Git | the benchmarks fetch their sources with git | git-scm.com/download/win |
| About 1 GB free | the GitHub-mirrored benchmarks | |
| 5 to 10 GB free | NIST's full zip suites, unpacked | only for step 5 |
| AWS credentials (optional) | the AI features on Amazon Bedrock | step 6 |

Long paths: Juliet's file names are long. Turn on Windows long-path support once, from an
administrator PowerShell, then sign out and in:

```powershell
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -Value 1 -PropertyType DWORD -Force
git config --global core.longpaths true
```

## 2. Install

From the repository folder (`C:\Users\<you>\Desktop\Codes\opensast`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1            # add -Bedrock for the AI features
.venv\Scripts\Activate.ps1
```

`setup.ps1` creates `.venv`, installs OpenSAST in editable mode (your edits take effect at once)
with its test extra, and scans `samples\vulnerable` as a smoke test.

macOS/Linux: `./scripts/setup.sh` (or `--bedrock`), then `source .venv/bin/activate`.

## 3. Check that it works

```powershell
powershell -ExecutionPolicy Bypass -File scripts\test.ps1
```

This runs the unit tests (about 290, 20 seconds), scans `samples\vulnerable` (every planted bug
should be reported) and `samples\safe` (nothing should be), and writes each report format once.
It ends with **All checks passed** or the number of failed checks. If a test fails on Windows
and not in CI, it is a Windows bug worth reporting: send the test name and the output.

## 4. Scan your own code

```powershell
opensast scan C:\path\to\project                          # text report in the console
opensast scan C:\path\to\project -f html -o report.html   # one self-contained HTML file
opensast scan C:\path\to\project -f sarif -o out.sarif    # for GitHub code scanning or an IDE
opensast scan . --owasp 2025:A01,2025:A05                 # filter by OWASP Top 10:2025 category
```

Minified or bundled JavaScript (`*.min.js`, `main.3f9a1c2b.js`, files of a few very long lines)
is skipped and listed under errors; add `--include-minified` to analyse it anyway.

## 5. Run the benchmarks

Sources go into `%USERPROFILE%\opensast-bench` (change with `-Cache D:\bench`). Each run writes
per-target reports to `bench\results\` and all scores to `bench\results\latest.opensast.json`.

```powershell
powershell -File scripts\bench.ps1 -List           # every target and whether it is default or optional
powershell -File scripts\bench.ps1                 # default set, with the regression gate (3-5 min)
powershell -File scripts\bench.ps1 -Set nist       # NIST suites from GitHub mirrors (20-40 min)
powershell -File scripts\bench.ps1 -Set full       # NIST's complete zips from samate.nist.gov (hours)
powershell -File scripts\bench.ps1 -Only Juliet-Java,RailsGoat
```

| Set | Targets | Size | Time (one core) |
|---|---|---|---|
| default (gated in CI) | OWASP Benchmark Java and Python, DVWA, DSVW, DVPWA, PyGoat, Juice Shop, DVNA, NodeGoat, RailsGoat, GoVWA | 300 MB | 3-5 min |
| nist | Juliet C# (19 CWEs), Juliet Java (27 CWEs), Juliet C/C++ (28 CWEs), NIST C# VTSG, NIST PHP 103, PHP 2022 sample | 1 GB | 20-40 min |
| full | Juliet Java 1.3, Juliet C# 1.3 and Juliet C/C++ 1.3 with every CWE; the PHP XSS/SQLi 2022 suite, all 248,592 cases | 5-10 GB | 1-3 h |

The `full` set downloads NIST's zips itself. If the download is slow or blocked, fetch them
first with resume (`powershell -File scripts\fetch-nist.ps1`), or download a zip in the browser
from the test suite's page on samate.nist.gov and point the harness at it:

```powershell
powershell -File scripts\bench.ps1 -Set full -Suite NIST-PHP-2022-full=D:\dl\2022-05-12-php-test-suite-sqli-v1-0-0.zip
```

What the full suites change:

- **Juliet Java, C# and C/C++ (full)** score every CWE in the suite. CWEs OpenSAST has no rule
  for (NULL dereference, integer overflow, resource leaks ...) score 0, so the overall number is
  lower than the mirrored runs, which score only the CWEs OpenSAST covers. Read the per-CWE rows.
- **NIST PHP 2022 (full)** replaces the 1,955-case sample. The sample's 85% recall and 92%
  precision may not hold on all 248,592 cases; this is the number to trust.

To record the results as the new baseline (other targets in the file are kept):

```powershell
powershell -File scripts\bench.ps1 -Set full -WriteBaseline
```

Then commit `bench\baseline.json` with a note of what changed, so CI gates on the new numbers.
The full suites are optional targets: CI never runs them unless named.

macOS/Linux: `OPENSAST_BENCH_CACHE=~/opensast-bench python -m bench.run --only <names>`, with
`--gate`, `--write-baseline` and `--suite NAME=PATH` as above.

## 6. The AI features (optional)

They run only when you turn them on, and send only small snippets (the finding's lines and a few
around them). With AWS:

```powershell
powershell -File scripts\setup.ps1 -Bedrock
aws configure sso                     # or aws configure; any profile with bedrock:InvokeModel
opensast scan . --ai-explain --ai-max-findings 3 --ai-dry-run        # see what would be sent
opensast scan . --ai-explain --ai-max-findings 3 --ai-region us-east-1
opensast scan . --triage --triage-max-findings 5                     # the agent checks each finding
```

In the Bedrock console, enable access to the model first (Model access). If the default model
id is not offered in your region, pass `--ai-model` with one that is.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `running scripts is disabled on this system` | run with `powershell -ExecutionPolicy Bypass -File ...` |
| `tree-sitter ... did not import` | `.venv\Scripts\python -m pip install --force-reinstall -e .` |
| `Filename too long` during a benchmark fetch | step 1's long-path settings, then delete the target's folder in the cache |
| a zip download stops part-way | `scripts\fetch-nist.ps1` resumes it |
| `REGRESSION ...` from the gate | a score dropped below `bench\baseline.json`: the line names the target and category |
| a benchmark is much slower than the table | antivirus scanning the cache folder: exclude `%USERPROFILE%\opensast-bench` |
