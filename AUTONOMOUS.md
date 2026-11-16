# OpenSAST `autonomous` branch (v0.1): handoff for a coding agent

Read this first, then `CLAUDEcode.md` (project overview and ground rules) and `docs/NEXT_RUN.md`
(the plan; **the source of truth for what to do next**). State as of tag `autonomous-v0.1`,
12 November 2026.

## What this branch is

`autonomous` is a secondary line of development of OpenSAST (Python SAST scanner,
`crys1s/opensast`, **private repository**), checked out as its own git worktree at
`C:\Users\JJohn\Desktop\Codes\opensast\opensast-autonomous` with its own `.venv`. It is `main`
plus: the AGPL relicence and third-party rule imports, the healthy-code precision benchmark, and
the CodeQL model packs. `main` itself has the Go and C/C++ tree-sitter engines and the NIST
full-suite bench work. The package version is `0.13.0` (15 November 2026); the first branch milestone was the tag
`autonomous-v0.1`.

Do not merge `autonomous` into `main` or make the repository public without first removing
`rules-internal/semgrep/` and its history (see Licensing). Ask the owner before committing or pushing.

## What is on it (beyond `main`)

### Licence: AGPL-3.0-or-later
`LICENSE`, `pyproject.toml`, a Licence section in `README.md`, and `THIRD_PARTY.md` (every external
source, its licence and use).

### Third-party rules (generated; re-run the importers rather than editing by hand)

| Source | Licence | Output | Importer | Content |
|---|---|---|---|---|
| GitHub CodeQL models-as-data | MIT | `opensast/packs/codeql/{java,csharp,javascript}/` | `scripts/import_codeql_models.py` | 700 Java, 100 C#, 29 JS sinks (sources in separate `*-sources.toml`) |
| TruffleHog | AGPL-3.0 | `opensast/secrets/trufflehog_detectors.py` | `scripts/import_trufflehog.py` | 60 secret patterns from 56 self-identifying detectors |
| find-sec-bugs | LGPL-3.0 | `opensast/packs/java/fsb-*.toml` (18 packs) | `scripts/import_find_sec_bugs.py` | 128 Java sinks, 19 sanitisers |
| Semgrep rules | Semgrep Rules License v1.0 | `rules-internal/semgrep/{python,javascript,php}/` | `scripts/import_semgrep_taint.py` | 74 sinks from taint rules; **internal use only** |

**CodeQL packs load by default** (sinks only). `--no-codeql-models` leaves them out;
`--codeql-sources` also loads their sources (off by default: a source affects every sink, and the
sources have not been measured on healthy code yet). Loader: `java_model.builtin_files` and
`js_model.load`; options `ScanOptions.codeql_models` / `codeql_sources`.

`opensast/packs/java/el-deser-templates.toml` (OpenSAST's own) models the core SpEL, EL, OGNL, MVEL,
Java serialisation, XMLDecoder, XStream, SnakeYAML, Velocity and FreeMarker sinks. It is needed
because once any pack has a sink in a category, the Java engine takes that category over from the
regex engine (`_compute_replaces`); the CodeQL packs add `el`, `deser` and `ssti` sinks, and without
this pack two findings on `samples/cwe` were lost.

### Healthy-code precision benchmark
`bench/score_precision.py`: findings per rule per 10,000 lines on well-known healthy projects,
test code counted apart, secrets and dependency advisories left out. The gate (`bench/run.py`)
fails when any rule's count rises on healthy code, or when a target that finished in the baseline
times out. `--set healthy` runs 32 pinned projects (5 per language; 8 small ones are in the default
gate). `--scan-timeout SECONDS` stops a stuck scan (the whole process tree on Windows) and records
it as timed out. The baseline in `bench/baseline.json` is from the engines **without** CodeQL packs:
29 projects scored, 3 timed out at 10 minutes (httpie, Apache commons-text, Google gson).

## Measured for v0.1

- **Tests:** all pass (`python -m unittest discover -s tests`).
- **Real-app gate with every pack loaded** (CodeQL sinks, find-sec-bugs): unchanged; BenchmarkJava
  recall and precision 1.0, BenchmarkPython 0.927/0.853, JuiceShop 0.842/0.696, DVWA 0.306/0.917,
  GoVWA 1.0/1.0, NodeGoat, DVNA, PyGoat, DVPWA, RailsGoat, DSVW unchanged.
- **Internal Semgrep packs on the apps:** no change at all (0 findings added on 8 apps): the
  converted sinks are for libraries the benchmark apps do not use.
- **NIST C# suite:** 0.978/0.856 (unchanged). Juliet C#, the NIST PHP suites: as on `main`.
- **Not finished (stopped for this milestone):** the healthy-code run with the CodeQL sinks (the
  real false-positive measurement for them), and Juliet Java / Juliet C/C++ on this branch. Run
  `python -m bench.run --set healthy --gate --scan-timeout 600` and
  `python -m bench.run --only Juliet-Java,Juliet-C` to complete them.

## Licensing rules you must keep

- **Semgrep-derived files** live only in `rules-internal/semgrep/`, outside the `opensast` package:
  not package data, excluded in `.dockerignore`, enforced by `tests/test_third_party.py`. Use them only
  with `opensast scan --models rules-internal/semgrep/<language>`. Their licence allows use "only for
  your own internal business purposes" and forbids distribution. **Before the repository is made
  public or shared, delete `rules-internal/semgrep/` and purge it from git history.**
- Keep every generated file's licence header and source commit.
- Do not import anything under "internal use" or "non-competing" terms into the `opensast` package.

## Setup and running (PowerShell)

```powershell
cd C:\Users\JJohn\Desktop\Codes\opensast\opensast-autonomous
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1      # creates .venv, installs, smoke test
.\.venv\Scripts\python.exe -m pip install -e ".[test,go,c]"     # the Go and C/C++ tree-sitter grammars
.\.venv\Scripts\python.exe -m unittest discover -s tests
$env:OPENSAST_BENCH_CACHE = 'C:\Users\JJohn\opensast-bench'     # cached benchmark checkouts
.\.venv\Scripts\python.exe -m bench.run --gate                  # default gate, about 15 min
.\.venv\Scripts\python.exe -m opensast engines                  # Go and C/C++ should say tree-sitter
```

## Re-running the importers

The source checkouts were deleted to save space. Clone them again first (shallow, sparse):

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/codeql.git codeql-models
git -C codeql-models sparse-checkout set --no-cone /LICENSE /java/ql/lib/ext/ /csharp/ql/lib/ext/ /javascript/ql/lib/ext/
git clone --depth 1 --filter=blob:none --sparse https://github.com/trufflesecurity/trufflehog.git
git -C trufflehog sparse-checkout set --no-cone /LICENSE /pkg/detectors/
git clone --depth 1 --filter=blob:none --sparse https://github.com/find-sec-bugs/find-sec-bugs.git
git -C find-sec-bugs sparse-checkout set --no-cone /LICENSE /findsecbugs-plugin/src/main/resources/
git clone --depth 1 https://github.com/semgrep/semgrep-rules.git
```

On Git Bash for Windows, prefix the `sparse-checkout set` commands with `MSYS_NO_PATHCONV=1`.

```bash
python scripts/import_codeql_models.py codeql-models opensast/packs/codeql
python scripts/import_trufflehog.py trufflehog
python scripts/import_find_sec_bugs.py find-sec-bugs
python scripts/import_semgrep_taint.py semgrep-rules        # needs PyYAML (a dev tool only)
```

## Since v0.1 (to 14 November 2026)

Committed on `autonomous` after the tag, in order: `c4a7d94` AI triage (`--triage`,
`--triage-code`) and scan progress/logging; `40936ee` PHP engine work E0-E9 (DVWA recall
0.306 -> 0.944, precision 1.0); `1de82df` the coverage plan (coverage tier, `bench.run --triage`,
rules 121 -> 132); `1359d34` engine facts for the triage tools. 459 tests pass and the default gate
passes. Details and the current next steps are at the top of `docs/NEXT_RUN.md`.

## Known issues and next steps (also in docs/NEXT_RUN.md)

- Finish the two stopped measurements above; then decide on `--codeql-sources` (measure first).
- **Java engine scaling (plan 1.6):** commons-text and gson time out (commons-text reached 12 GB);
  httpie times out in the Python engine.
- **C/C++ (7.2a):** path traversal 0.24, resource exhaustion 0.22; globals, function pointers,
  aliasing, constructor/destructor flows; a full Juliet-C run on the engine.
- **More tree-sitter languages (7.2):** Kotlin, Ruby, Rust, Scala; Vue/Svelte scripts via the JS engine.
- **A loadable pattern-rule format**, so Semgrep's 1,863 pattern-mode rules could be adapted.
- `--jobs` is shelved on `claude/parallel-jobs`; not intended for use.

## Working conventions

- `bench/corpus.json` and `bench/baseline.json` are stored with CRLF in git: stage them with
  `git -c core.autocrlf=false add ...`, or the commit rewrites every line.
- Precision over recall; every detection change ships with a vulnerable and a safe probe and a test.
- Long benchmark runs import code from the worktree they run in: do not edit engine or pack files
  in a worktree while a benchmark runs from it.
- Treat the owner's email and any credentials as private.
