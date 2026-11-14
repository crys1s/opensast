# OpenSAST handover (13 November 2026)

What has been done in the Claude Code sessions since 0.11.0, where it is, and how to add features
without breaking anything. Read this first; then `CLAUDE.md`, `docs/NEXT_RUN.md` and the doc of the
area you're changing.

OpenSAST is a Python SAST scanner (version `0.11.0`, AGPL-3.0-or-later on the `autonomous` line). It
does taint tracking on a shared IL for Python, Java, C#, PHP, JS/TS, Go and C/C++, has pattern rules,
secret, dependency and config checks, a route inventory with access-control rules, an optional AI
layer, and HTML/Markdown/JSON/SARIF reports. 137 rules on the newest branch.

---

## 1. Where the code is: branches and worktrees

| Branch | Commit | Folder | State |
|---|---|---|---|
| `main` | `e96d835` | `C:\Users\JJohn\Desktop\Codes\opensast` | 1 commit ahead of `origin/main` (`a4eaf59`), **not pushed** |
| `autonomous` | `1de82df` | `...\opensast\opensast-autonomous` | pushed. **The other agent works here, with uncommitted changes. Don't edit this folder.** |
| `claude/codeql-gating` | `d5744da` | `C:\Users\JJohn\opensast-codeql` | committed, local only (from `40936ee`) |
| `claude/auth-coverage` | `b01ece4` + the triage checklists and this file | `C:\Users\JJohn\opensast-auth` | committed, local only (from `1de82df`) |
| `claude/go-engine`, `claude/tree-sitter-langs`, `claude/parallel-jobs`, `claude/precision-codeql` | | `C:\Users\JJohn\opensast-*` | older; their work is already in `main` / `autonomous` |
| `claude/test-cases-setup-8091fd` | `e96d835` | `...\opensast\.claude\worktrees\test-cases-setup-8091fd` | same as `main`; holds `REFACTORING.md`, `AUTONOMOUS.md` and the overview HTML (untracked) |

History on the newest line (`claude/auth-coverage`, newest first):

```
(next)  Add triage checklists for the auth, session and access-control CWEs; handover   (local)
b01ece4 Add authentication, authorization, SQL injection and session checks      (local)
1de82df Coverage plan: coverage tier, bench --triage, new rules for all languages (other agent, pushed)
40936ee Engine work E0-E9 for PHP ...                                             (pushed)
c4a7d94 Add AI triage (--triage, --triage-code), scan progress and logging
99ab663 Merge the precision benchmark and CodeQL packs into autonomous (v0.1)
eae100e Healthy-code precision benchmark; load CodeQL model packs (sinks)
4769b7f Relicense to AGPL-3.0; import TruffleHog, find-sec-bugs and Semgrep rules
e96d835 Wire in NIST's full suites, add the CodeQL model importer, record the plan
```

**Open in Cursor:** `C:\Users\JJohn\opensast-auth` (`claude/auth-coverage`). It has everything except
`claude/codeql-gating` (C# Dapper and extension-method work, which touches only `csharp_taint.py`,
`lower_csharp.py`, its probes and test, so it merges cleanly). Or start a fresh branch from
`claude/auth-coverage` and merge `claude/codeql-gating` into it first.

**Suggested merge order:**
1. The other agent finishes and commits on `autonomous`.
2. Merge `claude/codeql-gating`, then `claude/auth-coverage`.
3. Whoever merges second regenerates `docs/CWE_COVERAGE.md`.
4. Write `bench/baseline.json` **once**, at the end.

---

## 2. Ground rules (still in force)

- **Ask before committing or pushing.** The owner pushes. Branch off; never commit to `main` directly.
  Keep `bench/.cache`, `bench/results` and `.venv` out (already in `.gitignore`).
- **Parallel-agent agreement:**
  - The other agent owns CWE 620, 1236, 525, 204, 539, 138, 213, 436, 362 and language parity. Don't
    build those.
  - Don't work in `opensast-autonomous`.
  - Run the default gate separately from that agent.
  - Don't write `bench/baseline.json` from two branches; merge baseline changes once.
- **Every detection change ships with:**
  - a vulnerable and a safe probe (`tests/probes/...`);
  - a test;
  - no precision drop on the default gate.

  Precision beats recall: a rule that is noisy on the benchmark apps goes to the coverage tier or
  doesn't ship.
- **Off limits:**
  - Don't edit `.github/workflows/ci.yml`. The proposed replacement is `docs/ci-proposed.yml`; the
    owner applies CI changes.
  - `tree-sitter` is a hard dependency. The old regex taint engines for Java/C#/PHP/JS are retired.
  - Don't mass-convert line endings. Working copies are CRLF and the suite passes on CRLF. Use an
    editor that keeps CRLF; Git Bash `sed -i` turns files into LF.
- **Licensing and privacy:**
  - The PT-Web / PT-API checklists are the owner's documents. `docs/CHECKLIST_COVERAGE.md` quotes
    them: the owner reviews it before it's published.
  - The Semgrep rules are internal use only (Semgrep Rules License). `rules-internal/semgrep/` (3
    files) and `scripts/semgrep_tests.py` results must not be distributed. Delete
    `rules-internal/semgrep` and its git history before the repository goes public.
  - The owner's email and any credentials stay private: not in files, requests or commits.

---

## 3. What was done

### 3.1 NIST suites wired in (`e96d835`, on `main`)
- Every NIST download in `%USERPROFILE%\opensast-bench\Downloads` is matched to a `*-full` target in
  `bench/corpus.json`.
- A scorer for NIST's one-folder-per-case layout, batched scans, and sampling (`python -m bench.sample`)
  for the 32k- to 250k-case suites.
- First full runs on Windows (table in section 5).
- `scripts/import_codeql_models.py`: GitHub CodeQL's MIT models-as-data become TOML packs.

### 3.2 Go and C/C++ engines (`14fea21`, `a4eaf59`)
Both are tree-sitter frontends lowering to the shared IL, using the same taint solver
(`opensast/ir/lower_go.py`, `lower_c.py`, packs in `opensast/packs/go`, `opensast/packs/c`). The
grammars are optional: `pip install "opensast[go]"`, `"opensast[c]"`. GoVWA scores 6 of 6; Juliet C
command injection went from 0 to 0.71.

### 3.3 `autonomous` v0.1 (`4769b7f`..`99ab663`)
- Relicensed to AGPL-3.0; third-party material is listed in `THIRD_PARTY.md`.
- Imports: TruffleHog detectors, find-sec-bugs sinks, Semgrep sinks (internal, see section 2).
- **Healthy-code precision benchmark.** `Healthy-*` targets in `bench/corpus.json` are clean, popular
  projects (flask, spring-petclinic, eShopOnWeb, express, chi, cJSON, sinatra, AutoMapper, starlette,
  koel, ...). **Any rise in a rule's count on a healthy target fails the gate.**
- CodeQL model packs loaded as sinks (`opensast/packs/codeql/`).

### 3.4 AI triage (`c4a7d94`)
`opensast/triage/`, documented in `docs/AI_TRIAGE_NOTES.md`; a walkthrough is in the overview page
(section 6).
- `--triage`: a bounded agent checks each finding against the code.
  - **Input:** a seed bundle (`triage/context.py`) with the rule, CWE, sink kind, checklist id, every
    trace hop with code, route and guards, and the engine's notes.
  - **Tools:** read-only `read_file`, `callers`, `route_guards`, `find_sanitiser` (`triage/tools.py`).
    At most 5 calls per finding.
  - **Output:** `submit_verdict` returns a verdict, confidence, verbatim quotes, checklist answers, a
    reason, a fix and exploitability.
  - **Checks** (`triage/verdict.py`): the verdict becomes `needs_human` when a quote isn't really
    there, when a false positive cites only a comment or string, or when confidence is below 0.7.
  - **Escalation:** fast model `us.anthropic.claude-haiku-5-5`, then strong model
    `us.anthropic.claude-sonnet-5-5` when the fast one is unsure or the finding is high/critical.
  - **Limits and cache:** SQLite cache; defaults of 200 groups and $10.
- `--triage-code` (`triage/code_triage.py`): looks where the engine was silent (route-guard outliers,
  auth code, changed functions with `--triage-diff`). It proposes model-pack entries, which only count
  once the engine confirms them with a trace, and reports leads for a human.
- Never removes a finding, changes severity or changes the exit code. Coverage-tier findings never
  count for `--fail-on`.
- Dry run, with no model call: `opensast scan . --triage --ai-dry-run`.
- **Never run against a live model.** Verdict accuracy is unmeasured.
- The older `--review` / `--review-hunt` (`opensast/review/`) still exists alongside it.

### 3.5 Engine work E0–E9 for PHP (`40936ee`, brief in `docs/ENGINE_WORK.md`)
- Per-element checks, include flow, session and stored sources, inline-script DOM XSS, upload, CSRF,
  predictable tokens, brute force.
- **DVWA recall 0.306 → 0.944 at precision 1.0.**
- Also the **Windows CLI UTF-8 fix** (`cli._utf8_output`): reports with non-ASCII characters no
  longer crash on cp1252 consoles.

### 3.6 Coverage plan (`1de82df`, other agent; `docs/COVERAGE_PLAN.md`)
- `--profile coverage` (`engine._scan_coverage`): the strict default scan, plus a broad pass with
  local and CodeQL sources, `opensast/packs/coverage/`, and rules whose `tier == "coverage"`.
- Extra findings are tagged `extra["tier"] = "coverage"` at `Confidence.LOW` and are meant to be
  filtered by `--triage`.
- `bench.run --triage`.
- New rules for all languages.
- **Known wart:** `ScanOptions` declares `profile` and `coverage_rules` twice (`engine.py` ~line 90).
  It's harmless, but clean it up when you touch it.

### 3.7 CodeQL pack gating (`d5744da`, `claude/codeql-gating`; `docs/CODEQL_GATING.md`)
- Measured one family at a time on 10 healthy Java/C#/JS projects plus the default gate.
  **Decision:** CodeQL **sinks stay in the default tier, sources stay out of it** (coverage only).
- `analyzers/csharp_taint.py`:
  - Extension-method calls (types named `*Extensions`, plus `EXTENSION_TYPES = {"Dapper.SqlMapper"}`)
    are checked in their static form, with the receiver as argument 0.
  - Parameter bags (anonymous objects, `DynamicParameters`) are not SQL text.
- `ir/lower_csharp.py`: anonymous-object temps are typed `<anonymous>`.
- Probes in `tests/probes/codeql/` cover Spring resources, Commons Exec, OkHttp, Dapper and rimraf;
  test file `tests/test_codeql_packs.py`.
- SARD C# 0.978/0.856 and Juliet C# 0.947/1.0, both unchanged.
- **Follow-up:** the importer should keep per-overload argument positions.

### 3.8 Authentication, authorization, SQL injection, sessions (`b01ece4`, `claude/auth-coverage`; `docs/AUTH_COVERAGE.md`)

**Results on Semgrep's annotated rule tests** for these areas (`scripts/semgrep_tests.py`, 191 rules,
770 must-find and 543 must-not-find lines; recall / precision):

| | Before (`1de82df`) | After |
|---|---|---|
| Default tier | 0.166 / 0.826 | **0.321 / 0.905** (119 more found, 0 lost) |
| Coverage tier | 0.168 / 0.822 | **0.632 / 0.915** (358 more found, 0 lost) |

**New modules:**
- `opensast/analyzers/auth_patterns.py`: language-agnostic checks, called once per file from
  `engine.py`.
  - `PATTERNS`: a list of `Rx(exts, pattern, rule, message, confidence, tier, unless, path, requires)`.
    `unless` / `requires` are regexes over the whole file; `tier="coverage"` hides the hit unless
    `--profile coverage`.
  - `FILE_CHECKS`: functions `(rel, text) -> [Hit]` for logic regexes can't express: Ruby SQL, Rails
    unscoped `find`, ASP.NET antiforgery, long sessions, `message` handlers, Java/Go cookies, JS/Ruby
    secrets, and Python AST checks (PyJWT keys, `set_cookie` flags, password length, logout,
    `set_password`).
  - **This is the easiest place to add a pattern check for any language.**
- `opensast/analyzers/dynamic_sql.py`: Python "SQL built from a non-constant value", following
  variables per function scope.
- `opensast/rules_auth.py`: five new rules, appended in `rules.py` and mapped to checklists in
  `checklists.py`.
  - `SAST-SESS-002`: SameSite=None (CWE 1275).
  - `SAST-SESS-003`: logout without server-side invalidation (613; coverage tier).
  - `SAST-SAML-001`: signatures not required (347).
  - `SAST-SAML-002`: validation weakened (295/613/294).
  - `SAST-AUTH-004`: LDAP anonymous bind (287).
- `opensast/packs/javascript/auth.toml`: constant-key value checks for jsonwebtoken, jwt-simple,
  jose and `crypto.createHmac`.

**Engine hooks:**
- `ScanOptions.param_sources`: in the coverage pass, the text parameters of non-private functions are
  LOW-confidence sources (`JavaProject.entry_env` in `java_taint.py`, shared by all tree-sitter
  engines; `php_taint.py`; `python_analyzer.py`).
- `JavaFunctionAnalysis.string_built_sql`: `SQLI-002` for SQL built from non-constant parts (coverage
  pass).
- **Precision fix:** Python's default `SQLI-002` no longer fires on constant-only builds.

**Default-tier checks added, all languages:**
- CSRF switched off: Flask-WTF, Symfony, Pyramid, Rails, ASP.NET.
- Rails `skip_before_action :authenticate_*` without `only:`.
- Mass assignment: Django, DRF `__all__`, Rails, `Object.assign(x, req.body)`.
- Hard-coded JWT, session and OAuth secrets.
- `ValidateLifetime = false`: default tier only where the file sets up ASP.NET auth.
- Sessions over 30 days; cookie flags (Python, Java, Go, Rails); SameSite=None.
- Gorilla `CheckOrigin`; `postMessage` handlers without an origin check.
- LDAP binds; SAML settings; password minimum below 8.
- Ruby SQL with `params` interpolated.

**Tests:**
- `tests/probes/auth/{vulnerable,safe}/` covers Python, JS, Ruby, PHP, C#, Java, Go and node-saml.
- `tests/test_auth_patterns.py`:
  - every `expect:` line is found, and nothing else from those rules;
  - safe twins are clean;
  - coverage-tier checks run only in the coverage pass.
- Snapshot `tests/snapshots/cwe.txt` gained 3 justified lines.
- **Benchmark change:** a RailsGoat label was added at `users_controller.rb:55` (mass assignment, a
  real flaw).

**Triage checklists (the commit after `b01ece4`).**
- 21 new files `opensast/triage/checklists/cwe-{352,915,347,287,613,1275,614,1004,639,862,285,284,307,321,521,295,330,346,640,863,916}.toml`.
- A `TriageChecklists` test class in `tests/test_auth_patterns.py` pins which rule gets which
  checklist (30 rules).
- This fixes `SESS-003`, which used to get the session-fixation questions.
- The triage cache key includes the checklist id, so stale verdicts are re-asked; no prompt-version
  bump is needed.
- **Status:** full suite 446 tests OK (2 skipped), 13 November.

### 3.9 Documents
- `REFACTORING.md` (in the `test-cases-setup` worktree, untracked): a detailed review of the
  `autonomous` changes, written for the refactoring/architecture work with Fable.
- Overview page: `OpenSAST 0.10 overview.html` (same worktree), published privately at
  https://claude.ai/artifact/P5SjFX9FP5xb64BzYrCChf. It now has an "AI triage" section.

---

## 4. Setup and checks (PowerShell, from the repository folder)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1     # .venv + pip install -e .
.venv\Scripts\Activate.ps1
python -m unittest discover -s tests                           # 446 tests, ~90 s, must end OK (2 skipped)
opensast scan samples\vulnerable --fail-on NEVER               # smoke test
$env:OPENSAST_BENCH_CACHE = "$env:USERPROFILE\opensast-bench"
python -m bench.run --gate                                     # default gate, ~5 min; never add --write-baseline casually
python -m bench.run --only Healthy-AutoMapper --gate           # big healthy targets are not in the default set
python -m bench.run --list                                     # every target
```

- Snapshot changes: `$env:UPDATE_SNAPSHOTS=1; python -m unittest tests.test_snapshots; Remove-Item Env:UPDATE_SNAPSHOTS`,
  then justify every line of `git diff tests/snapshots`.
- Semgrep scorer (needs PyYAML; the clone is in the bench cache at commit `a5ad171`):
  `python scripts/semgrep_tests.py $env:USERPROFILE\opensast-bench\semgrep-rules --out after.json [--opensast-args="--profile coverage"] [--compare before.json]`.
- Turn on Windows long paths before the Juliet suites. Juliet Java is scanned per CWE folder
  (`"split"` in `corpus.json`).

---

## 5. Scores (latest default gate, `claude/auth-coverage`, 13 November: passed)

| Target | Recall | Precision |
|---|---|---|
| OWASP BenchmarkJava | 1.0 | 1.0 |
| OWASP BenchmarkPython | 0.927 | 0.853 |
| DVWA | 0.944 | 1.0 |
| DSVW | 0.524 | 0.647 |
| DVPWA | 1.0 | 1.0 |
| PyGoat | 0.938 | 1.0 |
| JuiceShop | 0.842 | 0.696 |
| DVNA | 1.0 | 0.857 |
| NodeGoat | 1.0 | 1.0 |
| RailsGoat | 0.923 | 1.0 |
| GoVWA | 1.0 | 1.0 |

- **Healthy projects:** no rule count rose. AutoMapper is clean.
- **Baseline:** `Healthy-starlette` `REDIR-001` and `Healthy-koel` `DOS-001` come from `1de82df` (the
  other agent's base), so the baseline needs a refresh at the merge.
- **NIST** (full runs, earlier):

  | Suite | Recall | Precision |
  |---|---|---|
  | SARD C# | 0.978 | 0.856 |
  | Juliet C# 1.3 | 0.947 | 1.0 |
  | PHP 2022 (248k cases) | 0.886 | 0.911 |
  | Juliet Java (27 CWEs with rules) | 0.645 | 0.964 |
  | Juliet C/C++ (regex engine) | 0.059 | 0.53 |

- **What the app labels don't measure:** they mostly cover injection. Auth, session and
  access-control flaws in these apps are not labelled yet (only one RailsGoat label so far), so those
  checks are measured on probes and Semgrep's tests, not on real apps.

---

## 6. How to add a feature (recipe)

1. **Rule.**
   - Add it to `opensast/rules.py`, or a themed module appended like `rules_auth.py`.
   - Give it an id `SAST-AREA-NNN`, CWE(s), severity, category, description, remediation, OWASP 2021
     and 2025.
   - Use `tier="coverage"` if it's heuristic.
   - Map its WSTG / API Top 10 ids in `opensast/checklists.py`; a test checks every id is known.
2. **Detection.** Pick the cheapest layer that works:
   - **Model pack TOML** (`opensast/packs/<lang>/*.toml`, see `docs/MODELS.md`) for a new source,
     sink or sanitiser. The taint engines pick it up with no code change.
   - **`auth_patterns.PATTERNS` / `FILE_CHECKS`** for config and pattern checks in any language. Use
     `unless` / `requires` to keep them precise.
   - **Engine code** (`analyzers/java_taint.py` for the tree-sitter languages, `python_analyzer.py`,
     `ir/lower_*.py`) only when flow is needed.
3. **Probes.**
   - Put the vulnerable file in `tests/probes/<area>/vulnerable/` and its safe twin in
     `tests/probes/<area>/safe/`.
   - Mark expected lines with a comment `expect: SAST-XXX-001`.
4. **Test.** Copy the shape of `tests/test_auth_patterns.py`: every `expect:` line is found, nothing
   extra, the safe twin is clean.
5. **Triage.** For a new CWE, add `opensast/triage/checklists/cwe-<n>.toml` (3–6 yes/no questions) and
   add the rule to `TriageChecklists.WANT`.
6. **Verify.**
   - Run the full unit suite and update snapshots with justification.
   - Run `bench.run --gate`; precision must not drop and healthy counts must not rise.
   - If you're in Semgrep's areas, run `scripts/semgrep_tests.py --compare`.
7. **Docs.**
   - README; `docs/NEXT_RUN.md` status.
   - For checklist-relevant rules: `docs/CHECKLIST_COVERAGE.md` (owner review) and `checklists.py`.
   - Regenerate `docs/CWE_COVERAGE.md`: `opensast cwe -f markdown`.

---

## 7. Gotchas

- `python -m opensast` imports from the **current directory first**. Run scans from the checkout you
  mean to test, or from a neutral folder with the right interpreter. `semgrep_tests.py` runs the scan
  with `cwd` set to its work folder for this reason.
- Each worktree has its own `.venv`. Activate the one in the folder you're in.
- `bench/baseline.json`: only `--write-baseline` when a change is meant to move a score, and say why.
  Never from two branches.
- A finding in the coverage tier never fails a build. If you're unsure whether a check is precise, put
  it there first.
- Rules in the `secrets` category are never sent to AI triage. `JWT-002` (category `crypto`) is.
- AI triage is ordered most severe first, then by confidence, with a cap. Coverage-tier findings
  (LOW) are reached last.

---

## 8. Open items, in priority order

1. **Push** `claude/codeql-gating` and `claude/auth-coverage` (owner).
2. **Merge** as described in section 1. At the merge:
   - one baseline refresh;
   - CWE_COVERAGE regeneration;
   - README and NEXT_RUN text for the auth work;
   - CHECKLIST_COVERAGE rows, listed in `docs/AUTH_COVERAGE.md`, reviewed by the owner.
3. **Access-control and auth labels** on DVNA, NodeGoat, JuiceShop, RailsGoat and PyGoat (CWE 862,
   639, 285, 307, 352, 915, 613) in `bench/labels/*.json`, so the new checks are measured on real
   apps.
4. **AI triage:**
   - first live run (`--ai-dry-run` first, then a few findings on Bedrock);
   - measure verdict accuracy against the benchmark labels;
   - fix the ordering so coverage-tier findings get triaged.
5. **Coverage-tier noise:** run `--profile coverage` on the gate apps and healthy projects; it's only
   measured on Semgrep's tests so far.
6. **CodeQL importer:** keep per-overload argument positions.
7. **Rest of NEXT_RUN Part 6:**
   - G6.2 headers/platform config;
   - G6.6 data exposure;
   - G6.4 injection additions;
   - G6.5 WebSocket/GraphQL;
   - JWT `kid`/`jku`/`x5u`; tenant isolation; ids from the request body.
8. **Performance (plan 1.6):** Juliet Java as one project, `--jobs`, a per-file cache.
9. **Juliet C/C++ on the new C engine** across the full suite; Ruby/Kotlin/Rust/Scala engines.
