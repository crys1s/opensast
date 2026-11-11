# OpenSAST

A small, dependency-free **static application security testing (SAST)** scanner written in
Python. It finds injection bugs with **taint tracking** (source → sink, across functions and
files), flags insecure API use with **pattern rules**, detects **hard-coded secrets**, maps
every finding to a **CWE**, an **OWASP Top 10 (2021)** category and a severity, checks
**dependencies** against known CVEs and **Dockerfiles, CI workflows and config files** for
misconfiguration, and writes **text, JSON or SARIF 2.1.0**.

It covers 12 languages and 105 rules, including every CWE on the
[Mend SAST CWE list](https://docs.mend.io/platform/latest/sast-cwe-list) for each language
Mend lists. [docs/CWE_COVERAGE.md](docs/CWE_COVERAGE.md) has the full matrix.

New to SAST? Read **[docs/SAST_GUIDE.md](docs/SAST_GUIDE.md)**. It explains each stage of a
SAST analysis (parsing, control and data flow, taint analysis, rules, triage and false
positives, CI integration) and points to the code in this repository that implements it.

> OpenSAST was called pysast up to 0.3.0. The `pysast` command still works as an alias, and
> baselines written by pysast still match.

## Quick start

```bash
pip install .                       # Python 3.9+, no runtime dependencies
opensast scan path/to/repo            # or: python -m opensast scan path/to/repo
opensast scan . -f sarif -o results.sarif
opensast rules                        # list every rule with its CWE, OWASP category and severity
opensast owasp                        # rules and CWEs per OWASP Top 10 category
opensast cwe --language go            # Mend CWEs covered for one language
opensast scan . --owasp A03,A07       # only injection and authentication findings
opensast scan . --cwe 89,79           # only SQL injection and XSS
```

Example finding. The SQL injection is three hops away from the request, in another file:

```
db_helpers.py
      7:12   CRITICAL SAST-SQLI-001 sql-injection (CWE-89, OWASP A03, confidence high)
           HTTP request data (request.args) (app.py:31) flows into .execute() without sanitisation.
           > rows = conn.execute(sql).fetchall()
           data flow:
             1. app.py:31  source: HTTP request data (request.args)
             2. app.py:32  assigned to 'query'
             3. app.py:34  assigned to 'query'
             4. app.py:35  passed as 'sql' to find_user()
             5. line 7  sink: .execute()
           fix: Use parameterised queries / bound parameters ...
```

## What it detects

Every rule maps to a primary CWE (plus related ones, so CWE-73 and CWE-22 both point to the
path traversal rule) and to an OWASP Top 10 2021 category. `opensast rules` lists them all.

| OWASP 2021 | Examples | Rules |
|---|---|---|
| A01 Broken Access Control | path traversal, Zip Slip, open redirect, CSRF disabled, world-writable files, symlink following, temp files | 10 |
| A02 Cryptographic Failures | MD5/SHA-1, DES/RC4/ECB, weak PRNG or seeds, short keys, literal keys and IVs, RSA without OAEP, weak password hashing, timing-unsafe comparison, cleartext HTTP/FTP/telnet, SSH host keys not checked | 15 |
| A03 Injection | SQL, NoSQL, OS command, code/eval, template, expression language, JNDI, LDAP, XPath, XSS, CRLF/header, format string, file inclusion, reflection, library loading, mail and memcache injection, unanchored validation regexes | 22 |
| A04 Insecure Design | unrestricted upload, error details to the client, trust-boundary violations, hidden form fields, cleartext storage, secrets in query strings | 7 |
| A05 Security Misconfiguration | XXE and entity expansion, debug mode, bind 0.0.0.0, permissive CORS, cookies without Secure/HttpOnly, backup files, containers running as root, exported Android components | 12 |
| A06 Vulnerable and Outdated Components | known-CVE dependencies, unpinned dependencies, unmaintained packages | 3 |
| A07 Identification and Authentication Failures | hard-coded passwords and 79 secret detectors, TLS certificate and hostname checks off, JWT `none`/unverified, session fixation | 8 |
| A08 Software and Data Integrity Failures | unsafe deserialisation, `curl \| sh`, scripts without SRI, mass assignment, unpinned CI actions, `pull_request_target` checking out PR code | 6 |
| A09 Security Logging and Monitoring Failures | log injection, secrets in logs, swallowed exceptions | 3 |
| A10 SSRF | outbound requests and socket destinations from user input | 2 |
| (no OWASP category) | ReDoS, resource exhaustion, uncontrolled allocation, and C/C++ memory safety: buffer overflows, out-of-bounds read/write, use after free, double free, integer overflow, divide by zero, NULL dereference, `sizeof` misuse, TOCTOU races | 16 |

## Languages

| Language | Files | Engine | Data flow |
|---|---|---|---|
| **Python** | `.py` | real AST (`ast`), import resolution | flow-sensitive, inter-procedural function summaries across files, per-sink sanitisers |
| JavaScript / TypeScript | `.js .jsx .mjs .cjs .ts .tsx` | string- and comment-aware lexer + regex rule pack | through assignments in source order, reset at function boundaries |
| Java (Kotlin/Scala/Groovy best effort) | `.java .kt .scala .groovy .jsp` | same | same |
| C# | `.cs .cshtml .razor` | same | same |
| ASP.NET Web Forms | `.aspx .ascx .master .asmx .ashx .asax .svc` | C# and VB.NET rules over inline code | same |
| VB.NET / classic ASP | `.vb .asp .vbs .vbhtml` | case-insensitive VB rule pack | same |
| PHP, Go, Ruby | usual extensions | same | same |
| C / C++ | `.c .h .cpp .cc .hpp ...` | same, plus a numeric-taint mode for sizes, indexes and divisors | same, plus out-parameters (`strcpy(dst, src)` taints `dst`) |
| **Rust** | `.rs` | same; actix/axum extractors are sources | same |
| Config | Dockerfile, GitHub/GitLab CI, Kubernetes/Compose YAML, HTML, `web.config`, Spring properties, `php.ini`, `AndroidManifest.xml` | per-format checks | n/a |
| Dependencies | `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `go.mod`, `pom.xml`, `build.gradle`, `Gemfile.lock`, `composer.json/.lock`, `Cargo.toml/.lock`, `packages.config`, `*.csproj` | built-in advisory list, optional OSV.dev lookup | n/a |
| Any text file (`.env`, YAML, JSON, Terraform, shell, ...) | | secrets | n/a |

Modelled frameworks: Flask, Django, FastAPI, Express/Koa, Spring (`@RequestParam` etc.),
servlets, ASP.NET (`[FromQuery]` etc.), Laravel, Rails, net/http, gin/echo/mux, actix-web, axum.

## Dependency checks

Manifests and lock files are parsed and matched against a built-in list of well-known
advisories (log4shell, Spring4Shell, lodash, pyyaml, ...), so this works offline. For a full
lookup, `opensast scan . --osv` sends each pinned package name and version, and nothing else,
to the [OSV.dev](https://osv.dev) batch API. It is off by default.

## Secret scanning (TruffleHog-style)

`opensast secrets` is a secrets-only scanner modelled on
[TruffleHog](https://github.com/trufflesecurity/trufflehog). The same detectors also run
inside `opensast scan`.

```bash
opensast secrets .                              # every text file in the directory
opensast secrets . --git                        # every commit on every branch, including deleted files
opensast secrets https://github.com/org/repo --git    # clones (bare) to a temp dir, scans, deletes
opensast secrets . --git --since-commit a1b2c3 --branch main   # only what a PR adds
opensast secrets . --git --verify               # ask each provider whether the credential is live
opensast secrets . --git --only-verified        # report live credentials only
opensast detectors                              # list detectors and which ones can be verified
```

| TruffleHog feature | OpenSAST |
|---|---|
| Provider detectors with keyword prefiltering | 79 detectors: AWS, GCP, Azure, GitHub, GitLab, Slack, Discord, Telegram, Stripe, Square, Shopify, SendGrid, Mailgun, Twilio, OpenAI, Anthropic, Hugging Face, npm, PyPI, Docker Hub, DigitalOcean, Vault, Terraform Cloud, Datadog, Sentry, private keys, JWTs, credentials in URLs, a generic keyword/entropy detector, and more |
| Git history | every added line of every commit on every branch; reports the commit that introduced the secret, its author and date, and how many commits contain it |
| Verification | `--verify` makes one read-only "who am I" request to the provider and labels each result `verified`, `invalid` (rejected) or `unknown`. 23 providers are supported, AWS through a SigV4-signed STS `GetCallerIdentity` call. Verified secrets become CRITICAL; rejected ones become LOW |
| `--results` / `--only-verified` | `--results verified,unknown,invalid,not_checked` (`unverified` is accepted as TruffleHog's alias) |
| Decoders | base64 / base64url and `\uXXXX` escapes are decoded and scanned; UTF-16 files are read |
| Custom detectors | `--detectors-config detectors.json`, e.g. `[{"name": "Acme token", "keywords": ["acme_"], "regex": "\\b(acme_[a-z0-9]{32})\\b", "entropy": 3, "severity": "high"}]` |
| Include/exclude detectors | `--include-detectors "github,aws"`, `--exclude-detectors "jwt"` |
| Ignore comments | `trufflehog:ignore`, `gitleaks:allow`, `pragma: allowlist secret`, `nosec` |
| Output | text, JSON (detector, masked value, verification, commit, author, email, date) and SARIF. The raw secret is never written; findings are fingerprinted by a hash of the secret, so baselines survive moved lines and new commits |

**False-positive handling.** A value that contains a placeholder word (`EXAMPLE`, `dummy`,
`xxxx`, `12345`, ...), and a generic `password = "..."` hit in docs, tests or examples, is
kept but marked low confidence. `opensast secrets` hides low-confidence results by default;
pass `--min-confidence low` to see them.

**About `--verify`.** It sends each credential to the provider it belongs to, and nowhere
else, so only use it on code you are allowed to test. Checks are read-only. The exception
is the Slack webhook check, which posts an empty payload that Slack rejects without
delivering a message. If your network proxy adds its own credentials to API requests (some
corporate and sandbox proxies do this for `api.github.com`), the result for that host
reflects the proxy's credentials, not the scanned token.

## CLI options

```
opensast scan PATH
  -f, --format {text,json,sarif}   output format (default text)
  -o, --output FILE                write the report to FILE
  --fail-on SEVERITY|never         exit 1 if a finding at/above SEVERITY remains (default high)
  --min-severity / --min-confidence  hide lower findings
  -e, --exclude GLOB               skip paths (repeatable); node_modules, venv, build... are skipped by default
  --rule ID / --disable ID         run only / skip specific rules
  --owasp A01,A03                  only findings in these OWASP Top 10 categories
  --cwe 89,79                      only findings mapped to these CWEs
  --osv                            also look up dependencies on OSV.dev (network)
  --local-sources                  treat argv, stdin and input() as untrusted (always on for C/C++)
  --engine python=v2               use the new Python engine (IL + control-flow graph); v1 is the default
  --compare                        with --engine: run both engines, print only the findings that differ
  --baseline FILE                  ignore findings present in an earlier JSON report
  --write-baseline FILE            record current findings as the baseline
  --show-suppressed                include findings silenced inline
  --no-secrets, --no-trace, --color {auto,always,never}

opensast rules [--owasp CODES] [--cwe IDS]
opensast owasp [-f json]                       OWASP Top 10 coverage
opensast cwe [-f text|json|markdown] [--language X]   coverage of the Mend CWE list
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` error.

**Suppressing a reviewed finding.** Put a comment on the line, or on the line above it:

```python
subprocess.run(cmd, shell=True)  # nosec  (silences every rule on this line)
# sast-ignore SAST-SQLI-002 -- n is an int, reviewed 2026-10-21  (silences one rule)
```

**Adopting on an existing codebase.** Gate CI on new findings only:

```bash
opensast scan . --write-baseline .opensast-baseline.json   # commit this file
opensast scan . --baseline .opensast-baseline.json         # in CI: fails only on new issues
```

## CI integration

`.github/workflows/sast.yml` runs the tests and the scan, fails the build on high-severity
findings, and uploads SARIF to GitHub code scanning. Findings then appear as pull request
annotations with the step-by-step data flow, and in the Security tab. `.pre-commit-hooks.yaml`
provides a pre-commit hook.

## Docker

```bash
docker build -t opensast .                                   # non-root scanner image, about 190 MB
docker run --rm -v "$PWD:/src:ro" opensast scan /src -f sarif -o /dev/stdout > opensast.sarif
docker run --rm -v "$PWD:/src:ro" opensast secrets /src --git
```

Build arguments: `BASE` (another Python base image, e.g. `mirror.gcr.io/library/python:3.12-slim`
to avoid Docker Hub rate limits), `WITH_GIT=0` (leave git out), and `--secret id=ca,src=ca.crt`
for a TLS-intercepting proxy's CA.

## Benchmark and regression gate

`bench/` scores OpenSAST on intentionally vulnerable code pinned to exact commits: OWASP
Benchmark Java and Python (official answer keys) and DVWA, DSVW, DVPWA and PyGoat (hand labels
in `bench/labels/`). Scores are recall and precision per category; `bench/baseline.json` holds
the accepted scores.

```bash
python -m bench.run                    # fetch targets into bench/.cache, scan, score
python -m bench.run --gate             # exit 1 if any category's recall or precision drops
python -m bench.run --write-baseline   # accept new scores (commit the file with the change)
python -m bench.run --tool semgrep --semgrep-config p/default   # reference run

docker build --target bench -t opensast-bench .
docker run --rm -v opensast-bench-cache:/cache opensast-bench --gate
```

### Python engine v2 (opt-in)

`--engine python=v2` analyses Python with the engine that will replace the tree walker. It
lowers each function to an intermediate language (flat three-address instructions) with a
control-flow graph, then solves taint over the graph with a worklist until nothing changes.
Sources, sinks, sanitisers and cross-file function summaries are the same as v1.

```bash
opensast il app.py --function view           # print the IL and control-flow graph v2 analyses
opensast scan . --engine python=v2           # scan with v2
opensast scan . --engine python=v2 --compare # findings only one engine reports; exit 1 if any
python -m bench.run --gate --opensast-args "--engine python=v2"
```

v2 reports the same findings, messages and traces as v1 on the sample trees and on the four
Python benchmark targets (BenchmarkPython, PyGoat, DSVW, DVPWA), which the tests and CI
check. It differs from v1 only where the graph makes it more precise:

- code after `return`, `raise`, `break` or `continue` is unreachable and is not reported;
- a value tainted only on a path that returned no longer leaks into the code below it;
- loops run to a fixpoint (v1 walks a loop body twice), so taint carried over three or more
  iterations is found;
- `except` handlers see the state at every point of the `try` body, and no later.

v1 stays the default until v2 adds the call graph and wins on the benchmark. v2 is about
1.5 times slower than v1 on the Python standard library (23 s against 15 s for 579 files).

Every change goes through four checks: the unit tests, the golden snapshots in
`tests/snapshots/` (every finding on the sample trees; regenerate with
`UPDATE_SNAPSHOTS=1 python -m unittest tests.test_snapshots` when a change is intended), the
benchmark gate, and, for a new engine, a flag that keeps the old engine as the default until
the new one wins on every benchmark category.

## Project layout

```
opensast/
  cli.py                  argument parsing, exit codes
  engine.py               discovery, analyzer dispatch, de-duplication, suppression, baselines
  models.py               Finding, Rule, Severity, Confidence, fingerprints
  rules.py                rule catalogue: CWEs, severity, OWASP category, remediation
  coverage.py             the Mend SAST CWE list and per-language coverage
  ir/
    il.py                 intermediate language: three-address instructions, basic blocks, CFG
    lower_python.py       Python ast -> IL and control-flow graph
  analyzers/
    python_analyzer.py    AST taint engine (v1) + function summaries + Python pattern rules
    python_taint_v2.py    taint solver over the IL control-flow graph (--engine python=v2)
    python_rules.py       Python sources, sinks, sanitisers
    lexer.py              length-preserving comment/string masking for other languages
    generic_analyzer.py   regex-driven taint + pattern engine
    languages.py          rule packs for JS/TS, Java, C#, ASPX, VB.NET, PHP, Go, Ruby, C/C++, Rust
    config_analyzer.py    Dockerfile, CI workflow, Kubernetes, HTML, web.config, Spring, php.ini, Android checks
    deps.py               manifest parsers, built-in advisories, optional OSV.dev lookup
    secrets.py            compatibility shim for opensast.secrets
  secrets/
    detectors.py          79 TruffleHog-style detectors (keywords, regex, entropy, companions)
    scanner.py            keyword prefilter, matching, false-positive filters, base64/unicode decoding
    git.py                streams `git log -p --all` into per-commit chunks
    verify.py             opt-in live verification against 23 provider APIs
  reporters/              text, json, sarif
samples/vulnerable/       deliberately vulnerable code in 8 languages plus config files (test fixtures)
samples/cwe/<language>/   one sample per language that triggers every Mend CWE for that language
samples/safe/             the same features written safely (false-positive fixtures)
tests/                    unittest suite, including SARIF schema validation
docs/SAST_GUIDE.md        what a SAST analysis involves
docs/CWE_COVERAGE.md      CWE x language matrix (generated by `opensast cwe -f markdown`)
```

**Adding a rule.** Add the `Rule` to `opensast/rules.py`. Then either add a `SinkSpec`,
sanitiser or pattern check to `python_rules.py`/`python_analyzer.py`, or add a `Sink`,
`Sanitizer` or `PatternRule` to the language pack in `languages.py`. Finally, add a
vulnerable line and a safe line to `samples/` and an assertion to `tests/test_scanner.py`.

## Testing and measured accuracy

```bash
pip install jsonschema   # optional, enables the SARIF schema test
python -m unittest discover -s tests -v
```

| Target | Result |
|---|---|
| OWASP Benchmark Java 1.2 (2,740 cases), `python -m bench.run` | recall 55%, precision 79%, Benchmark score 0.41 (0.25 in 0.3.0) |
| OWASP Benchmark Python 0.1 (1,230 cases) | recall 69%, precision 67%, Benchmark score 0.30 (0.23 in 0.3.0) |
| PyGoat, DVPWA, DSVW (hand-labelled, `bench/labels/`) | 15 of 16, 3 of 3 and 11 of 21 intended bugs found |
| `samples/vulnerable` (8 languages, 14 files) | every planted bug found, including cross-file Python flows and C out-parameter flows |
| `samples/safe` | 0 findings (2 intentionally suppressed) |
| `samples/cwe/*` (12 languages) | every CWE the Mend list requires for that language is reported (`tests/test_cwe_owasp.py`) |
| Go `net/http` sources (stdlib, 200+ files) | 80 findings, mostly test handlers that echo the request; no crashes |
| DVWA PHP sources (36 files) | finds command injection, SQLi, open redirect and upload bugs at the low/medium/high levels. Known misses: XSS and file inclusion, whose sink is in a different file, and sessions as a source. Known false positives: allow-list validation in `exec/impossible.php` and `upload/impossible.php` |
| express, lodash, ejs (1,063 JS files) | 6 low-confidence `exec(variable + ...)` findings, all in a build script |
| Flask's full git history (5,607 commits) with `opensast secrets --git` | 0 findings at the default confidence in 8 s; 11 low-confidence sample values (`SECRET_KEY = 'dev'`) in docs, tests and examples |
| CPython 3.13 standard library (535 files, about 30 s) | no taint findings with the default threat model; the remaining findings are real pattern hits such as `eval`, `pickle`, `shell=True` and `md5` |

## Limitations

OpenSAST is meant to be readable and hackable, not to replace CodeQL or Semgrep. It does not
see validation done in `if` conditions (it is not path-sensitive). Outside Python it tracks
only simple assignments. It models a limited set of framework APIs, and it treats a container
as tainted as soon as any element is tainted. Treat findings as leads to review, and an empty
report as "nothing found", not "secure".
