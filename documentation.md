> The full reference. For a short introduction, see [README.md](README.md).

# OpenSAST

A small **static application security testing (SAST)** scanner written in Python, whose only
dependency is tree-sitter (for Java, C#, PHP, JavaScript and TypeScript). It finds injection bugs with **taint tracking** (source → sink, across functions and
files), flags insecure API use with **pattern rules**, detects **hard-coded secrets**, maps
every finding to a **CWE**, an **OWASP Top 10 (2021)** category and a severity, checks
**dependencies** against known CVEs and **Dockerfiles, CI workflows and config files** for
misconfiguration, and writes **text, HTML, Markdown, JSON or SARIF 2.1.0** reports. Optionally, a
model on Amazon Bedrock or the Anthropic API explains findings and suggests fixes (`--ai-explain`),
summarises the report (`--ai-summary`), or checks the findings against the code as an agent
(`--triage`).

It covers 10 languages and 141 rules, including every CWE on the
[Mend SAST CWE list](https://docs.mend.io/platform/latest/sast-cwe-list) for each language
Mend lists. [docs/CWE_COVERAGE.md](docs/CWE_COVERAGE.md) has the full matrix.

New to SAST? Read **[docs/SAST_GUIDE.md](docs/SAST_GUIDE.md)**. It explains each stage of a
SAST analysis (parsing, control and data flow, taint analysis, rules, triage and false
positives, CI integration) and points to the code in this repository that implements it.

> OpenSAST was called pysast up to 0.3.0. The `pysast` command still works as an alias, and
> baselines written by pysast still match.

## Getting started

On Windows the quickest route is the scripts: `powershell -ExecutionPolicy Bypass -File
scripts\setup.ps1`, then `scripts\test.ps1`, then `scripts\bench.ps1`.
**[docs/LOCAL_RUN.md](docs/LOCAL_RUN.md)** covers the full local setup, including NIST's complete
test suites. The steps below do the same by hand.

### 1. What you need

- **Python 3.9 or newer** (3.12 or 3.13 recommended), on Windows, macOS or Linux. Check with
  `python --version` (on macOS and Linux it may be `python3`).
- **pip**, which comes with Python.
- **git**, only for `opensast secrets --git` and for the benchmarks (`python -m bench.run`).
- Nothing else: tree-sitter and its grammars install with OpenSAST as wheels, no compiler needed.

### 2. Get a copy

Any of these gives you the folder that holds this README:

- **From GitHub** (needs read access to the repository):
  `git clone https://github.com/crys1s/opensast.git`, then `cd opensast`.
- **From a zip someone sent you:** unzip it anywhere. If Windows marks the files as downloaded
  (PowerShell refuses to run the scripts), run `Get-ChildItem -Recurse | Unblock-File` in the folder.
- **Without the source at all:** a wheel (`opensast-0.14.0-py3-none-any.whl`, see
  [Sharing OpenSAST](#sharing-opensast)) installs with `pip install opensast-0.14.0-py3-none-any.whl`,
  or use the [Docker image](#docker). With only the wheel you get the scanner but not the tests,
  samples, scripts or benchmarks.

The copy needs internet access once, during `pip install`, to download tree-sitter's wheels from
PyPI (about 2 MB). Scanning never needs the internet.

### 3. Install

From the folder that holds this README. A virtual environment keeps OpenSAST's packages apart
from the rest of your system.

Windows (PowerShell):

```powershell
cd C:\path\to\opensast
python -m venv .venv
.venv\Scripts\Activate.ps1        # if scripts are blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
python -m pip install --upgrade pip
pip install .
```

macOS / Linux:

```bash
cd /path/to/opensast
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install .
```

Optional extras: `pip install ".[bedrock]"` for the AI features on Amazon Bedrock (adds boto3),
`pip install ".[test]"` for the SARIF schema test. While you work on OpenSAST itself,
`pip install -e .` makes your edits take effect without reinstalling.

### 4. Check that it works

Run these four checks once after installing (and after pulling a new version):

```bash
opensast --version                          # opensast 0.14.0
opensast engines                            # every language should say "tree-sitter grammar installed"
python -m unittest discover -s tests        # about 460 tests; ends with "OK" (a few are skipped without boto3/jsonschema)
opensast scan samples/vulnerable --fail-on NEVER   # about 100 findings across 9 languages
opensast scan samples/safe --fail-on NEVER         # 0 findings (1 suppressed inline)
```

If `opensast` is not found, the virtual environment is not active (step 3), or use
`python -m opensast ...` instead. If `opensast engines` says a grammar is missing, run
`pip install --force-reinstall .`. More in [Troubleshooting](#troubleshooting).

### 5. Your first scan

```bash
opensast scan path/to/your/project
```

The terminal report groups findings by file, most severe first. Each finding has a severity, a
rule id, the CWE and OWASP category, the line of code, the data flow from where untrusted input
enters to where it is used, and a fix. The command exits with **0** when nothing at or above
`--fail-on` (default `high`) is found, **1** when something is, and **2** on a usage error, so it
can gate a build.

For a report to read or share, write a file:

```bash
opensast scan . -f html -o opensast-report.html      # open in a browser; one self-contained file
opensast scan . -f markdown -o opensast-report.md    # for a pull request, an issue or a wiki
opensast scan . -f sarif -o opensast.sarif           # GitHub code scanning, VS Code SARIF viewer
opensast scan . -f json -o opensast.json             # for scripts and dashboards
opensast scan . -f json -o r.json -f html -o r.html  # several reports from one scan
```

`-f` and `-o` repeat: the n-th `-o` takes the n-th `-f`, and an `-o` without its own `-f` takes
the format from its extension (`.json`, `.html`, `.md`, `.sarif`; anything else is text), so
`-o r.json -o r.html` works too.

The HTML report has a summary by severity, and tabs: the findings, then (when present) the
coverage tier and AI-only leads, then OWASP categories, CWEs and files not analysed. Each list of
findings has a search box, a severity filter, **Expand all** and **Collapse all**, and two views:
**By file** and **By finding** (one group per rule, most severe first). When triage ran, an AI verdict
filter shows the triaged findings, the true positives, the false positives, needs human or the
findings not triaged, with counts; on the Semgrep tabs it filters by the gap-triage verdict. Every finding shows its code, data flow and fix. It needs no internet
connection and escapes all scanned code, so it is safe to open whatever the code contains.

### 6. Everyday use

```bash
opensast scan --help                  # every option, grouped, with examples
opensast scan . -e "tests/**" -e "vendor/**"     # skip folders
opensast scan . --min-severity medium            # hide low and info findings
opensast scan . --owasp A03 --cwe 89,79          # only injection, SQL injection and XSS
opensast scan . --local-sources                  # CLI tools and jobs: arguments, files, stdin are untrusted
opensast scan . --write-baseline baseline.json   # accept today's findings ...
opensast scan . --baseline baseline.json         # ... and report only new ones from now on
opensast secrets . --git                         # secrets anywhere in the git history
opensast engines                      # which engine analyses each language, and how to switch
opensast rules                        # every rule with the severity it has earned, its impact, CWE and OWASP category
opensast packs --language java        # the model packs (also python, csharp, php, javascript)
opensast owasp                        # rules and CWEs per OWASP Top 10 category
opensast routes .                     # HTTP routes and the guards that protect them
opensast actions .                    # what outsiders can start, the permission checks around it, what differs
opensast checklist                    # rules per OWASP WSTG test and API Top 10 2023 risk
opensast scan . --checklist API1      # only findings for one checklist item (or wstg, api2023)
opensast scan . --progress log --log-file scan.log   # live progress lines, full log with timings
```

**Watching a long scan.** In a terminal, OpenSAST draws a progress line on stderr showing the
current phase (reading files, each language's call summaries and taint analysis, secrets,
routes, AI triage), the item it is on, a bar and an estimated time left. The estimate is the
phase's average rate so far. `--progress` picks the style:
`auto` (the default) draws the bar only when stderr is a terminal, so pipes, CI and the
benchmarks see no change. `bar` always draws it. `log` writes timestamped lines plus a status
line every 10 s, which suits CI logs and redirected output. `off` turns it off. `--log-file FILE`
records every phase, files slower than 2 s, every skipped or failed file and a timing table
(slowest phase first) whatever `--progress` is set to. The report on stdout and the findings are
the same in every mode.

A false positive on one line can be silenced with a comment on that line or the one above:
`# sast-ignore` (or `// sast-ignore`), optionally with the rule id: `// sast-ignore SAST-SQLI-001`.
Options you always pass go in a `.opensast.toml` settings file
([Settings file and engines](#settings-file-and-engines)).

### 7. In CI

```bash
pip install .                                        # from your checkout of OpenSAST
opensast scan . -f sarif -o opensast.sarif --fail-on high
```

Give `opensast.sarif` to your platform's code-scanning view to see findings on pull requests
([CI/CD integration](#cicd-integration)). With a baseline, only new findings fail the build (`--baseline baseline.json`).

### 8. Optional: AI features on Amazon Bedrock

Two optional features use a language model. Both are off unless you turn them on:

- **AI helper** (`--ai-explain`, `--ai-summary`): explains each finding in plain language,
  suggests a concrete fix, and writes a summary for the top of the report. It sends only small
  snippets: each finding with about 17 lines of code around it, and for the summary the list
  of findings without code.
- **AI triage** (`--triage`): an agent reads the code around each finding with read-only tools and
  judges whether it is real, with quoted evidence. `--triage-code` and `--review-hunt` look for
  what the scanner missed. It reads more code, so it costs more. See [AI triage](#ai-triage-optional).

Neither ever sends hard-coded secrets, credential files or lines the secret detectors flag.

Setting up Bedrock, once:

1. **AWS credentials** on the machine that runs the scan. The usual AWS chain is used:
   `aws configure` (or `aws configure sso`), environment variables, or an instance/CI role.
   Check with `aws sts get-caller-identity`.
2. **Model access.** In the AWS console, open Amazon Bedrock in your Region (for example
   us-east-1), go to *Model access*, and enable the Anthropic Claude model you want. The default
   is the US inference profile `us.anthropic.claude-sonnet-5-5`.
3. **Permission.** Your user or role needs `bedrock:InvokeModel` on the model and the inference
   profile (policy in [AI triage](#ai-triage-optional)).
4. **Install boto3:** `pip install ".[bedrock]"`.
5. **Try it without sending anything**, then for real on a few findings:

```bash
opensast scan . --ai-explain --ai-summary --ai-dry-run          # prints exactly what would be sent
opensast scan . --ai-explain --ai-summary --ai-max-findings 3 -f html -o report.html
opensast scan . --ai-explain --ai-region us-west-2 --ai-aws-profile security --ai-cache .opensast-ai.json
```

The summary line on stderr reports model calls and tokens used. `--ai-cache` keeps answers
between runs, so unchanged findings cost nothing the second time. To use the Anthropic API
instead of Bedrock: set `ANTHROPIC_API_KEY` and add `--ai-provider anthropic`.

### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `opensast: command not found` / not recognised | The virtual environment is not active: `source .venv/bin/activate` or `.venv\Scripts\Activate.ps1`; or run `python -m opensast`. |
| `engines` says *grammar MISSING*, or a scan says *reinstall it* | A tree-sitter wheel did not install (an old pip, or an unusual platform): `python -m pip install --upgrade pip` then `pip install --force-reinstall .`. |
| PowerShell: *running scripts is disabled* | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again. |
| A test fails on Windows | Run `python -m unittest discover -s tests -v` and send the failing test's output; check that Git did not convert the sample files' line endings (`git config core.autocrlf false`, then check out again). |
| Very slow on a large repository | Exclude generated, vendored and test folders with `-e`; the Java benchmark (2,740 files) takes about a minute. |
| `--ai-*` / `--triage`: *needs boto3* | `pip install ".[bedrock]"`. |
| Bedrock: `AccessDeniedException` | Enable model access for the model in the Bedrock console, and grant `bedrock:InvokeModel`. |
| Bedrock: `ValidationException` about the model id | Claude models are called through an inference profile: use an id starting with `us.`, `eu.` or `global.` (`--ai-model`). |
| A finding is wrong | Silence it with `// sast-ignore RULE-ID`, add a sanitiser to a model pack (`--models`, see docs/MODELS.md), or open an issue with a small example. |

### Sharing OpenSAST

Share the source, never the working folder as it is: a working folder also holds a virtual
environment made for one machine (`.venv`), build leftovers (`*.egg-info`, `__pycache__`), and,
if benchmarks ran without `scripts\bench.ps1`, gigabytes of downloaded test code in
`bench/.cache`. `.gitignore` leaves all of those out, so let git decide what to include.

- **Push to GitHub and share the link.** This is the best option: the other person clones it
  and follows [Getting started](#getting-started). Check first with `git status --ignored` that
  `.venv`, `bench/.cache` and `bench/results` are listed as ignored and not as changes to commit.
- **Send a zip** of exactly what git would commit, uncommitted changes included:

  ```powershell
  git add -A
  git archive --format=zip --prefix=opensast/ -o ..\opensast-0.14.0.zip (git write-tree)
  ```

  On macOS and Linux write `$(git write-tree)` instead of `(git write-tree)`. The zip is about
  600 KB. Do not zip the folder with Explorer or `Compress-Archive`: those copy everything,
  including `.venv` and the benchmark cache.
- **Send only the scanner,** as a wheel: `pip wheel --no-deps -w dist .` writes
  `dist/opensast-0.14.0-py3-none-any.whl` (about 370 KB). The other person runs
  `pip install opensast-0.14.0-py3-none-any.whl`, which also fetches tree-sitter from PyPI.

**Where benchmark downloads go.** `scripts\bench.ps1` and `scripts\fetch-nist.ps1` keep them in
`%USERPROFILE%\opensast-bench`, outside the repository, so they are never committed or zipped.
`python -m bench.run` uses `$OPENSAST_BENCH_CACHE` if it is set, otherwise `bench/.cache` inside
the repository, which `.gitignore` and `.dockerignore` both exclude. Run results go to
`bench/results/` (also excluded); only `bench/baseline.json` holds scores that are meant to be
committed, and it changes only with `--write-baseline`.

Example finding. The SQL injection is three hops away from the request, in another file:

```
db_helpers.py
      7:12   MEDIUM   SAST-SQLI-001 sql-injection (CWE-89, OWASP A03, confidence high)
           impact critical, rule not proven: no judged findings yet
           HTTP request data (request.args) (app.py:31) flows into .execute(); the engine recognised no check or sanitiser on the way.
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
path traversal rule), to an OWASP Top 10 2021 category and to its OWASP Top 10:2025 category
(SSRF is now part of A01, outdated components of A03 Software Supply Chain Failures, and error
details sent to the client of the new A10 Mishandling of Exceptional Conditions). Reports show
both; `--owasp 2025:A05` filters by the 2025 list and `opensast owasp --year 2025` lists it.
`opensast rules` lists every rule. Each rule also names the OWASP WSTG tests and OWASP API Top 10
2023 risks it is evidence for (`WSTG-ATHZ-04`, `API1:2023`): `opensast checklist` prints which
rules cover each item, and `--checklist API1` (or `wstg`, `api2023`, a WSTG id) filters a report.
[docs/CHECKLIST_COVERAGE.md](docs/CHECKLIST_COVERAGE.md) maps the PT-Web (WSTG) and PT-API (API
Top 10 2023) pentest checklists onto the rules case by case, and says which cases only a runtime
test can decide.

| OWASP 2021 | Examples | Rules |
|---|---|---|
| A01 Broken Access Control | missing authentication on routes, a method left unguarded, IDOR, admin routes without a role check, access decided on the raw request path, path traversal, Zip Slip, open redirect, CSRF disabled or missing on cookie-session routes (coverage tier), OAuth state/PKCE off and wildcard redirect URIs, world-writable files, symlink following, temp files | 19 |
| A02 Cryptographic Failures | MD5/SHA-1, DES/RC4/ECB, weak PRNG or seeds, short keys, literal keys and IVs, literal JWT keys, JWT algorithm not pinned, RSA without OAEP, weak password hashing, timing-unsafe comparison, cleartext HTTP/FTP/telnet, SSH host keys not checked | 18 |
| A03 Injection | SQL (including HQL/JPQL), NoSQL, OS command, code/eval, template, expression language, JNDI, LDAP, XPath, XML built from input, XSS, CRLF/header, format string, file inclusion, reflection, library loading, mail and memcache injection, unanchored validation regexes | 25 |
| A04 Insecure Design | unrestricted upload, error details to the client, trust-boundary violations, hidden form fields, cleartext storage, sensitive JWT claims, secrets in query strings | 9 |
| A05 Security Misconfiguration | XXE and entity expansion, debug mode, bind 0.0.0.0, permissive CORS, cookies without Secure/HttpOnly, backup files, the project folder served as static files, clickjacking and security headers turned off, TRACE allowed, upload limits removed, containers running as root, exported Android components | 17 |
| A06 Vulnerable and Outdated Components | known-CVE dependencies, unpinned dependencies, unmaintained packages | 3 |
| A07 Identification and Authentication Failures | hard-coded and well-known default passwords and 79 secret detectors, TLS certificate and hostname checks off, JWT `none`/unverified, JWT audience/issuer unchecked, long token lifetimes, no rate limit on login and reset, reset links built from the Host header, predictable session ids, session fixation, kid/jku/x5u from a JWT header used as a path, in SQL or as the key URL, OAuth redirect URIs accepted by prefix, SAML signatures not required, IdP certificate unchecked, unsigned logout, long clock skew, SHA-1 signatures or fingerprints, XML signature wrapping in hand-rolled checks | 13 |
| A08 Software and Data Integrity Failures | unsafe deserialisation, `curl \| sh`, scripts without SRI, mass assignment, prototype pollution, unpinned CI actions, `pull_request_target` checking out PR code | 7 |
| A09 Security Logging and Monitoring Failures | log injection, secrets in logs, swallowed exceptions | 3 |
| A10 SSRF | outbound requests and socket destinations from user input | 2 |
| (no OWASP category) | ReDoS, resource exhaustion, uncontrolled allocation, and C/C++ memory safety: buffer overflows, out-of-bounds read/write, use after free, double free, integer overflow, divide by zero, NULL dereference, `sizeof` misuse, TOCTOU races | 16 |

### Routes and access control

OpenSAST lists every HTTP route it can find, with the guards that protect it, and checks access
control on that inventory:

```bash
opensast routes .                     # method, path, guards, file:line, framework and handler
opensast routes . --unguarded         # only routes with no guard that are not marked public
opensast routes . -f json -o routes.json   # also csv; an API inventory
opensast routes . --openapi openapi.yaml    # routes the spec does not document, operations no route serves
```

Frameworks: Flask, Flask-RESTful, FastAPI, Django and Django REST framework, aiohttp, Express (and
routers with the same API), NestJS, Next.js, Spring MVC, JAX-RS, Java servlets, ASP.NET Core
(controllers and minimal APIs), Laravel, Symfony, Slim, Rails and gin/echo/chi/gorilla mux.
A guard is anything that authenticates or authorises the caller: decorators (`@login_required`,
`@PreAuthorize`), middleware (`requireAuth`, `auth:sanctum`), attributes (`[Authorize]`),
dependencies (`Depends(get_current_user)`), filters (`before_action :authenticate_user!`), router
and group guards, and global policies (`anyRequest().authenticated()`, `FallbackPolicy`,
`LoginRequiredMiddleware`, `DEFAULT_PERMISSION_CLASSES`), less the routes they leave public
(`permitAll()`, `[AllowAnonymous]`, `skip_before_action`).

| Rule | Reports | Confidence |
|---|---|---|
| SAST-ACL-001 | a state-changing or account route with no authentication, in an app that authenticates other routes | medium (low for GET) |
| SAST-ACL-002 | a path guarded for one HTTP method but not another (`GET /items/:id` guarded, `DELETE` not) | medium |
| SAST-ACL-003 | IDOR: an id from the URL, or one the client sends in the body or query string for a record a user owns, loads that record with no owner, tenant or permission check | low |
| SAST-ACL-004 | an admin route that only checks that someone is logged in | low |
| SAST-ACL-005 | tenant isolation: a model the app's other routes filter by tenant, queried here with no tenant filter | low |
| SAST-RATE-001 | login, reset, OTP and token routes in a project with no rate limiter or lockout | medium |

An app with no authentication anywhere is not reported route by route (that is a design
decision, not a forgotten check), and each folder with its own manifest (`package.json`,
`requirements.txt`, `pom.xml`, ...) counts as a separate app. These are heuristics: a guard with
an unusual name, or an ownership check inside a service the handler calls, is not seen. Silence a
route with `// sast-ignore SAST-ACL-003` on its line, or turn the checks off with `--no-routes`.

### Which action lacks a check its neighbours have

`opensast actions .` lists what someone outside can start (routes, and methods that a framework calls, such as Jenkins
`do...` methods, GraphQL resolvers or WordPress hooks) with the checks around it: none, signed in, a permission, or a test
of the record itself. It groups neighbours (same file, class, path or kind of record) and prints the actions with a
weaker check than the rest, most striking first; `--all` prints the whole list.

These are questions, not findings: a missing check can be intended. The scan's results and exit code do not depend on it.
On published flaws of this kind that it was not tuned on, it showed 3 or 4 of 14, so an empty list proves nothing.

### JWT and OAuth

SAST-JWT-001 (no algorithm list, or HMAC and RSA mixed), SAST-JWT-002 (literal signing key or a
literal fallback such as `process.env.JWT_SECRET || "secret"`), SAST-JWT-003 (password, hash or a
whole user object in the payload), SAST-JWT-004 (lifetime over 30 days, no expiry, hours of clock
skew), SAST-JWT-005 (audience or issuer not checked), SAST-OAUTH-001 (state or PKCE off, implicit
flow) and SAST-OAUTH-002 (wildcard redirect URIs), for JavaScript, Python (PyJWT, python-jose,
Flask-JWT-Extended, SimpleJWT settings), Java (jjwt, java-jwt, Spring), C# (ASP.NET Core
JwtBearer, OpenID Connect), PHP (firebase/php-jwt), Go (golang-jwt) and Ruby (ruby-jwt).

## Languages

| Language | Files | Engine | Data flow |
|---|---|---|---|
| **Python** | `.py` | real AST (`ast`) lowered to an IL with a control-flow graph; call graph with local types | flow- and field-sensitive, summaries across files, constant propagation, checks in `if` conditions, per-key containers |
| **JavaScript / TypeScript** | `.js .jsx .mjs .cjs .ts .tsx .mts .cts` | tree-sitter parse lowered to the same IL; modules (`require`, `import`), TypeScript annotations, classes, callbacks lowered in place | as Java above, plus module-typed calls, project modules across files, constructor functions, NoSQL query objects |
| **Java** | `.java` | tree-sitter parse lowered to the same IL; types from declarations, imports, `new`, casts and the packs | the Python v2 solver: flow-sensitive, constants, branch pruning, per-index lists and per-key maps; type-aware models; summaries across files, through interfaces and overloads |
| **Kotlin** | `.kt .kts` | tree-sitter parse lowered to the Java structures; the Java packs apply (Kotlin calls the same libraries); properties as Java getters (`req.queryString` is `getQueryString()`), top-level functions by package, `Foo(x)` as `new Foo(x)`, string templates, trailing lambdas | as Java above |
| **C#** | `.cs` | tree-sitter parse lowered to the same IL; namespaces, `using`, properties, ASP.NET entry points | as Java above, plus properties as sources and sinks and block-scoped locals |
| **PHP** | `.php .phtml .inc ...` | tree-sitter parse lowered to the same IL; superglobals, functions, classes, includes as sinks | as Java above, plus PHP's checks (`in_array`, `preg_match`, `filter_var`, `is_numeric`), `sprintf` conversions and quoting context |
| **Go** | `.go` | tree-sitter parse lowered to the same IL; packages by directory, struct methods and embedding, several results, inline handlers (`func(w, r) {...}`) | as Java above, across packages; net/http, gin, echo, fiber, chi, gorilla/mux, httprouter, database/sql, sqlx, GORM, pgx |
| **Ruby** | `.rb .rake` | tree-sitter parse lowered to the same IL; classes and modules by constant path (reopened classes joined), `include`d modules, implicit returns, blocks, `yield`, heredocs, backtick commands | as Java above, across files; Rails and Sinatra (`params`, `request.*`, `cookies`), ActiveRecord string queries (a hash or a `"... ?"` array is bound), `redirect_to`, `send_file`, `constantize`, `html_safe`, `Marshal`/`YAML`, Open3 |
| **C / C++** | `.c .h .cpp .cc .hpp ...` | tree-sitter parse lowered to the same IL; object-like macros expanded, the non-Windows branch of `#ifdef _WIN32`, global and `static` functions, C++ classes and namespaces | as Java above, plus out-parameter sources (`recv`, `fgets`, `read`, `scanf`), copies (`strcpy`, `sprintf`), project functions that fill a caller's buffer, virtual calls, divisors and sizes with bounds and non-zero checks |
| Config | Dockerfile, GitHub/GitLab CI, Kubernetes/Compose YAML, HTML, `web.config`, Spring properties, `php.ini`, `AndroidManifest.xml` | per-format checks | n/a |
| Dependencies | `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `go.mod`, `pom.xml`, `build.gradle`, `Gemfile.lock`, `composer.json/.lock`, `Cargo.toml/.lock`, `packages.config`, `*.csproj` | built-in advisory list, optional OSV.dev lookup | n/a |
| Any text file (`.env`, YAML, JSON, Terraform, shell, ...) | | secrets | n/a |

**Pages with code in them:** the scripts of Vue and Svelte files go through the JavaScript engine, the Java in JSP pages through
the Java engine. Values the markup writes unescaped count as output: `v-html`, `{@html ...}`, `<%= ... %>` and
`${param.name}` outside a tag that escapes it. Not followed: Vue's options API (`data()` and `this.note`), props handed to another
component, and in JSP beans, attributes set by a servlet and values stored with `<c:set>`.

**Tools of MCP servers** (`server.tool`, `registerTool`, `@mcp.tool()`) are entry points: their arguments count when they reach a
command, code or a query. A file path a tool is meant to open does not count.

**Not analysed:** Rust, VB.NET, VBScript and classic ASP, ASP.NET Web Forms, Razor, Scala, Groovy and ERB. Such files are still
checked for secrets, and a scan ends with a warning that names each language it did not analyse, so an empty report
is not mistaken for a clean one. Large files written by a generator (parser tables, protocol code, webpack bundles) are skipped
like minified ones, and named in the same way; `--include-minified` analyses them.

Simple pattern rules (weak ciphers, cookie flags, disabled certificate checks) run beside the engine of
every supported language.

Modelled frameworks: Flask, Django, FastAPI, Express/Koa, Node's http, the browser DOM, jQuery, React, Angular, Spring (`@RequestParam` etc.),
servlets, ASP.NET (`[FromQuery]` etc.), Laravel, Rails, net/http, gin/echo/mux.

## Dependency checks

Manifests and lock files are parsed and matched against a built-in list of well-known
advisories (log4shell, Spring4Shell, lodash, pyyaml, ...), so this works offline. For a full
lookup, `opensast scan . --osv` sends each pinned package name and version, and nothing else,
to the [OSV.dev](https://osv.dev) batch API. It is off by default.

When a manifest gives a version *range* and a lock file sits beside it or above it (inside the scanned folder), the
locked version decides, and nothing asks you to pin it. Packages used only for development are MEDIUM, unless the
flaw runs code.

## HIGH is earned

A rule reports HIGH or CRITICAL only when it has proved itself on projects it was never tuned on: 10 or more of its
findings judged by reading the code, 80% or more of them real, and a real one in 3 or more projects. The counts are in
[opensast/rule_record.toml](opensast/rule_record.toml), the measurements in [docs/PRECISION.md](docs/PRECISION.md).
Every other rule is rated MEDIUM at most. Today SAST-INTEG-001 (an installer piped to a shell) is the only one that qualifies.

- **`impact`** is what the finding would be rated if its rule had earned it. It is in every report (`impact critical, rule
  not proven: 0 of 4 judged findings real`), and findings of one severity are sorted by it. AI triage picks by impact.
- **`--fail-on` and `--min-severity` look at the severity.** `--fail-on high`, the default, stays quiet about SQL
  injection until that rule is proven; `--fail-on medium` fails on it, and on much that is wrong.
- **Not capped:** a credential its provider accepted (`--verify`), and a secret detector you wrote yourself.
- **A check the engine cannot read** makes a finding MEDIUM even from a proven rule, and the message names it: "On the
  way name_ok() (line 3) tests it; the engine could not tell what that test allows." Checks are recognised by their name.
- After judging a new set: `python -m bench.rule_record 1=holdout 2=holdout2 3=holdout3 3=holdout3web 4=...`. A rule whose
  checks were rewritten starts over with `counts_from = N`.

## Severity depends on where the code is

- Tests, fixtures and development settings: LOW. `examples/`, `samples/` and `demos/`: MEDIUM at most.
- A provider's token or a private key is rated the same everywhere, because it works wherever it is written.
- The message says why a finding was rated down (`Rated LOW: ...`).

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
  -f, --format {text,html,markdown,json,sarif}   output format (default text)
  -o, --output FILE                write the report to FILE
  --fail-on SEVERITY|never         exit 1 if a finding at/above SEVERITY remains (default high)
  --min-severity / --min-confidence  hide lower findings
  -e, --exclude GLOB               skip paths (repeatable); node_modules, venv, build... are skipped by default
  --rule ID / --disable ID         run only / skip specific rules
  --owasp A01,A03                  only findings in these OWASP Top 10 categories
  --cwe 89,79                      only findings mapped to these CWEs
  --checklist API1,WSTG-ATHZ-04    only findings for these checklist items (or wstg, api2023)
  --no-routes                      skip the route inventory and the SAST-ACL-*/SAST-RATE-001 checks
  --profile {default,coverage}     coverage: add a broader, low-confidence pass for triage (see below)
  --osv                            also look up dependencies on OSV.dev (network)
  --local-sources                  treat argv, stdin and input() as untrusted (always on for C/C++)
  --models PATH                    extra model pack(s), Python or Java: a .toml file or a folder (docs/MODELS.md)
  --no-builtin-models              load only the packs given with --models
  --engine python=v1               use the 0.4 Python engine (fallback for one release; v2 is the default)
  --config FILE                    settings file (default: ./.opensast.toml); the command line overrides it
  --compare                        with --engine: run both engines, print only the findings that differ
  --baseline FILE                  ignore findings present in an earlier JSON report
  --write-baseline FILE            record current findings as the baseline
  --show-suppressed                include findings silenced inline
  --no-secrets, --no-trace, --color {auto,always,never}
  --progress {auto,bar,log,off}    live progress and time left on stderr (auto: bar only in a terminal)
  --log-file FILE                  write a timestamped log of every phase, slow or failed files and timings
  --activity-log FILE              JSON Lines audit of the scan and the AI agent: phases, file errors, every
                                   model call (tokens, cost, time), every tool call, each verdict (no code)

opensast triage stats REPORT.json [--activity LOG]          what triage did, and AI/human agreement
opensast triage review REPORT.json FINDING_ID true_positive|false_positive [--note TEXT]

opensast rules [--owasp CODES] [--cwe IDS] [--checklist IDS]
opensast routes [PATH] [-f text|json|csv] [--unguarded] [--openapi SPEC]   HTTP routes and their guards
opensast actions [PATH] [-f text|markdown|json] [--all] [--max N]   actions, their permission checks and what differs
opensast checklist [--family wstg|api2023] [-f text|json|markdown] [--all]   rules per checklist item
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

### Settings file and engines

Options you always pass can live in `.opensast.toml` in the directory you run from (or any
file given with `--config`). Keys are the long option names, per command; anything on the
command line wins:

```toml
[scan]
exclude = ["tests/**", "vendor/**"]
min-severity = "medium"
fail-on = "high"
local-sources = false
engine = ["python=v2"]
models = ["opensast-packs/"]

[secrets]
min-confidence = "high"
```

`opensast scan --help` groups every option (report, which findings, which files, CI,
analysis, rules, secrets) and ends with examples. `opensast engines` lists the engine each
language uses, the alternatives and whether tree-sitter's grammars are installed:

```
language    engines (default first)  files                                status
python      v2, v1                   .py                                  built in (ast)
java        treesitter               .java                                tree-sitter grammar installed
csharp      treesitter               .cs                                  tree-sitter grammar installed
php         treesitter               .php .php3 .php4 .php5 .php7 .phtml ... tree-sitter grammar installed
javascript  treesitter               .js .jsx .mjs .cjs .ts .tsx ...      tree-sitter grammar installed
go          treesitter               .go                                  tree-sitter grammar installed
c           treesitter               .c .h .cc .cpp .cxx .hpp ...         tree-sitter grammar installed
ruby        treesitter               .rb .rake                            tree-sitter grammar installed
kotlin      treesitter               .kt .kts                             tree-sitter grammar installed

not analysed (secrets are still checked): ASP.NET Web Forms, classic ASP, ERB, Groovy, JSP, Razor, Rust, Scala, Svelte, VB.NET, VBScript, Vue

switch with --engine LANG=ENGINE, e.g. opensast scan . --engine python=v1
or in .opensast.toml:  [scan]  engine = ["python=v1"]
pattern rules (weak crypto, cookie flags, ...) run beside every engine
```


## AI helper (optional)

`--ai-explain` and `--ai-summary` add plain-language help to any report, using a model on Amazon
Bedrock (the default) or the Anthropic API. They are off unless you pass them.

- `--ai-explain`: for each finding, most severe first (up to `--ai-max-findings`, 15), one model
  call returns what the problem is in this code, how an attacker would use it, a concrete fix
  in the code's own language, and how sure it is from the snippet. The model has no tools; it
  sees only what is sent.
- `--ai-summary`: one call that writes a short summary for the top of the report: the overall
  picture, what to fix first and why, and what looks like noise.

What is sent: for each explained finding, the rule, the message, the data-flow steps, the
flagged line with `--ai-context-lines` (8) lines either side and one line either side of each
data-flow step. For the summary, the counts and the findings list (rule, file:line, message),
no code. Paths are relative to the scanned folder. Never sent: findings of hard-coded secrets,
lines the secret detectors flag (replaced by a marker), private-key blocks and credential
files. `--ai-dry-run` prints every request instead of sending it.

```bash
opensast scan . --ai-explain --ai-summary --ai-dry-run                 # see what would be sent
opensast scan . --ai-explain --ai-summary -f html -o report.html       # explanations in the report
opensast scan . --ai-explain --ai-cache .opensast-ai.json --ai-max-tokens 200000
opensast scan . --ai-summary --ai-provider anthropic                   # ANTHROPIC_API_KEY
```

The explanations and the summary appear in every report format: under each finding in text,
HTML and Markdown, as `ai` on each finding and `ai_summary` in JSON, and in the SARIF
properties. `--ai-model`, `--ai-region` and `--ai-aws-profile` pick the model and AWS account.
`--ai-max-tokens` (400,000) caps the run, and
`--ai-cache FILE` reuses answers while the finding, its snippet and the model are unchanged.
AI text is advice: the summary says so, and it never changes a finding, its severity or the
exit code.

## AI triage (optional)

`--triage` gives each finding to a bounded agent. It checks the engine's trace against the code
and adds a verdict: **true positive**, **false positive** or **needs human review**. Each verdict
comes with cited evidence (file, line and an exact quote), answers to a per-CWE checklist and a
fix. One model does it in one pass: Claude Sonnet, or the one named with `--triage-model`.
`--triage-escalate unsure,high` makes it two passes: Claude Haiku answers first, and Sonnet takes
over when Haiku is unsure or the finding is high or critical. `--triage-escalate unsure` is the
cheapest: by our estimate about a third of the price of one Sonnet pass.
`--triage-code` also looks where the engine was silent:

- calls the packs do not model that tainted data reaches;
- libraries the packs do not cover;
- routes that read request parameters but have no finding;
- auth hotspots: guards that differ from the sibling routes, record lookups by a request id with
  no owner check, and state-changing routes with no CSRF protection.

```bash
pip install "opensast[bedrock]"                          # boto3
opensast scan . --triage --ai-dry-run                    # payloads, model check and a cost estimate
opensast scan . --triage -f html -o report.html
opensast scan . --triage --triage-code --triage-budget-usd 5
opensast scan . --triage-code --triage-diff origin/main  # PR mode: changed files only
opensast scan --triage-only report.json -f html -o triaged.html   # re-triage a JSON report
opensast packs proposals                                 # what code triage proposed
opensast packs approve proj.helpers.run_query            # into .opensast/packs/local.toml
```

**Hunt.** `--review-hunt` runs after triage, on the same budget: the agent reads the files with the
most findings (`--review-hunt-files`, 8) and reports what the scanner missed, as `SAST-AI-001`
findings at medium confidence at most. They are leads to check and never count for `--fail-on`.
`--review` used to be a second, separate agent; it is now another name for `--triage`, and its old
`--review-*` settings stop the scan with the name of the setting that replaced them.

**What the AI never does.** It never removes a finding, changes a severity or changes the exit
code: `--fail-on` counts exactly what it counts without `--triage`. `--triage-show` only filters
what the report displays. A false positive whose only evidence is a comment or a string becomes
needs human, which also defeats instructions planted in the code. So does a quote that is not in
what the model was shown, and so does low confidence.

**Coverage profile.** `--profile coverage --triage` runs the default scan, then a broader pass:
argv, stdin and environment variables as sources, CodeQL's extra sources, the packs in
`opensast/packs/coverage/`, and rules kept out of the default scan because they are noisy on their
own (SAST-CSRF-002, a state-changing route in a cookie-session app with no CSRF defence). What only
the broader pass finds is low confidence, tagged `tier: coverage` in JSON and SARIF, and listed in
its own report section until triage confirms it. Coverage-tier findings never count for
`--fail-on`, so the exit code is the one the default profile gives. A rule moves to the default
tier only after it holds post-triage precision of 0.80 or more on the benchmark apps
(docs/COVERAGE_PLAN.md).

Code triage never adds a rule by itself. Proposed sources and sinks go to
`.opensast/packs/proposed.toml`, and the engine re-runs with them on the files they touch. A
proposal counts as confirmed only when that re-run produces a finding with a full trace. Such
findings are labelled "found via proposed rule" and do not count for `--fail-on` until a human
runs `opensast packs approve`. Sanitiser proposals are never applied. Approving one first lists
the findings it would hide and needs `--yes`. Everything else is an **AI-only lead**: a separate
report section, always needs human, never counted. The shipped packs are never written to.

**What is sent.** The engine's trace with the code at each hop, a short repository summary
(languages, frameworks, routes and guards) and what the agent reads through read-only tools
(`read_file`, `callers`, `callees`, `inspect_symbol`, `route_guards`, `find_sanitiser`), all jailed
to the scanned folder. `callers`, `callees` and `inspect_symbol` answer from the engine's own call
graph and function summaries (Java, C#, PHP, JavaScript/TypeScript, Go, C and Python); for other
languages they search by name and say so. `find_sanitiser` first lists what the engine applied:
the sanitisers on the finding's own path and the sink kinds they are safe for, and nearby flows a
sanitiser stopped. A false positive whose only evidence is a sanitiser the engine applied on that
path for another sink kind (HTML-escaping before SQL) becomes needs human (`contradicts_engine`).
`--save-facts` with `-f json -o REPORT.json` writes these facts to `REPORT.json.facts.json`, so a
later `--triage-only REPORT.json` has them too; facts of files changed since the scan are dropped.
Never sent: the whole repository, secret findings, credential files, lines the secret detectors
flag, and paths in `send_paths_exclude`.

**Checks on every verdict.** A verdict becomes needs human when:
- a quote is not in what the model was shown (`unverified_evidence`), or is not at the cited line
  (`misplaced_evidence`);
- a false positive rests on comments or strings (`comment_only_evidence`), or on a wrong-context
  sanitiser (`contradicts_engine`);
- a deciding checklist question is left unknown (`critical_unknown`);
- a false positive names another outside value in the same call that was not shown to be safe (`other_input_open`);
- confidence is below 0.7.

With two passes, the strong model is shown the first verdict and told to challenge it; both answers
are kept (`first_pass`), and a reversal below 0.85 confidence becomes `model_disagreement`.
Budget and provider stops are marked `status: not_investigated`.

**Audit and feedback.**
- `--activity-log FILE` writes one JSON line per event: every model call, every tool the agent ran
  (with its input), and each verdict, without code or prompts.
- `opensast triage review REPORT.json f-xxxxxx false_positive` records a human decision.
- `opensast triage stats REPORT.json` reports verdicts, downgrades, tool use, cost and how often
  the AI agreed with those decisions.

**Bedrock setup.** Credentials come only from boto3's default chain (`AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and `AWS_DEFAULT_REGION`, or `aws configure`, SSO or a role). OpenSAST
never reads, logs or stores them, and refuses them in `.opensast.toml`. Enable model access in the
Bedrock console (for Haiku too if you use two passes), and grant:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
  "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
  "Resource": ["arn:aws:bedrock:*::foundation-model/anthropic.claude-haiku-*",
               "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-*",
               "arn:aws:bedrock:*:ACCOUNT_ID:inference-profile/*.anthropic.claude-haiku-*",
               "arn:aws:bedrock:*:ACCOUNT_ID:inference-profile/*.anthropic.claude-sonnet-*"]}]}
```

An access or model-id problem prints one line with the fix, never a stack trace. `--ai-dry-run`
checks that the model ids exist in the Region (this needs `bedrock:GetInferenceProfile`, which
is optional). `--ai-provider anthropic` uses `ANTHROPIC_API_KEY` instead.

**Cost.** Prompt caching covers the system prompt, the checklists, the repository summary and the
conversation so far, so a second call about a finding pays the cached price for what the first one sent.
Verdicts are cached in `.opensast/triage-cache.sqlite`, so a re-run on unchanged code makes no
model calls. `--triage-budget-usd` (10) stops calling models at that metered cost, and
`--triage-max-findings` (200) caps the finding groups, and `--triage-min-severity` (or
`min_severity` in `[triage]`; default MEDIUM, so critical, high and medium) sends only findings at
or above a severity; the rest stay in the report without a verdict and the summary counts them.
`--triage-min-severity INFO` sends everything. Findings with the same rule, file and
code are triaged once. `--ai-dry-run` prints an estimate. The summary line reports calls, tokens,
cache-read and cache-write tokens and the metered cost (list prices; Bedrock's can differ, so set
`[triage.prices]` to yours).

```toml
[triage]
enabled = false
region = "us-east-1"
model = "us.anthropic.claude-sonnet-5-5"
# escalate = ["unsure", "high"]     # two passes: model_fast (Haiku) first, model_strong (Sonnet) takes over
min_confidence = 0.7
max_tool_calls = 5
max_findings = 200
min_severity = "MEDIUM"       # the default; "HIGH": only high and critical; "INFO": everything
gap_min_severity = "ERROR"    # compare --triage-gaps: Semgrep severities sent (INFO, WARNING, ERROR)
budget_usd = 10
send_paths_exclude = ["**/secrets/**", "**/*.pem", ".env*"]

[triage.code]
enabled = false
max_candidates = 500
auto_rerun = true
noise_cap = 100                     # a proposed sink with more new findings is held as noisy
```

Reports: text, Markdown and HTML show the verdict, reason, evidence and fix under each finding,
then the AI-only leads. JSON has `triage` on each finding plus `triage` and `triage_leads` at the
top. SARIF puts the annotation in `properties.opensast.triage` and never in `suppressions`,
which upload actions may dismiss automatically.

## Use from a coding agent (MCP)

`opensast mcp [FOLDER]` is a Model Context Protocol server for Claude Code, Codex, Cursor, Gemini CLI, VS Code and other clients. The agent
scans, reads findings with their data flow and records verdicts; OpenSAST calls no model itself. `opensast scan --agent-verdicts` shows those
verdicts in any report. Setup, tools and limits: [docs/MCP.md](docs/MCP.md).

## Comparing with Semgrep

`opensast compare` reads an OpenSAST report (JSON or HTML) and Semgrep's output (`--json` or `--sarif`) and
lists the difference: the Semgrep findings OpenSAST did not report, and the OpenSAST findings that
AI triage, or a human with `opensast triage review`, confirmed as true positives and Semgrep did
not report. It also counts the findings both tools reported, the both-reported findings triage
judged false positive, and the OpenSAST-only findings by verdict.

```bash
opensast scan app -f json -o report.json --save-facts --fail-on NEVER
opensast scan app --triage --triage-only report.json -f json -o triaged.json
semgrep scan --config p/default --json -o semgrep.json app
opensast compare triaged.json --semgrep semgrep.json              # text; -f markdown or -f json
opensast compare triaged.json --semgrep semgrep.json -f markdown -o delta.md
opensast compare triaged.html --semgrep semgrep.json              # an HTML report works as well
```

Besides printing the comparison, `compare` writes two files beside the report (`--no-files` writes
neither):

- `REPORT.semgrep.html`, the HTML report with Semgrep tabs: **OpenSAST findings** (each marked
  "also Semgrep" or "not in Semgrep"), **Semgrep findings** (all of them, with the OpenSAST
  findings each matched), **Semgrep found, OpenSAST did not** (counts, the missed findings with the
  code at each line and the agent's verdict when gap triage ran) and, when triage confirmed any,
  **OpenSAST found, Semgrep did not**. Each has the By file and By finding views. The page is
  rendered from the report's data, so a later comparison replaces the tabs (`--html-out FILE`; an
  HTML report's own path updates it in place).
- `delta.md`, the delta as Markdown for engine work (`--delta-md FILE`).

HTML reports embed their findings as JSON for this; an older page is read back from its markup,
which gives each finding's file, line, rule, CWE and AI verdict but not its data flow. Both
reports may be UTF-8, UTF-8 with a BOM or UTF-16 (what PowerShell's `>` writes), and lines a tool
printed before the JSON are skipped; an empty file or a text report is refused with the command
that writes the right one.

Two findings match when they are in the same file, within `--tolerance` lines (2; OpenSAST's trace
lines count, as Semgrep may report the source), and their CWEs are compatible (equal or in one
family, such as 89 and 564). A finding with no CWE matches on location alone; `--any-cwe` ignores
CWEs. Semgrep's paths may be absolute or relative to another folder. `--semgrep-min-severity
WARNING` leaves out Semgrep's INFO findings. A human's decision in
`.opensast/triage-feedback.jsonl` wins over the AI's verdict. "Semgrep only" is what OpenSAST
missed or Semgrep's noise: read it before counting it as a miss.

**Gap triage** (`--triage-gaps`) has the AI triage agent check those Semgrep-only findings against
the code; `delta.md` is then the engine's work list instead of the plain delta, and the HTML
section shows each verdict. `--triage-delta` triages both sides: gap triage for the Semgrep-only
findings, and AI triage of the OpenSAST-only findings that have no verdict yet (from the AI or a
human), so a report scanned without `--triage` still gets its confirmed true positives that
Semgrep missed. One `--triage-budget-usd` covers both:

```bash
opensast compare triaged.json --semgrep semgrep.json --triage-gaps --ai-dry-run      # what would be sent
opensast compare triaged.json --semgrep semgrep.json --triage-gaps --gap-max 50 --triage-budget-usd 5
opensast compare report.html --semgrep semgrep.json --triage-delta --triage-budget-usd 10   # both sides
```

- Only Semgrep **ERROR** findings are sent by default (`--gap-min-severity WARNING` or `INFO` for
  more; `gap_min_severity` in `[triage]`), and with `--triage-delta` only OpenSAST-only findings of
  MEDIUM and above (`--triage-min-severity`). The rest are counted as not sent.
- Each finding gets a verdict: true positive (OpenSAST missed it), false positive (Semgrep noise) or
  needs human, with quoted evidence checked as in `--triage` (a quote not in what the model was
  shown, or not at its line, makes it needs human). `--triage-escalate` works here too.
- A true positive says why the engine missed it: missing source, missing sink, wrong sanitiser,
  flow lost, missing rule, unsupported language or framework, or other; with the source and sink.
- The engine checks the agent where it can: for a missed sink, the files are re-scanned, and if a
  tainted call matches the sink the agent named, a pack entry is proposed in
  `.opensast/packs/proposed.toml` and the engine re-runs with it. Only a new finding with a full
  trace at the Semgrep line marks it **engine-confirmed**. Approving it stays a human step
  (`opensast packs approve`).
- The work list groups the true positives by kind of engine work, each with the evidence, the
  proposed entry and to-do items (probes, a test, the benchmark gate), then the items that need a
  human and Semgrep's false positives. `-f json` adds every review under `gap_triage`.

It uses the `[triage]` settings and the triage cache, so a re-run on unchanged code costs nothing.

## CI/CD integration

OpenSAST is a command that reads files, writes reports and sets an exit code, so it runs on any
CI/CD system that can start Python 3.9+ or a container. It needs no plugin, server, account or
token, and no network once it is installed.

```sh
pip install ./opensast                   # your checkout or wheel; every language's engine comes with it
opensast scan . -f sarif -o opensast.sarif -f json -o opensast.json -f html -o opensast.html \
    --baseline .opensast-baseline.json --fail-on high
```

| The pipeline needs | OpenSAST gives |
|---|---|
| Pass or fail | exit code `0`: nothing at or above `--fail-on`; `1`: at least one such finding; `2`: the scan could not run |
| Results in the platform's UI | `-f sarif`: SARIF 2.1.0, with the data flow and stable fingerprints |
| A page to keep as a build artifact | `-f html`, or `-f markdown` for a merge-request comment |
| Data for a script or dashboard | `-f json` |
| Readable logs | `--progress log`, `--log-file FILE` |

Reports are written before the exit code is set. Keep them when the step fails (most systems have
an "always" or "even on failure" setting), because that is when they are needed.

**Rolling it out.**
1. Report only: `--fail-on never`. Read the findings, suppress or fix them. **Stay here for now:** on projects
   it had never seen, 21 of 355 findings of high impact were worth acting on ([docs/PRECISION.md](docs/PRECISION.md)), and most
   published flaws are missed ([docs/RECALL.md](docs/RECALL.md)).
2. Accept today's backlog: `opensast scan . --write-baseline .opensast-baseline.json`, and commit
   the file.
3. Gate on new findings: `--baseline .opensast-baseline.json --fail-on high`. That fails on [proven rules](#high-is-earned)
   and credentials confirmed live, and on nothing else.

**In a container.** The image has every engine: `docker build -t opensast .`, then
`docker run --rm -v "$PWD:/src" opensast scan /src -f sarif -o /src/opensast.sarif`. It runs as an
unprivileged user (uid 10001), which must be able to write to the mounted folder.

**Secrets in new commits.** `opensast secrets . --git --since-commit BASE_SHA` checks what a branch
adds; it needs the history, so turn off shallow cloning for that step.

**Before the pipeline.** `.pre-commit-hooks.yaml` provides hooks for the pre-commit framework.
`.github/workflows/` is this repository's own pipeline, not something OpenSAST depends on.

## Docker

The Dockerfile packages OpenSAST as a container image, so it can run where nobody wants to
install Python: a CI runner, a build server, or a colleague's laptop that has Docker. It does not
make a normal install any smaller or simpler. OpenSAST's only dependencies are the tree-sitter
wheels (about 2 MB), and `pip install .` is already the lightest way to run it; the image is
about 190 MB because it carries Python itself. What the image does give you:

- **No Python on the host.** Docker is the only requirement, and the Python version is fixed.
- **Isolation.** The scanner runs as a non-root user and sees the code through a read-only
  mount, which suits scanning code you do not trust.
- **Only the scanner.** The image is built from a wheel, so tests, samples and benchmarks are
  not in it; `--target bench` builds a second image with the benchmark harness and Semgrep.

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
Benchmark Java and Python (official answer keys) and DVWA, DSVW, DVPWA, PyGoat, OWASP Juice
Shop, DVNA, OWASP NodeGoat, OWASP RailsGoat and GoVWA (hand labels in `bench/labels/`); and,
when named, NIST's suites (Juliet C#, Java and C/C++ 1.3, the C# and PHP vulnerability test
suites, the 2022 PHP XSS/SQLi suite), from GitHub mirrors or as NIST's complete zips.
`python -m bench.run --list` shows every target; [docs/LOCAL_RUN.md](docs/LOCAL_RUN.md) runs the
full set on your machine. Scores are recall and precision per category; `bench/baseline.json` holds
the accepted scores.

```bash
python -m bench.run                    # fetch targets into bench/.cache, scan, score
python -m bench.run --gate             # exit 1 if any category's recall or precision drops
python -m bench.run --gate --opensast-args "--engine python=v1" --baseline bench/baseline.python-v1.json \
    --only BenchmarkPython,DSVW,DVPWA,PyGoat   # the fallback engine keeps its own baseline
python -m bench.run --gate --only SARD-CSharp,SARD-PHP   # NIST's C# and PHP suites (large: named only)
python -m bench.run --gate --only Juliet-CSharp,SARD-PHP-2022   # NIST Juliet C# 1.3 and the 2022 PHP XSS/SQLi suite
python -m bench.run --only Juliet-Java,Juliet-C                  # NIST Juliet Java and C/C++ 1.3 (scored CWEs)
python -m bench.run --only NIST-PHP-2022-full                    # NIST's full zip (downloads about 1 GB unpacked)
python -m bench.run --only NIST-PHP-2022-full --suite NIST-PHP-2022-full=dl/php.zip   # a zip you downloaded
python -m bench.run --write-baseline   # accept new scores (commit the file with the change)

docker build --target bench -t opensast-bench .
docker run --rm -v opensast-bench-cache:/cache opensast-bench --gate
```

### The Python engine

Since 0.5 Python is analysed by engine v2. `--engine python=v1` runs the 0.4 tree walker
instead; it stays for one release as a fallback and is then removed.

**LLM applications.** What a language model returns is untrusted: it follows instructions
injected into its input (OWASP LLM01), so sending it to `eval`, a shell, SQL or an HTML response
is OWASP LLM05 Improper Output Handling. The results of OpenAI, Anthropic, Bedrock, Google,
Mistral, Ollama and LiteLLM calls are sources (`opensast/packs/python/llm.toml`) whatever the
prompt was built from: `subprocess.run(r.choices[0].message.content, shell=True)` is reported
as command injection from "LLM output". HTTP clients are typed too, so `s = requests.Session();
s.get(url)` and `async with httpx.AsyncClient() as c: await c.get(url)` are SSRF sinks.

1. **IL and control-flow graph.** Each function is lowered to flat three-address
   instructions in basic blocks (`opensast/ir`), and taint is solved over the graph with a
   worklist until nothing changes (`python_taint_v2.py`).
2. **Call graph.** Every call is mapped to the project function it runs, including methods
   on objects whose class is known, constructors, inherited methods, `super()` and objects
   returned by factories. Summaries are computed callees-first, so a chain of helpers of any
   depth is followed (`python_callgraph.py`).
3. **Constants and checks.** Constants are propagated during the same pass, and a branch on
   a known constant only follows the side that can run. Past `if "../" in name: return`, or
   a `startswith(base)` check on a `resolve()`d path, the value is safe for file paths.

```bash
opensast il app.py --function view            # print the IL and control-flow graph
opensast scan . --engine python=v1 --compare  # findings only one engine reports; exit 1 if any
```

What v2 finds that v1 does not:

- **Sources inside helpers.** `def param(n): return request.args.get(n)` makes
  `os.system(param("cmd"))` a finding, with the trace starting in the helper.
- **Methods on objects.** `w = Wrapper(request); w.form("q")` resolves to `Wrapper.form`,
  also through base classes, fields such as `self.repo = Repo(...)`, and factories.
- **Values stored on `self`**, per field: `Repo(conn, table).all()` is reported at the query
  that reads `self.table`, and `.count()`, which does not read it, stays quiet.
- **Data put into containers** with `append()`, `extend()` or `configparser.set()`.

What v2 no longer reports:

- code that cannot run: after `return`/`raise`/`break`/`continue`, or behind a condition
  that is constant (`if 7 * 42 - num > 200`, `match "ABC"[1]: case 'A'`);
- a value read from a container slot that holds a constant (`d["safe"]`, `lst[0]` after
  `lst.pop(0)`), while `d["user"]` stays tainted;
- a value that passed a check: `".." not in`, a host allow-list on `urlparse(u).netloc`,
  `x in ("a", "b")`, `x == "literal"`, `x.isalnum()`; and for XPath only, a quote that was
  removed or escaped;
- a local `req` that holds an outbound `requests` response, or a `req` in a module that
  imports no web framework (gap-analysis probe 6.1).

### Model packs

What counts as a source, sink, sanitiser or propagator is not in the engine: it is in TOML
model packs, one per library or framework (`opensast/packs/python/`). `--models DIR` adds
your own, for a framework OpenSAST does not know or for your project's helpers, and
`opensast packs` lists what is loaded. [docs/MODELS.md](docs/MODELS.md) has the format.

The packs model, beyond the 0.4 tables:

- **Flask views return HTML.** A string returned from a Flask or Quart view is the response
  body, also when it is built up first (`out += ...; return out`) or returned as
  `(body, status)`. Dicts and lists (sent as JSON), response objects (`make_response`,
  `send_from_directory`, ...) and the output of commands, queries or fetches are not.
- **Session stores** (CWE-501): request data written to `flask.session[...]` or
  `request.session[...]`, as the key or the value.
- **ldap3** search filters, on a connection in a module that imports `ldap3`, so `re.search`
  and other `search()` methods are not mistaken for it.
- `x in KNOWN_USERS`, for any collection that holds no request data, as an allow-list check.

### Measured

OWASP Benchmark Python, scanned with its `helpers/` package, which the cases call:

| Version | True positives | False positives | Recall | Precision | Benchmark score |
|---|---|---|---|---|---|
| 0.4, v1 engine | 313 | 156 | 0.692 | 0.667 | 0.300 |
| 0.5, v2 engine | 354 | 72 | 0.783 | 0.831 | 0.505 |
| 0.5, v2 + framework packs | 419 | 72 | 0.927 | 0.853 | 0.720 |

v2 is equal or better than v1 on recall and precision in every one of the 14 categories, and
no test case that v1 got right is wrong in v2. LDAP, trust boundary and XSS went from 0 to
every real case found with no false positive. Eleven of the 14 categories now have
precision 1.00. Most remaining false positives come from pattern rules that fire on every
`eval`, `pickle.loads` or `lxml.parse` whatever reaches them (code injection 0.38,
deserialisation 0.60, XXE 0.29). The remaining misses are path traversal (13) and XPath (20).

The last row loads one project pack, `bench/packs/benchmark-python.toml`, which declares the
benchmark's own HTML encoder `helpers.utils.escape_for_html` the way a reviewer would declare
a project's helpers. Without it the score is 0.718 (one more XSS false positive);
`python -m bench.run --no-project-packs` reproduces that. PyGoat, DSVW and DVPWA find the
same labelled bugs as before.

Cost: on the Python standard library (579 files) v2 takes about 24 s against 14 s for v1.

Limits: methods that a framework calls in an order the code does not show (`setup()` then
`get()`) do not share `self`; validation written as a loop (`http.server`'s `translate_path`)
or through a helper that returns a boolean is not seen; there are no types for third-party
libraries.

### The Java engine (tree-sitter)

Since 0.8 `.java` files are analysed by this engine; the regex engine's Java taint tracking
is retired (its pattern rules still run beside it). tree-sitter and tree-sitter-java (both
MIT) install with OpenSAST. For Spring Boot the packs add `RestTemplate`, `WebClient` and
`RestClient` (SSRF), SLF4J and Log4j 2 loggers (log injection), and a `@RestController` or
`@ResponseBody` handler returning request data in a `String` (XSS: Spring negotiates text/html
for a browser), unless the mapping `produces` JSON, XML or plain text.

1. **Parse and lower.** tree-sitter parses each file; every method body is lowered to the
   same IL and control-flow graph as Python (`opensast/ir/lower_java.py`), including switch
   fall-through, switch expressions, try-with-resources, `for` loops whose `continue` goes to
   the update, and casts.
2. **Types.** Each receiver gets a fully qualified type from declarations, imports,
   `java.lang`, the package, `new T()`, casts, the declared return types of project methods
   and the packs' `[[returns]]` table (`request.getSession()` is an `HttpSession`,
   `response.getWriter()` is the response body).
3. **Models by type.** Sources, sinks, sanitisers and propagators match on the receiver's
   type and its supertypes, so `stmt.executeQuery(sql)` is SQL injection because `stmt` is a
   `java.sql.Statement`. They live in `opensast/packs/java/*.toml`, built from CodeQL's
   models-as-data for Java (MIT) for the servlet API, JDBC, Spring JDBC, JPA, Hibernate,
   `java.io`/`java.nio`, `Runtime`/`ProcessBuilder`, XPath, JNDI/LDAP and the ESAPI, OWASP
   Encoder, Commons Text and Spring encoders. Spring's `@RequestParam`, `@PathVariable` and
   similar parameters are sources.
4. **Project methods.** Calls to the project's own code are resolved by type, including
   every implementation behind an interface (`ThingFactory.createThing().doSomething(x)`)
   and the right overload by argument type, and summarised: which parameters reach the
   return value or a sink, and whether the method returns untrusted data by itself.
5. **The v2 solver**, shared with Python: constants decide branches
   (`(7 * 18) + num > 200 ? "safe" : param`, `switch ("ABC".charAt(1))`), lists are tracked
   per index through `add`/`remove`/`get`, maps per key through `put`/`get`, and
   `"x".equals(param)` is a check.
6. **Algorithm names wherever their value is known.** `MessageDigest.getInstance(alg)`,
   `Cipher.getInstance(alg)`, `KeyGenerator`, `SecretKeyFactory` and `SecretKeySpec` are
   checked against CodeQL's weak-algorithm list (MD5, SHA-1, DES, 3DES, RC2, RC4, RC5, ECB)
   when `alg` is a literal, a constant, the branch that runs, or `Properties.getProperty("k")`
   of a key in the project's `.properties` files. The finding names the file and key the
   value came from. A key defined differently in two files is treated as unknown.
   AES/CBC/PKCS5Padding is not reported (CodeQL does, for padding oracles, which need an
   attacker who sees decryption errors).
7. **Predictable random values used as secrets.** `Math.random()`, `ThreadLocalRandom` and
   Commons `RandomStringUtils`/`RandomUtils` are followed to where they become a secret: a
   cookie value, or a variable or field named like a token, password, nonce or salt. A random
   number that is only shown, logged or stored elsewhere is not reported, and request data
   in a cookie is not mistaken for weak randomness. `new java.util.Random()` stays a pattern
   rule.

Pattern rules run beside the engine (weak ciphers and hashes written as literals,
`java.util.Random`, cookie flags), and their findings are merged per line with the engine's.

OWASP Benchmark Java 1.2, Benchmark score (true-positive rate minus false-positive rate) per
category:

| Category | Score |
|---|---|
| Command injection | 1.00 |
| LDAP injection | 1.00 |
| Path traversal | 1.00 |
| SQL injection | 1.00 |
| Trust boundary | 1.00 |
| XPath injection | 1.00 |
| XSS | 1.00 |
| Weak crypto | 1.00 |
| Weak hash | 1.00 |
| Weak random | 1.00 |
| Secure cookie flag (pattern rule, shared) | 1.00 |
| **Average** | **1.000** |

Every real case in all 11 categories is found and none of the safe ones is reported
(1,415 true positives, 0 false positives). The benchmark is synthetic and uses a small set of
patterns, so this measures that those patterns are understood, not real-world precision. Two
checks show that the score comes from the analysis: of 60 safe cases mutated so the guard no
longer protects them (the constant condition flipped, the other list index or map key read),
all 60 are then reported; of 40 real cases with the source replaced by a constant, none is.
Swapping the weak and strong algorithms in `benchmark.properties` flips every hash case that
reads them; the crypto cases flip too, except where the test also builds a DES key with
`KeyGenerator.getInstance("DES")`, which is still (correctly) reported. Replacing
`Math.random()` with `SecureRandom` in the 25 weak-randomness cases that use it silences all 25.
The packs name nothing from the benchmark. On WebGoat (`src/main/java`) the engine reports
21 taint findings, all in lessons that are vulnerable on purpose (13 SQL injection, 7 path
traversal, 1 command injection), and one weak-randomness finding,
a JWT refresh token made with `RandomStringUtils`. There are no analysis errors.

Cost: Benchmark Java (2,767 files) takes about 55 s.

Limits: no types for generics' element types, method references are opaque (lambdas are
lowered after the call that receives them, since 0.14), reflection is not followed, and an
object's fields are tracked as one value (a constructor that stores untrusted data, or a
getter that returns a field, passes on the whole object, not per field as in the Python
engine). Kotlin has its own frontend on this engine (see Languages); Scala, Groovy and JSP
are not analysed.

### The C# engine (tree-sitter)

`.cs` files get the same treatment, on the same IL, solver and summaries as Java. What C#
adds:

- **ASP.NET Core minimal APIs**: top-level statements, lambdas lowered in place, the handler
  lambda of `app.MapGet/MapPost/...` with its request-bound parameters as sources, the SDK's
  implicit global usings, `Results.Redirect/Content/File`, `HttpClient` SSRF, and EF Core's
  `FromSqlRaw`/`ExecuteSqlRaw` even when the `DbContext` is defined outside the scanned folder.

- **Names**: types resolve through enclosing namespaces, `using` imports and aliases, nested
  classes and C#'s predefined names (`string` is `System.String`). A class name defined in
  several places (several projects in one tree) resolves to the definition nearest the file
  that uses it.
- **Properties** are members like methods: `Request.QueryString` is a source,
  `cmd.CommandText = sql` and `startInfo.Arguments = cmd` are sinks, `process.StartInfo` and
  `Request` (inherited from `Page` or `Controller`) have types, and a property with a getter
  body is summarised. Object initializers (`new SqlCommand { CommandText = q }`), `?.`, `??`,
  `$"..."` interpolation, `is`/`as` patterns and `out var` are lowered.
- **Locals are block-scoped**, so two `reader` variables of different types in sibling blocks
  stay apart.
- **Entry points**: parameters of ASP.NET MVC / Web API controller actions and parameters
  bound with `[FromQuery]`, `[FromBody]` and the like are request data; `Main(string[] args)`,
  `Console.ReadLine()`, file reads and process output are local sources (`--local-sources`).
- Packs in `opensast/packs/csharp/` (ASP.NET and ASP.NET Core, ADO.NET providers, Entity
  Framework, Dapper, NHibernate, `System.Diagnostics.Process`, `System.IO`,
  `System.DirectoryServices`, XPath, encoders), from CodeQL's C# models and libraries (MIT).

On NIST's Juliet C# 1.3 suite (19 CWE folders the engine has rules for, 14,412 cases, scanned
with `--local-sources`) it finds 6,822 of 7,206 flawed cases with no false positives: recall 95%,
precision 100%. Every miss is one of two flow variants, 68 (a static field written in one class
and read in another) and 75 (data serialised in one file and deserialised in another).

Measured on NIST's C# Vulnerability Test Suite (generated by
[VTSG](https://github.com/usnistgov/VTSG), 26,575 files, inputs from the command line, the
console and a shell command, so scanned with `--local-sources`):

| CWE | Score |
|---|---|
| 22 path traversal | 0.59 |
| 78 command injection | 0.69 |
| 89 SQL injection | 0.76 |
| 90 LDAP injection | 0.69 |
| 91 XPath injection | 0.86 |
| **Average** | **0.72** |

Recall is 98% (14,298 of 14,616 unsafe cases). Most remaining errors are false positives on
the suite's hand-written filters, where its labels follow the generator's design rather than
what the code does (the same XML-escaping filter is "safe" for XPath and "unsafe" for SQL
between quotes; a regex that can never match is "safe" for SQL and "unsafe" for XPath), so
they were not tuned for. Cost: about 110 s for the suite.

### The PHP engine (tree-sitter)

The PHP engine lowers each function, method and each file's top-level code to the IL. Laravel
and Symfony are modelled too: `Request $request` (`input()`, `query()`, `all()`, magic
properties such as `$request->name`, the `request()` helper), `DB::select/statement/raw`,
`whereRaw`/`orderByRaw`/`selectRaw` (also on models defined elsewhere), `redirect()`,
`Redirect::to`, `response()` and Symfony's `$request->query->get()`. What PHP needs:

- **Inputs**: superglobals are untrusted in every function (`$_GET`, `$_POST`, `$_COOKIE`,
  `$_FILES`, `$_REQUEST`, and only the request keys of `$_SERVER`); `$_SESSION`, `$_ENV`,
  command output (`exec()`, backticks, `shell_exec()`) and file reads only with
  `--local-sources`.
- **Language constructs as calls**: `echo`, `print`, `<?= ?>`, `exit`, `include`/`require`,
  backticks and `eval` are sinks the packs name; `.` concatenation, `"...$x..."`, heredocs,
  `sprintf`, per-key arrays (`['k' => $v]`, `$a[] = $x`), `list()` and casts are lowered.
- **Functions and classes**: calls resolve by name through namespaces and `use`; a
  constructor that stores `$_GET[...]` in `$this->input` makes the object untrusted, and a
  getter returns it; by-reference outputs (`exec($cmd, $out)`, `preg_match($re, $s, $m)`,
  `parse_str`) are followed.
- **PHP's checks and conversions**: `in_array($x, [...])` and `in_array($x, $allowed)`
  allow-lists, `preg_match()` with an anchored pattern that only lets letters and digits
  through (probed, not guessed), `is_numeric`/`ctype_*`, `filter_var()` per filter,
  `settype()`, arithmetic (always a number), `(int)`, `sprintf('%d')`, and `preg_replace()`
  that removes everything outside a letters-and-digits class.
- **Quoting context**: `mysql_real_escape_string`, `addslashes` and `htmlspecialchars` only
  make a value safe inside quotes it cannot close, so `"... WHERE n='" . $e . "'"` is safe and
  `"... WHERE id=" . $e` is not. This holds for SQL, XPath and evaluated code, not for URLs,
  LDAP filters or shell commands.
- **Includes**: at an `include`/`require` whose file can be worked out (constants, `define()`d
  names, `__DIR__`, `dirname()`, concatenation, and variables only ever assigned constants, such
  as a `switch` over level files), the included file's top-level code runs with the includer's
  variables, and what it sets comes back, joined over the possible files. Paths that end in
  `exit`/`die` do not come back. A finding lists every file its input can come from in
  `other_sources` (JSON report).
- **Session and stored data**: a `$_SESSION` key that some page sets from request data is a
  source wherever it is read; an `INSERT`/`UPDATE` of request data into a table makes rows
  fetched from a constant `SELECT` of that table a source for HTML output (stored XSS; second-order
  SQL injection and ORMs are not followed yet).
- **Inline scripts**: `<script>` blocks of a PHP page that read `location`, `document.URL` and
  the like go to the JavaScript engine, so DOM XSS in the page is found on its line.
- **Request-handler checks**: `move_uploaded_file()` to a client-chosen name with no extension
  allow-list (SAST-DESIGN-001; a check of `$_FILES[..]['type']` does not count); an
  `UPDATE`/`INSERT`/`DELETE` driven by request data in a page that checks no anti-CSRF token
  (SAST-CSRF-001; a Referer check is reported as weak, GET as more severe); a session-like cookie
  built only from a counter, the time or `uniqid()` (SAST-SESS-001); a login query with no
  failed-attempt count, lockout, rate limit or CAPTCHA (SAST-RATE-001; `sleep()` is noted, not
  counted).
- Packs in `opensast/packs/php/` (`functions = [...]` for global functions, `types`/`methods`
  for `mysqli`, `PDO`, `DOMXPath` ...), following Psalm's taint stubs and progpilot's data
  files (both MIT).

On NIST's 2022 PHP suite for XSS and SQL injection (a 1,955-case sample of its 248,592 cases,
from a third-party mirror, since samate.nist.gov was not reachable when this was measured) it
scores recall 85% and precision 92%: XSS 177 of 218 found with 7 false positives, SQL injection
129 of 143 with 19. The full suite may score differently.

Measured on NIST's PHP Vulnerability Test Suite (SARD test suite 103, 42,212 files; scanned
with `--local-sources`, since half of its 16 input kinds are command output, files or `$_SESSION`):

| CWE | Score |
|---|---|
| 78 command injection | 0.50 |
| 79 cross-site scripting | 0.23 |
| 89 SQL injection | 0.66 |
| 90 LDAP injection | 0.26 |
| 91 XPath injection | 0.46 |
| 95 code injection | 0.43 |
| 98 file inclusion | 0.60 |
| 601 open redirect | 0.79 |
| **Average** | **0.49** |

XSS is the weakest because the suite's XSS cases put the value in 21 HTML contexts (inside
`<script>`, event handlers, CSS, unquoted attributes ...) where `htmlspecialchars` is or is
not enough; the engine does not model HTML contexts yet. Cost: about 95 s for the suite. On DVWA (48 file-level labels; a label also counts a finding whose
input entered in its file, and the DOM-XSS labels count `xss_d/index.php`): recall 94% (34 of 36) and precision 100%. The two misses are CSRF and upload at the
`high` level: one is token theft through XSS, the other needs a second bug to run the file.

### The JavaScript engine (tree-sitter)

JavaScript and TypeScript files (`.js .jsx .mjs .cjs .ts .tsx .mts .cts`; not `.d.ts`) are
parsed with tree-sitter and lowered to the same IL. Besides Express, Koa and Node's `http`, the
packs model the web-standard Fetch API on the server: a Next.js route handler's `NextRequest`
(`nextUrl.searchParams`, `await req.json()`, `cookies()`), `NextResponse.redirect`, an HTML
`new Response(...)`, and the same `Request`/`Response` in Remix, SvelteKit, Hono, Workers, Deno
and Bun; Prisma's `$queryRawUnsafe`; prototype pollution through `_.merge`, `deepmerge` and
path setters (SAST-PROTO-001); `res.render(view, req.body)`; session cookies set without
options; and CORS that reflects any origin with credentials. What JavaScript needs:

- **Modules as types.** `require("child_process")` and `import ... from "child_process"`
  give a value typed by its module, so `cp.exec(cmd)`, `exec(cmd)` after `const {exec} =
  require("child_process")`, `axios(url)` and `new vm.Script(code)` match the packs by
  module and member. `[[returns]]` hands out further types: `express()` is an
  `express.Application`, `mysql.createConnection()` a `mysql.Connection`.
- **Project modules.** `require("./utils")` and relative `import`s resolve to the project's
  own files: `utils.run(x)`, `const {run} = require("./utils")`, `export default`,
  `module.exports = {...}`, `exports.f = ...` and re-exports all reach the function, whose
  summary applies across files. Classes, constructor functions
  (`function Dao(db) { this.get = (id) => {...} }`) and `X.prototype.m = function` give
  methods resolved by the receiver's type.
- **Types without declarations.** TypeScript annotations resolve through the imports
  (`req: Request` with `Request` from `express`); class fields take the type of `new X()` or
  Angular's `inject(X)`; parameters named `req`/`request`, `res`/`response` and `ctx` are
  Express and Koa objects when nothing else types them; free variables are module-level
  variables or browser globals (`document`, `location`, `window`).
- **Callbacks in place.** An arrow function or function expression inside code is lowered
  where it is written, so captured variables need no modelling: a route handler's body runs
  with `req` typed, `(err, rows) => ...` gets what the call returned, `xs.forEach(x => ...)`
  each element, `p.then(v => ...)` the promise's value, and a local helper runs at each call
  with its arguments bound.
- **Receivers of unknown type** still match `<any>` entries for distinctive names:
  `.query(sql)`, `.$queryRawUnsafe(sql)`, knex's `.whereRaw(sql)`, `el.innerHTML = x`,
  jQuery's `.html(x)`, Angular's `bypassSecurityTrustHtml(x)`.
- **JavaScript's checks and values.** `["a", "b"].includes(x)` allow-lists, `!name.includes("/")`,
  `path.resolve(...)` followed by `.startsWith(base)`; arithmetic and unary `+` give numbers;
  `" ".repeat(n)` and `s.slice(i)` carry only the string; template literals keep their quoting
  context for SQL.
- **Checks on the sink.** A MongoDB query object with a `$where` from the request, or a
  collection queried with a request value as a field (an object can carry `{"$ne": ...}`; not
  `String(x)`, path parameters or Sequelize's nested `where`); `res.send({...})` and responses
  given a non-HTML content type are not XSS; a URL whose scheme and host are constant is not
  SSRF; libxmljs is XXE only with `noent: true`; database rows a query object selected are
  stored data, not the request.
- Packs in `opensast/packs/javascript/` (`node`, `express`, `databases`, `http-clients`,
  `templates`, `browser`, `sanitizers`), following CodeQL's JavaScript models (MIT).

Measured on three hand-labelled Node applications (`bench/labels/`; only injection-class
findings outside the labels count as false positives):

| Target | Result |
|---|---|
| OWASP Juice Shop (TypeScript, Express, Angular; 22 labels) | recall 84%, precision 70% |
| DVNA (6 labels) | recall 100%, precision 86% |
| OWASP NodeGoat (9 labels) | recall 100%, precision 100% |

Juice Shop's misses are its XXE and remote-code challenges, whose input reaches a parser or
`notevil` inside a `vm` sandbox through an object, and a local file read through Express's
`layout` view option. Its false positives are file paths built from a logged-in user's id
and a code-snippet key the route validates against a list first. Express's own source and
Parse Server (190k lines) scan in 2 s and 21 s without errors.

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
  checklists.py           OWASP WSTG test ids and API Top 10 2023 risks per rule (--checklist, opensast checklist)
  compare.py              opensast compare: the delta between a report and Semgrep's JSON or SARIF output
  routes/                 route inventory and access-control checks (SAST-ACL-*, SAST-RATE-001, opensast routes)
  actions.py              actions, the permission checks around them and what differs (opensast actions)
    model.py              Route, Inventory, the guard/owner/lookup patterns, bracket and string helpers
    extract_py.py         Flask, Flask-RESTful, FastAPI, Django, DRF, aiohttp (on the AST)
    extract_js.py         Express-style routers, NestJS, Next.js
    extract_clike.py      Spring, JAX-RS, servlets, ASP.NET Core, Laravel, Symfony, Slim, Rails, Go routers
  ir/
    il.py                 intermediate language: three-address instructions, basic blocks, CFG
    lower_python.py       Python ast -> IL and control-flow graph
    lower_java.py         tree-sitter Java -> the same IL
    lower_csharp.py       tree-sitter C# -> the same IL
    lower_php.py          tree-sitter PHP -> the same IL
    lower_js.py           tree-sitter JavaScript/TypeScript -> the same IL (modules, classes, callbacks in place)
    lower_go.py           tree-sitter Go -> the same IL (per-file parts of packages, receivers, function literals)
    lower_ruby.py         tree-sitter Ruby -> the same IL (classes and modules, blocks, implicit returns, heredocs)
    lower_kotlin.py       tree-sitter Kotlin -> the Java structures (file classes, properties, templates, lambdas)
  analyzers/
    python_analyzer.py    Python driver, shared sink logic, pattern rules, the v1 engine (--engine python=v1)
    python_taint_v2.py    taint solver over the IL control-flow graph, with constants and checks (default)
    python_callgraph.py   call graph: class table, local types, call resolution, bottom-up summaries
    python_rules.py       the built-in packs under the names older code imports
    java_taint.py         Java engine: types, call resolution, summaries, type-aware models
    csharp_taint.py       C# engine on java_taint: namespaces, properties, ASP.NET entry points
    php_taint.py          PHP engine on java_taint: superglobals, functions, PHP's checks, quoting context
    js_taint.py           JavaScript engine on java_taint: module types, project modules, <any> sinks, NoSQL checks
    go_taint.py           Go engine on java_taint: packages by directory, import paths, response writers
    ruby_taint.py         Ruby engine on java_taint: constant paths, <ruby>/<any> calls, bound SQL, receiver sinks
    kotlin_taint.py       Kotlin engine on java_taint with the Java packs: package functions, property getters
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
  packs/
    __init__.py           model pack loader and validation (--models)
    toml_lite.py          TOML reader for Python 3.9/3.10, which have no tomllib
    python/*.toml         built-in packs: stdlib, flask, django, starlette, aiohttp, ldap, ...
    java_model.py         Java pack loader: (type, method) models with supertypes
    java/*.toml           built-in Java packs: servlet, jdbc, java-io, java-lang, xml-ldap, encoders, crypto
    csharp/*.toml         built-in C# packs: aspnet, ado, system, lang
    go/*.toml             built-in Go packs: stdlib, web (gin, echo, fiber, routers), databases
    php_model.py          PHP pack loader: functions, superglobals
    php/*.toml            built-in PHP packs: web, data
    js_model.py           JavaScript pack loader: functions, <any>, parameter names, globals
    javascript/*.toml     built-in JS packs: node, express, databases, http-clients, templates, browser, sanitizers
  ai.py                   optional AI helper (--ai-explain, --ai-summary): small-snippet requests, cache
  triage/                 optional AI triage (--triage, --triage-code): the one agent loop, the model client
                          (Bedrock Converse, Anthropic API), read-only tools, evidence checks, cache
  review/                 the hunt (--review-hunt) on triage's loop, and the read-only workspace
  reporters/              text, html, markdown, json, sarif
samples/vulnerable/       deliberately vulnerable code in 8 languages plus config files (test fixtures)
samples/cwe/<language>/   one sample per language that triggers every Mend CWE for that language
samples/safe/             the same features written safely (false-positive fixtures)
tests/                    unittest suite, including SARIF schema validation
tests/probes/             vulnerable/safe twins per framework: modern stacks, routes, JWT/OAuth
docs/SAST_GUIDE.md        what a SAST analysis involves
docs/CWE_COVERAGE.md      CWE x language matrix (generated by `opensast cwe -f markdown`)
```

**Adding a Python source, sink or sanitiser.** Add it to the right pack in
`opensast/packs/python/` (or a new pack), see [docs/MODELS.md](docs/MODELS.md). No engine
change is needed.

**Adding a rule.** Add the `Rule` to `opensast/rules.py` and a category for it in
`TAINT_RULE_FOR`. Then either add sinks with that category to a pack, a pattern check to
`python_analyzer.py`, or a `PatternRule` to the language's rules in `languages.py`. Finally, add a vulnerable line and a safe line to `samples/` and an
assertion to `tests/test_scanner.py`.

## Testing and measured accuracy

```bash
pip install jsonschema   # optional, enables the SARIF schema test
python -m unittest discover -s tests -v
```

| Target | Result |
|---|---|
| OWASP Benchmark Java 1.2 (2,740 cases), `python -m bench.run` | recall 100%, precision 100%, Benchmark score 1.00 |
| NIST C# Vulnerability Test Suite (26,575 files), `--only SARD-CSharp` | recall 98%, precision 86%, Benchmark score 0.72 |
| NIST PHP Vulnerability Test Suite (42,212 files), `--only SARD-PHP` | recall 59%, precision 70%, Benchmark score 0.49; DVWA recall 31%, precision 92% |
| NIST Juliet C# 1.3 (19 CWE folders, 7,206 bad and 7,206 good cases), `--only Juliet-CSharp` | recall 95%, precision 100% (no false positives), Benchmark score 0.95; the misses are flow variants 68 (static field shared between classes) and 75 (serialised data) |
| NIST PHP XSS/SQL injection suite 2022 (a 1,955-case sample of the 248,592-case suite), `--only SARD-PHP-2022` | recall 85%, precision 92%, Benchmark score 0.83 (XSS 0.81, SQL injection 0.87) |
| NIST Juliet Java 1.3 (27 CWE folders, 12,781 bad and 12,781 good cases), `--only Juliet-Java` | recall 65%, precision 96%, Benchmark score 0.62. The injection CWEs (SQL, OS command, LDAP, XPath, XSS, path traversal, open redirect, format string, reflection, settings) score 0.92 each with no false positives; numeric-input CWEs (400, 789) and hard-coded credentials (256, 259, 321) score 0 |
| NIST Juliet C/C++ 1.3 (28 CWE folders), `--only Juliet-C` | recall 31%, precision 83%, Benchmark score 0.24 (15 November) |
| OWASP RailsGoat (Ruby, hand-labelled) | 13 of 14 labelled bugs found with the Ruby engine, precision 100%; the 14th label (23 November) is the path traversal through an upload's `original_filename` in `app/models/benefits.rb:7`, which the engine traces from the controller's `params` |
| GoVWA (Go, hand-labelled) | 6 of 6, precision 100% with the Go engine, including the SQL injection that crosses two packages |
| OWASP Benchmark Python 0.1 (1,230 cases) | recall 93%, precision 85%, Benchmark score 0.72 (0.30 in 0.4.0, 0.23 in 0.3.0) |
| PyGoat, DVPWA, DSVW (hand-labelled, `bench/labels/`) | 15 of 16, 3 of 3 and 11 of 21 intended bugs found |
| `samples/vulnerable` (8 languages, 14 files) | every planted bug found, including cross-file Python flows and C out-parameter flows |
| `samples/safe` | 0 findings (2 intentionally suppressed) |
| `samples/cwe/*` (9 languages) | every CWE the Mend list requires for that language is reported (`tests/test_cwe_owasp.py`) |
| Go `net/http` sources (stdlib, 200+ files) | 80 findings, mostly test handlers that echo the request; no crashes |
| DVWA PHP sources (36 files) | finds command injection, SQLi, open redirect and upload bugs at the low/medium/high levels. Known misses: XSS and file inclusion, whose sink is in a different file, and sessions as a source. Known false positives: allow-list validation in `exec/impossible.php` and `upload/impossible.php` |
| OWASP Juice Shop, DVNA, OWASP NodeGoat (hand-labelled) | 16 of 19, 6 of 6 and 9 of 9 intended injection bugs found; precision 70%, 86% and 100% |
| Express (22k lines), Parse Server (188k lines) | no errors, 2 s and 21 s; Express's findings are its own tests and examples echoing `req.params` |
| Flask's full git history (5,607 commits) with `opensast secrets --git` | 0 findings at the default confidence in 8 s; 11 low-confidence sample values (`SECRET_KEY = 'dev'`) in docs, tests and examples |
| CPython 3.12 standard library (579 files, about 24 s) | 3 taint findings with the default threat model, all in `http.server`: the CGI handler runs a script named in the URL (its documented behaviour), and two file reads whose `..` filtering in `translate_path` is not modelled. The remaining findings are real pattern hits such as `eval`, `pickle`, `shell=True` and `md5` |

## Limitations

OpenSAST is meant to be readable and hackable, not to replace CodeQL or Semgrep. In Python
it sees common checks in `if` conditions and constant branches, but not validation done in a
loop or a helper that returns a boolean. Java, C#, PHP, JavaScript, TypeScript, Go, C/C++, Ruby and Kotlin get the same solver (see
above). A function passed as an argument is followed: a summary records "calls its parameter
k with parameter j's data" (or with its own untrusted data), so `run(exec, v)`,
`withCmd(req, c => exec(c))`, a Java `Consumer`, a C# `Action`, a PHP closure or callable
string, a Ruby block given to a method that `yield`s and a Python callback or lambda are
analysed with what the callee passes them. HTML contexts (template engines, JSX attributes)
are not modelled; Python decorators, method references and functions stored in fields and
called later are not followed. Minified JavaScript is skipped unless `--include-minified`. Elsewhere it tracks only simple assignments,
does not see checks, and treats a container as tainted as soon as any element is. It models
a limited set of framework APIs. Treat findings as leads to review, and an empty
report as "nothing found", not "secure".

## Licence

OpenSAST is licensed under the GNU Affero General Public License v3.0 or later (`LICENSE`).
Earlier releases were MIT-licensed and stay so. Some model packs and detectors are derived from
other projects under their own licences (GitHub CodeQL's models, MIT; find-sec-bugs, LGPL-3.0;
TruffleHog, AGPL-3.0); `THIRD_PARTY.md` lists each source, its licence and where it is used.
Rules adapted from Semgrep's rules are kept apart in `rules-internal/semgrep/` under the Semgrep
Rules License, for internal use only, and are never packaged or distributed.
