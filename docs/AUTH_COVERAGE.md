# Authentication, authorization, SQL injection and sessions (13 November 2026, branch `claude/auth-coverage`)

The owner asked for maximum coverage on authentication, authorization, SQL injection and session
vulnerabilities, for every language, checked against the pentest checklists and OWASP, and measured
against Semgrep's rules. Built on `autonomous` at `1de82df` in its own worktree
(`C:\Users\JJohn\opensast-auth`), apart from the coverage-plan work in `opensast-autonomous`.
Nothing here overlaps that work's list (CWE 620, 204, 539, 1236, 525, 138, 213, 436, 362, language
parity).

## How it is measured: Semgrep's annotated rule tests

`scripts/semgrep_tests.py` scores OpenSAST on the test files of Semgrep's rules (the
`semgrep/semgrep-rules` checkout, in `%USERPROFILE%\opensast-bench\semgrep-rules`, commit `a5ad171`):
every rule ships a test file with `# ruleid: <id>` above a line it must report and `# ok: <id>` above
one it must not. The script takes the 191 rules whose CWE is in these four areas (770 `ruleid` and 543
`ok` lines), scans their tests (one folder per rule file), and counts a `ruleid` line as found when a
finding of an accepted CWE lands on it (or the next two lines, never past the next annotation), and an
`ok` line with such a finding as a false positive. Autofix outputs (`*.fixed.*`) are skipped.

Licence: the Semgrep Rules License allows use "only for your own internal business purposes". The
script copies nothing into this repository; the tests stay in the bench cache and the results hold
only counts, rule ids and line numbers. The rules themselves were read for what they look for; the
checks below are OpenSAST's own code.

```
python scripts/semgrep_tests.py %USERPROFILE%\opensast-bench\semgrep-rules --out after.json
python scripts/semgrep_tests.py ... --opensast-args "--profile coverage" --compare before.json
python scripts/semgrep_tests.py ... --python <other worktree>\.venv\Scripts\python.exe   # a before run
```

### Results (recall / precision; before = `1de82df`, after = this branch)

| Area | Default tier before | Default tier after | Coverage tier before | Coverage tier after |
|---|---|---|---|---|
| Authentication (287, 345, 347, 521, 522, 798 ...) | 0.165 / 0.645 | **0.496 / 0.845** | 0.165 / 0.645 | **0.504 / 0.813** |
| Authorization (352, 284, 639, 915 ...) | 0.147 / 0.750 | **0.500 / 0.864** | 0.147 / 0.714 | **0.559 / 0.851** |
| Sessions (613, 614, 1004, 1275) | 0.162 / 0.917 | **0.412 / 0.966** | 0.162 / 0.917 | **0.603 / 0.854** |
| SQL injection (89, 564, 943) | 0.171 / 0.891 | **0.225 / 0.947** | 0.173 / 0.892 | **0.685 / 0.959** |
| **All** | 0.166 / 0.826 | **0.321 / 0.905** | 0.168 / 0.822 | **0.632 / 0.915** |

Default tier: 119 more lines found, none lost, 3 new false positives. Coverage tier: 358 more found,
none lost. The remaining SQL-injection gap in the default tier is by design: Semgrep's SQL tests mostly
flag a query built from a plain method parameter, which the default tier does not treat as untrusted;
the coverage tier does (below).

## What was added

### Coverage tier (`--profile coverage`)
- **Parameters as sources** (`ScanOptions.param_sources`, set by the coverage pass): the text
  parameters of every non-private function are low-confidence sources, "any caller", in all six
  tree-sitter engines (`JavaProject.entry_env`) and the Python engine. Coverage plan 3, first candidate.
- **String-built SQL** (SAST-SQLI-002): a SQL sink whose text carries no taint but is built from a
  non-constant part (concatenation, `String.format`, `fmt.Sprintf`, interpolation): in the tree-sitter
  engines (`JavaFunctionAnalysis.string_built_sql`) and in Python (`analyzers/dynamic_sql.py`, which
  also follows a query built in a variable first). Constant-only builds (`"a" + "3"`, `"..." % ()`,
  booleans, `c ? 1 : 2`) do not count.
- Heuristic checks marked `coverage` in `analyzers/auth_patterns.py` (below).

### Default-tier checks (`opensast/analyzers/auth_patterns.py`), all languages

| Area | Check | Rule |
|---|---|---|
| CSRF off | Flask-WTF `WTF_CSRF_ENABLED = False`; Symfony `'csrf_protection' => false` (form and YAML); Pyramid `require_csrf=False` / `check_origin=False`; Rails `skip_forgery_protection`, `skip_before_action :verify_authenticity_token`; ASP.NET `[IgnoreAntiforgeryToken]` | SAST-AUTHZ-001 |
| Access control | Rails `skip_before_action :authenticate_user!` (and like filters) for all actions or with `except:` (not with `only:`) | SAST-AUTHZ-003 |
| Mass assignment | Django `create(**request.POST)`; serializers `fields = '__all__'`; Rails raw `params` into `new/create/update_attributes`, `attr_accessible`/`permit` of `:admin`, `:role` ..., `without_protection: true`, `create_with(params)`; JS `Object.assign(x, req.body)` | SAST-INTEG-004 |
| Hard-coded keys | PyJWT `jwt.encode/decode` with a literal or a constant; jsonwebtoken / jwt-simple / jose value checks (`packs/javascript/auth.toml`) and option objects (express-jwt `secret`, passport-jwt `secretOrKey`); Ruby `JWT.encode`/`decode`; Scala jwt | SAST-JWT-002 |
| Hard-coded secrets | express-session / cookie-session secrets, `cookieParser('...')`, OAuth `clientSecret`, `crypto.createHmac(alg, literal)`, Ruby RSA passphrases | SAST-SECRET-001 |
| Token / session lifetime | ASP.NET `ValidateLifetime = false` / `RequireExpirationTime = false`; sessions over 30 days (Django `SESSION_COOKIE_AGE`, Flask `PERMANENT_SESSION_LIFETIME` / `REMEMBER_COOKIE_DURATION`, express-session `maxAge`, PHP `session.gc_maxlifetime` / `cookie_lifetime`, Spring `server.servlet.session.timeout`, ASP.NET `ExpireTimeSpan`) | SAST-JWT-004 |
| Cookie flags | Python `set_cookie` without `secure`/`httponly` (session-like names; other names in the coverage tier); Pyramid auth-ticket cookies (unsafe by default); servlet `addCookie` without `setSecure(true)`; Go `http.Cookie{}` without `Secure`/`HttpOnly`; Rails `session_store ... secure: false` / `httponly: false` | SAST-CONF-004 / SAST-CONF-007 |
| SameSite=None | Django/Flask settings, PHP `session.cookie_samesite`, Pyramid; any `sameSite: 'none'` in JS (coverage) | **SAST-SESS-002** (new, CWE-1275) |
| Origin checks | `addEventListener('message', ...)` / `onmessage` handlers that never read `event.origin`; gorilla `CheckOrigin` that returns true | SAST-WEB-001 |
| LDAP | `ldap_bind($c)`, `ldap_bind($c, $dn)` and an empty password: an anonymous or unauthenticated bind | **SAST-AUTH-004** (new, CWE-287) |
| SAML | `wantAssertionsSigned` / `wantMessagesSigned` / `want_assertions_signed` / `WantAssertionsSigned` false (every language and config file), `setWantAssertionsSigned(false)`, python3-saml / OneLogin `"strict": false` | **SAST-SAML-001** (new, CWE-347) |
| SAML | `X509CertificateValidationMode.None`; ruby-saml `skip_conditions` / `skip_audience` / ...; node-saml `acceptedClockSkewMs: -1` or huge, `validateInResponseTo: false` | **SAST-SAML-002** (new, CWE-295, 613, 294) |
| Password policy | a custom minimum below 8 characters (`len(password) < 6`, `password.length < 6`, `strlen($_POST['password']) < 5` ...) | SAST-AUTH-002 |
| SQL (Ruby) | ActiveRecord / pg / mysql2 / Sequel calls with `params`, `cookies`, `request` or `event` interpolated, concatenated, `%`-formatted or as a raw clause (`:order => params[:order]`); a `?` placeholder with an interpolated value is a bound value, not SQL | SAST-SQLI-001 |

Coverage-tier checks in the same module: logout handlers that clear the cookie but never end the
server-side session (**SAST-SESS-003**, new, CWE-613; Python, JS, PHP, Java, C#, Ruby, Go); Django
`set_password()` without `validate_password()`; Rails `Model.find(params[:id])` with no `current_user`
scoping (SAST-ACL-003, IDOR); ASP.NET `[HttpPost]` actions without `[ValidateAntiForgeryToken]` in a
file with no global filter (SAST-CSRF-002); Symfony `csrf_protection` set from a variable; Ruby query
variables built by interpolation (SAST-SQLI-002).

### Precision fix in an existing check
Python's default SAST-SQLI-002 (`execute("..." % x)`) fired on constant builds such as `"..." % ()`;
it now needs a non-constant part (`dynamic_sql.non_constant`).

### New rules
`opensast/rules_auth.py` (SESS-002, SESS-003, SAML-001, SAML-002, AUTH-004), merged into the catalogue
by one line in `rules.py` and into the checklist map by one line in `checklists.py` (adds the
WSTG-SESS-06 title). 137 rules.

## Tests and probes
- `tests/probes/auth/{vulnerable,safe}/` (Python, JS, Ruby, PHP, C#, Java, Go, node-saml) and
  `tests/test_auth_patterns.py`: every `expect:` line found and nothing else of those rules; the safe
  twins clean; the coverage-tier checks and parameter sources only in the coverage pass; constant SQL
  not string-built.
- `tests/snapshots/cwe.txt`: three lines added, each a cookie or secret line the samples already mark:
  `java/src/AccountController.java:103` CONF-004 (cookie added without setSecure), `python/app.py:65`
  CONF-007 (`set_cookie(..., secure=False)` with no httponly), `typescript/api.ts:51` SECRET-001
  (`session({ secret: "x" })`).
- Full suite: 444 tests, OK after the snapshot update.

## Gate

Default gate (`python -m bench.run --gate`, 13 November 2026): **passed**, no precision drop.

| Target | Recall | Precision |
|---|---|---|
| BenchmarkJava / BenchmarkPython | 1.0 / 0.927 | 1.0 / 0.853 |
| DVWA / DSVW / DVPWA / PyGoat | 0.944 / 0.524 / 1.0 / 0.938 | 1.0 / 0.647 / 1.0 / 1.0 |
| JuiceShop / DVNA / NodeGoat | 0.842 / 1.0 / 1.0 | 0.696 / 0.857 / 1.0 |
| RailsGoat / GoVWA | 0.923 / 1.0 | 1.0 / 1.0 |

- RailsGoat recall 0.917 → 0.923: the new mass-assignment check finds `users_controller.rb:55`
  (`permit(:email, :admin, ...)`), a real flaw now labelled in `bench/labels/railsgoat.json`.
- Healthy projects: no rule count rose. Healthy-AutoMapper (run alone) has no SAST-JWT-004: the
  `ValidateLifetime = false` check reports in the default tier only in a file that sets up request
  authentication (`AddJwtBearer`, `AddAuthentication` ...), elsewhere in the coverage tier.
- Healthy-starlette REDIR-001 and Healthy-koel DOS-001 findings exist already at `1de82df` (the other
  agent's changes), not from this branch; the baseline needs refreshing for them at the merge.

## For the merge (owner or the second agent to merge)

- Files only this branch touches: `opensast/analyzers/auth_patterns.py`, `opensast/analyzers/dynamic_sql.py`,
  `opensast/rules_auth.py`, `opensast/packs/javascript/auth.toml`, `scripts/semgrep_tests.py`,
  `tests/test_auth_patterns.py`, `tests/probes/auth/`, this file.
- One- or few-line hooks in shared files: `engine.py` (auth_patterns call per file, `param_sources`
  option and the coverage pass flag), `rules.py` (append `rules_auth.RULES`), `checklists.py` (merge
  `rules_auth.CHECKLIST`), `java_taint.py` (`entry_env`, `string_built_sql`), `php_taint.py`
  (`entry_env`), `python_analyzer.py` (parameter sources, the coverage SQLI-002 pass, the
  non-constant check).
- `bench/baseline.json`: not written here.
- Still to write when merging (shared files, left for one merge): README (PHP-engine-style section on
  these checks and the coverage tier's parameter sources), `docs/NEXT_RUN.md` status, and
  `docs/CHECKLIST_COVERAGE.md` rows: web 22/27 (password policy), 29/31, 35 and 47 (logout, coverage),
  42 (CSRF off in Flask-WTF, Symfony, Pyramid, Rails, ASP.NET), 43 (mass assignment: Django, Rails,
  Object.assign), 44 (SameSite=None), 45, 48 (long sessions), 95, 96, 99, 100 (SAML settings), 101/102
  (ValidateLifetime), API2 17/18/19/20/22, API3 31/33, API1 1/2 (Rails unscoped find, coverage).
  The owner checks that file before it is published.
- Whoever merges second regenerates `docs/CWE_COVERAGE.md` (new CWEs: 1275, 294, 295, 613, 347 on new
  rules).
