# OpenSAST: engine work brief (for a coding agent)

Written 13 November 2026 against OpenSAST 0.11.0, `autonomous` worktree
(`C:\Users\JJohn\Desktop\Codes\opensast\opensast-autonomous`). Read `CLAUDE.md` and
`docs/NEXT_RUN.md` first; this file is the detailed brief for the **detection engine** work,
starting with what DVWA shows is missing. The AI triage layer is not in scope: it only
re-judges findings the engine already makes and cannot raise recall.

## Ground rules (from CLAUDE.md, they apply to every item)

- **Do not commit or push.** Leave changes in the working copy and report them.
- **Precision before recall.** A rule that is noisy on the benchmark apps does not ship. Run
  the default gate (`powershell -File scripts\bench.ps1`) before and after each item; no
  precision may drop on any target.
- Every detection change ships with a **vulnerable and a safe probe** under `tests/probes/...`
  and a unit test (`tests/test_php.py` for PHP engine work). The safe probe must use the
  same fix the real app uses (DVWA's `impossible.php` is a good model for each).
- Do not mass-convert line endings. Do not edit `.github/workflows/ci.yml`.
- `bench/baseline.json` only changes with `--write-baseline` when a change is meant to move a
  score, and the reason goes into `docs/NEXT_RUN.md`.
- Never weaken a sanitiser, guard or threat-model default to make a label hit.
- When rules change: update `README.md`, `opensast/checklists.py`,
  `docs/CHECKLIST_COVERAGE.md` (check with the owner before publishing it), and regenerate
  `docs/CWE_COVERAGE.md` with `opensast cwe -f markdown`.

## How to measure

```powershell
.venv\Scripts\Activate.ps1
python -m unittest discover -s tests                 # must end OK (406 tests at the time of writing)
python -m bench.run --only DVWA                      # DVWA against bench/labels/dvwa.json
powershell -File scripts\bench.ps1                   # the default gate vs bench/baseline.json
opensast scan "$env:USERPROFILE\opensast-bench\DVWA" -f json -o dvwa.json --fail-on NEVER --progress log
```

`bench/labels/dvwa.json` is **file-level**: a label is hit when a finding with one of its CWEs
is reported anywhere in that file (`bench/score_labels.py`). It has 48 labels: low, medium and
high of 12 categories are real (36), `impossible.php` is the fixed version (12).

## Where DVWA stands (engine only, 13 November 2026)

Recall 0.306 (11 of 36), precision 0.917 (one false positive: `exec/source/impossible.php`).

| Category | Labels hit | Why the rest are missed | Item |
|---|---|---|---|
| exec | 3/3 | (impossible.php is a false positive on `is_numeric` per octet) | E0 |
| sqli | 2/3 | `high.php` reads `$_SESSION['id']`, set from `$_POST` in `session-input.php` | E2 |
| sqli_blind | 3/3 | | |
| open_redirect | 3/3 | | |
| fi | 0/3 | source in `source/*.php`, sink `include($file)` in `fi/index.php` | E1 |
| xss_r | 0/3 | source in `source/*.php` (`$html .= ... $_GET['name']`), output through `dvwaHtmlEcho($page)` | E1 |
| xss_s | 0/3 | stored: `INSERT INTO guestbook`, read back in `dvwaGuestbook()` and echoed | E4 |
| xss_d | 0/3 | DOM XSS in inline JavaScript in `xss_d/index.php`; `source/low.php` is empty | E5 |
| upload | 0/3 | no rule for unrestricted upload (CWE-434) | E6 |
| csrf | 0/3 | no rule for missing CSRF protection (CWE-352) | E7 |
| weak_id | 0/3 | no rule for predictable session ids (CWE-330) | E8 |
| brute | 0/3 | no rule for missing brute-force protection (CWE-307) outside route frameworks | E9 |

Realistic target after E0-E9: **recall about 0.75 (27 of 36), precision 1.0.** Some `high.php`
variants are not statically detectable and should stay missed rather than be forced (noted
per item).

## Decision needed first: where cross-file findings count

DVWA's labels sit on `vulnerabilities/<cat>/source/<level>.php`, but for E1, E4 and E5 the
**sink** is in another file (`index.php`, `dvwa/includes/dvwaPage.inc.php`). A finding is
reported at its sink, so the file-level scorer will not credit it even when the engine is right.

Options (ask the owner before changing the scorer; recommendation first):

1. **(Recommended)** Record the file where the tainted value entered on the finding
   (`Finding.extra["source_file"]`, the first trace step's file) and let file-scope labels
   match on the finding's file **or** its source file in `bench/score_labels.py`. Apply it to
   every file-scope label set, then rerun the full gate and explain any score that moves.
2. Report a second, linked finding at the source line. Rejected unless the owner prefers it:
   it doubles findings for users.
3. Leave the scorer and accept that E1/E4/E5 do not move DVWA's number (they still help users).

Do not move labels to `index.php` without the owner's agreement.

---

## E0. False positive: `is_numeric()` per octet (small, do first)

`vulnerabilities/exec/source/impossible.php:22,26`. The code splits the input on `.`, checks
that there are exactly four parts and that each passes `is_numeric()`, then rebuilds the string
from the parts and passes it to `shell_exec`. The engine already treats `is_numeric()` as a
guard on a single value (`opensast/analyzers/php_taint.py`, module docstring); it loses it
through `explode()` + per-element checks + concatenation.

- Make a guard on every element of an array produced by `explode()` (checked by index,
  `$octet[0]`..`$octet[3]`, under one `if` with `&&`) carry to the elements, and keep it
  through `.` concatenation of guarded elements and constants.
- Probes: vulnerable (no check, or only some indices checked) and safe (all four checked).
- Done when DVWA exec stays 3/3 and impossible.php has no SAST-CMDI-001.

## E1. PHP `include`/`require` flow (large, highest value)

This is plan Part 3 item 3. Today `opensast/ir/lower_php.py` lowers `include`/`require`
(`CONSTRUCTS`, line 36) to a call that is only a file-inclusion sink, and each file's top-level
code is a separate `{main}` function, so variables do not cross files.

DVWA pattern (every category's `index.php`):

```php
$vulnerabilityFile = 'low.php';            // switch over constants: low/medium/high/impossible
require_once DVWA_WEB_PAGE_TO_ROOT . "vulnerabilities/fi/source/{$vulnerabilityFile}";
if( isset( $file ) ) include( $file );     // $file was set in source/low.php: $file = $_GET['page'];
dvwaHtmlEcho( $page );                     // $page['body'] holds $html built in the included file
```

Work:

1. **Resolve include targets.** Constant strings, `define()` constants (`DVWA_WEB_PAGE_TO_ROOT`),
   `__DIR__`/`dirname(__FILE__)`, and interpolation of a variable whose possible values are a
   finite set of constants (the `switch` above). Resolve relative to the including file and to
   the project root; if a target set cannot be resolved, do nothing (no guessing by glob).
2. **Run the included file's top level in the includer's scope.** At the include point, the
   includer's variables flow into the included `{main}` and the included file's assignments
   flow back out. Each resolved target is one branch (a join over the switch's alternatives).
   Implement as a summary of the included `{main}` over its free variables (inputs) and the
   variables it assigns (outputs), so it composes with the existing summary machinery in
   `java_taint.JavaProject` rather than textual inlining. Guard recursion (`include_once`
   cycles) and cap depth (e.g. 8).
3. **Keep per-variant results.** A finding must say which included file the taint came from,
   so `fi/source/impossible.php` (allow-list `in_array($file, $configFileNames)`) stays clean
   while `low.php` (no check), `medium.php` (`str_replace` of `../` and `http://`, bypassable)
   and `high.php` (`fnmatch("file*", $file)`, bypassable with `file://`) are reported.
   `str_replace` removal of `../` must **not** count as a path sanitiser (it is the classic
   bypass `....//`). `fnmatch("file*")` is not a sanitiser for inclusion.
4. **Array fields through project functions.** `$page['body'] .= ... {$html} ...` then
   `dvwaHtmlEcho($page)`, which echoes `{$pPage['body']}` inside a heredoc. Check that field
   taint survives the call summary (it should; add a test if it does not).
5. Expected DVWA effect: fi 3/3; xss_r: low (no filter) and medium (`str_replace('<script>')`,
   not a sanitiser) and high (`preg_replace` of a `<s.c.r.i.p.t` pattern, not a sanitiser) hit,
   impossible (`htmlspecialchars`) stays clean. That needs the scorer decision above.

Probes: `tests/probes/php/include/vulnerable/` (index.php + source variant setting a variable
from `$_GET`, sink in index.php) and `.../safe/` (same layout, allow-list in the variant). Also
a safe probe where the include path is not resolvable (no finding, no crash).

Precision check: the PHP SARD suites (`NIST-SARD-PHP`, `SARD-PHP-2022`) and every other PHP
target in the gate must not lose precision.

## E2. Session values set from the request (medium)

`$_SESSION` is a source only with `--local-sources` (`opensast/packs/php/web.toml`, the
`local = true` superglobal). That default is right: most session values are set by the server.
DVWA's `sqli/source/high.php` reads `$_SESSION['id']`, which `sqli/session-input.php:12` sets
from `$_POST['id']`.

- Add a project-wide pre-pass: collect `$_SESSION['<constant key>'] = <expr>` assignments whose
  value is request-tainted (run after summaries so the taint is known). Reads of the **same
  constant key** anywhere in the project become a source labelled
  `session value set from request data (file:line)`, confidence medium.
- Keys assigned only from server values stay non-sources. Dynamic keys are ignored.
- The same mechanism should later cover Python `session[...]` (Flask) and Java
  `session.setAttribute`; do PHP first.
- Probes: vulnerable (set from `$_POST` in one file, used in SQL in another) and safe (set from
  a database id or `(int)` cast).
- Done when DVWA sqli is 3/3 and no new finding appears in the other PHP gate targets without a
  written justification.

## E3. HTML output contexts through heredocs and helpers (small, part of E1)

DVWA builds pages in heredocs (`<<<EOT ... {$html} ... EOT`) and in `"...{$pPage['body']}..."`.
Make sure heredoc and nowdoc interpolation is lowered like double-quoted strings (nowdoc has no
interpolation) and that the URL-attribute and script contexts already in `php_taint.py`
(`URL_ATTR`, `SCRIPT_OPEN`) apply inside heredocs. Add tests for both.

## E4. Second-order (stored) flows through a database table (large)

Plan Part 3 item 8. DVWA `xss_s/source/low.php` inserts `$message` and `$name` into
`guestbook` after only `mysqli_real_escape_string` (SQL escaping, not HTML escaping);
`dvwaGuestbook()` in `dvwa/includes/dvwaPage.inc.php` selects `name, comment FROM guestbook`
and returns them unescaped except at the impossible level (`htmlspecialchars`).

- Parse table and column names from constant SQL text at `INSERT`/`UPDATE` sinks (simple
  `INSERT INTO t (c1, c2) VALUES (...)` and `UPDATE t SET c = ...` forms only).
- Record per (table, column) which taint kinds reached it **and which encodings were applied**
  (SQL escaping removes `sql` but keeps `xss`).
- Rows read with `SELECT` of those columns from that table (`mysqli_fetch_*`, `PDOStatement::fetch*`)
  become a `stored` source at medium confidence carrying the remaining kinds, labelled
  `stored data from table.column (written at file:line)`.
- Only report when the write and the read are both in the project. No ORM in the first version.
- DVWA effect: xss_s low hit; medium (`htmlspecialchars` on message, but `name` only loses
  `<script>`) hit through `name`; high (`preg_replace` on name) hit; impossible clean.
- Precision risk is real: run the gate and the PHP SARD suites, and keep it off for tables whose
  read sites already encode.

## E5. DOM XSS in inline JavaScript (medium)

`xss_d/index.php:51-53` contains, inside a PHP string, a `<script>` block that does
`document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>")` with
`lang` taken from `document.location.href`. The labels sit on `xss_d/source/*.php`, which
only restrict the **server** parameter (low: nothing; medium: rejects `<script`; high:
`switch` allow-list), and none of them can stop a fragment-based payload.

- Extract inline `<script>` blocks from PHP/HTML string literals and heredocs (and from `.html`
  / template files), with line mapping back to the host file, and run the JavaScript engine's
  DOM rules on them (`location.*` sources, `document.write`/`innerHTML` sinks).
- This finds the real bug in `index.php`. Crediting the `source/*.php` labels is only possible
  if the owner agrees a finding in `index.php` covers them (see the scorer decision); do not
  attribute it to files the flow never touches.

## E6. Unrestricted file upload, CWE-434 (medium, new rule)

New rule `SAST-UPLOAD-001 unrestricted-file-upload` (map CWE-434, OWASP A04:2021/A06:2025,
WSTG-BUSL-09). Report a `move_uploaded_file($_FILES[x]['tmp_name'], $dest)` (and framework
equivalents later: Laravel `store`/`move`, Express `multer` with `originalname`, Spring
`transferTo`) when **all** of:

- the destination name keeps the client's extension (derived from `$_FILES[x]['name']`,
  including through `basename()`), and
- there is no extension allow-list on the final name (`in_array(strtolower(pathinfo(...,
  PATHINFO_EXTENSION)), [...])` or equality checks against fixed extensions), and
- the file is not re-encoded (`imagecreatefrom*` + `image*` write) or renamed to a
  server-chosen name (`md5(uniqid())`, `random_bytes`) with a fixed extension.

A check on `$_FILES[x]['type']` (client-supplied MIME, DVWA medium) is **not** a protection.
DVWA high checks the extension and `getimagesize()`; it is exploitable only with another bug
(file inclusion), so this rule will correctly stay quiet there: expected 2/3, impossible clean.

## E7. Missing CSRF protection, CWE-352 (medium, new rule)

This is also plan item 2.3 CSRF-001. Report a state-changing request handler with no CSRF
defence:

- **state-changing:** a request parameter reaches an `UPDATE`/`INSERT`/`DELETE` SQL sink, a
  password change, or a file write; for frameworks, a route with method POST/PUT/PATCH/DELETE
  (`opensast/routes/`); GET handlers that change state are reported with higher severity;
- **defence:** a token check (`checkToken`, `hash_equals($_SESSION[..token..], ...)`,
  `csrf_token`, `verify_csrf`, framework middleware such as Laravel `VerifyCsrfToken`, Django
  `CsrfViewMiddleware`, Express `csurf`, Spring Security without `csrf().disable()`),
  or `SameSite=Strict` session cookies set in the project.
- A `Referer`/`Origin` substring check (`stripos($_SERVER['HTTP_REFERER'], $_SERVER['SERVER_NAME'])`,
  DVWA medium) is reported as weak, not as protection.
- DVWA effect: low and medium hit; high uses `checkToken` (its weakness is token theft through
  XSS, not visible statically), so 2/3; impossible clean. The route-level version must be
  measured on DVNA, NodeGoat, JuiceShop and RailsGoat before it ships (plan item 4: add their
  access-control and CSRF labels first).

## E8. Predictable session or token values, CWE-330 (small, new rule or extend SAST-CRYPTO-003)

Report a value sent to the client as a session-like cookie (`setcookie`/`header('Set-Cookie')`
with a name matching `sess|token|auth|id`) or stored as a reset/auth token when it is derived
**only** from predictable inputs: a counter (`++`, `+ 1` on a stored value), `time()`,
`microtime()`, `uniqid()` without `more_entropy`, `date()`, or a hash (`md5`, `sha1`) of those.
Any component from `random_bytes`, `random_int`, `openssl_random_pseudo_bytes`, or
`bin2hex(random_bytes())` makes it unpredictable for this rule (weak PRNGs such as `mt_rand`
stay with SAST-CRYPTO-003).

Implement as a value-origin analysis (a `predictable` taint kind with those sources and the
random functions as sanitisers) rather than regex, so `md5(counter)` (DVWA high) is caught.
DVWA effect: low (counter), medium (`time()`), high (`md5(counter)`) hit; impossible
(`bin2hex(random_bytes(20))`) stays clean: expected 3/3.

## E9. Missing brute-force protection outside route frameworks, CWE-307 (medium)

`SAST-RATE-001` exists for framework routes (`opensast/routes/`). DVWA has plain PHP pages.
Extend it (or add a PHP-level check) for a **credential check**: a query that selects from a
users table with a password value (`md5($pass)`, `password_verify`, `password_hash` compare)
or a framework login call, with no failed-attempt state in the same handler or its callees
(a counter column such as `failed_login`, a lockout time, a rate-limit call or middleware,
a CAPTCHA check).

- `sleep()` on failure (DVWA medium `sleep(2)`, high `sleep(rand(0,3))`) slows one attacker
  thread but is not lockout: report it with a note.
- DVWA effect: 3/3 with impossible (`failed_login`/`lockout_time`) clean. Measure on PyGoat,
  DVNA and RailsGoat for noise before shipping.

---

## Other engine work already in the plan (check status before starting)

These are in `docs/NEXT_RUN.md`; confirm each is still open (some 1.x items were fixed in later
sessions) and take them after E0-E9, in this order:

1. **Performance (1.6):** worklist summaries instead of fixed rounds (`MAX_SUMMARY_ROUNDS`),
   `--jobs` for parse/lowering, an incremental `--cache`. Juliet Java must work as one project
   without `"split"` in `bench/corpus.json`. The `--log-file` timing table
   (`opensast/progress.py`) shows where time goes.
2. **Correctness debts (1.7):** lambdas and local functions in the C# and Java frontends
   (port `closure()` from `lower_js.py`), the 19 broad `except Exception` blocks, unused
   suppression comments.
3. **Part 3 items 1, 2, 4, 5, 6, 9:** function values in the IL (`FuncRef`) for callbacks and
   decorators; a global field store across methods (Juliet variants 68 and 75); HTML output
   contexts in templates (Jinja2, ERB, Razor, Blade, EJS, Handlebars, Thymeleaf, JSP);
   JavaScript typing without annotations; schema validators as field-level sanitisers (Zod,
   Joi, Pydantic, Bean Validation, Laravel rules); guard facts centralised in the solver.
   Item 7 ("new parsed languages") is partly stale: Go and C now have tree-sitter engines.
4. **Low benchmark scores to explain:** Juliet C/C++ recall 0.105 (sources from sockets, files
   and the environment); GoVWA recall 0.167; DSVW precision 0.647; JuiceShop precision 0.696;
   NIST SARD PHP recall 0.59. Start each with a per-CWE breakdown of misses and false
   positives, then pick fixes with a probe pair each.

## What to report back

For each item: what changed (files), the probes and tests added, DVWA per-category before and
after, the default gate result (every target's score and precision, before and after), and
anything you chose not to do and why. Update the status section of `docs/NEXT_RUN.md`. Do not
commit.
