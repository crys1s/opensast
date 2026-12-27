# Precision on code we never tuned on

Measured four times, from 24 to 26 December 2026. The benchmark scores in documentation.md come from apps the rules
were developed against. This page is the other number: what a team sees when it scans its own code for the first time.

A fifth set followed on 27 December; see "Set 5" below.

**A finding rated HIGH can now be believed; the list as a whole is still mostly wrong. Use OpenSAST in report-only mode.**
In set 4 a user would have seen 9 HIGH and CRITICAL findings, 8 of them real (89%), all from one rule. That is what rating by
record does (see below). Underneath, the rules did not get better at judging impact: of the 355 findings with a high
*impact*, 21 were real (6%). What to do about it is in [ROADMAP.md](ROADMAP.md).

| Set 4: 21 unseen projects, frozen tree `dd5b2586` | Findings | Real | Minor | Wrong |
|---|---|---|---|---|
| **Shown as HIGH or CRITICAL** | **9** | **8 (89%)** | 0 | 1 |
| HIGH or CRITICAL by impact (compare with the sets below) | 355 | 21 (6%) | 35 (10%) | 299 (84%) |
| The same, counted once per project, rule and reason | 215 | 14 (7%) | 27 (13%) | 174 (81%) |
| MEDIUM by impact | 169 | 1 | 79 | 89 |

A 22nd project was drawn but did not finish within 20 minutes, so it is not in the numbers. Nine projects had no
finding of high impact.

| Unseen projects | Set 1 (15) | Set 2 (15) | Set 2 without one project | **Set 3 (28)** |
|---|---|---|---|---|
| Scanner tree | `043b9100` | `71e31c7a` | same | `7c3c5dc7` |
| HIGH and CRITICAL findings | 113 | 412 | 35 | **146** |
| Real | 9 (8%) | 13 (3%) | 13 (37%) | **6 (4%)** |
| Minor | 22 (19%) | 15 (4%) | 15 (43%) | **20 (14%)** |
| Wrong | 82 (73%) | 384 (93%) | 7 (20%) | **120 (82%)** |

17 of the 28 projects in set 3 had no HIGH or CRITICAL finding at all, and four projects made 120 of the 146. Counted
once per project, rule and reason, it is 6 real of 50.

The causes found in sets 1 and 2 were fixed before the next set was drawn. Afterwards the same projects looked
good (412 down to 22, 113 to 29, nothing real lost), and the next unseen set did not. **A set that was used for
fixing says nothing about new code.**

## Audit of 27 December

The causes of wrong findings were collected on 93 project trees, fixed, and the frozen scanner was then run on projects never used before.
Only the number of findings with a high impact is compared; **these findings were not judged one by one**, so this is not a new precision figure.

| Findings of high impact | Before | After |
|---|---|---|
| 93 trees the causes came from | 610 | 296 (-51%) |
| **45 new projects** | 225 | **215 (-4%)** |
| **10 more new projects, after the last additions** | 50 | **49** |

On the 79 judged projects no real finding was lost. One project holds 133 of the 215. 66 of those came from a Django middleware the scanner did
not recognise; with that fixed the 45 have 150, but by then they had been used for fixing and no longer count.

The lesson is the one of the sets below: a fix helps the few projects that have that cause, and the next project has another one.

## How it was measured

- Sets 1 and 2: 15 public repositories each, drawn at random from GitHub search (fixed seeds, by language, 150 to 4,000 stars,
  licensed, pushed since June 2026): 3 Python, 2 JavaScript, 2 TypeScript, 2 Java, 2 PHP, 1 Ruby and three of
  Go and C#.
- The scanner was frozen first (the trees above), then the repositories were opened. No rule was changed because
  of them before the numbers were taken.
- Every HIGH and CRITICAL finding was judged by reading the code around it, and further away where the verdict
  depended on it. MEDIUM: in set 1 a seeded sample, 65 of 105, at most 4 per rule; in sets 2 and 3 all of them (53 and 172).
- Set 3: 18 repositories drawn the same way (seed 20261231). They were mostly libraries, so ten more came from a second draw
  of projects that call themselves self-hosted (seed 20270101), scanned with the same frozen scanner.
- One reader (the AI assistant that also wrote the fixes), not two, and nothing was run. The verdicts have not
  been checked by a person. A few projects hold most findings (four have 91 of the 113 in set 1), so a
  rule's number can rest on one project.
- This says nothing about what the scanner missed: that is [RECALL.md](RECALL.md).

*Real*: act on it. *Minor*: the statement is right, but it is a test, a sample, an opt-in setting or fixed by a
protocol, so HIGH is the wrong rating. *Wrong*: the claim does not hold.

- Set 4: 22 repositories (seed 20270201), 12 drawn among projects that call themselves self-hosted, judged by impact: HIGH, CRITICAL and
  MEDIUM, all of them. The same single reader; no person has checked a sample yet.
  A second look at six disputed verdicts during the AI triage sample found three of them wrong (two flaws missed, one real too many). The
  tables keep the original verdicts; the number of real ones would go from 21 to 22.

### Set 4

| Rule (HIGH and CRITICAL by impact) | Findings | Projects | Real | Minor | Wrong |
|---|---|---|---|---|---|
| SAST-ACL-001 missing authentication | 148 | 2 | 0 | 0 | 148 |
| SAST-PATH-001 path traversal | 104 | 8 | 10 | 8 | 86 |
| SAST-SQLI-001 SQL injection | 31 | 2 | 0 | 0 | 31 |
| SAST-SSRF-001 server fetches a chosen address | 26 | 5 | 2 | 5 | 19 |
| SAST-SECRET-001 hard-coded secret | 13 | 7 | 0 | 7 | 6 |
| SAST-INTEG-001 installer piped to a shell | 9 | 2 | 8 | 0 | 1 |
| SAST-XSS-001 | 6 | 3 | 0 | 2 | 4 |
| SAST-SECRET-003 private key | 6 | 1 | 0 | 6 | 0 |
| SAST-SECRET-004 default password | 4 | 3 | 1 | 1 | 2 |
| 5 other rules | 8 | 3 | 0 | 6 | 2 |
| **All** | **355** | | **21** | **35** | **299** |

### Set 3

| Rule (HIGH and CRITICAL) | Findings | Real | Minor | Wrong |
|---|---|---|---|---|
| SAST-PATH-001 path traversal | 42 | 0 | 6 | 36 |
| SAST-SECRET-001 hard-coded secret | 37 | 1 | 4 | 32 |
| SAST-ACL-001 missing authentication | 29 | 1 | 0 | 28 |
| SAST-XSS-001 | 11 | 0 | 0 | 11 |
| SAST-SSRF-001 server fetches a chosen address | 6 | 3 | 3 | 0 |
| SAST-CMDI-001 command injection | 4 | 0 | 0 | 4 |
| SAST-CRYPTO-004 certificate checks off | 3 | 0 | 3 | 0 |
| SAST-INTEG-001 installer piped to a shell | 2 | 1 | 0 | 1 |
| 8 other rules | 12 | 0 | 4 | 8 |
| **All** | **146** | **6** | **20** | **120** |

MEDIUM, all 172: 2 real, 39 minor, 131 wrong. 48 of the wrong ones are one generated build script, 23 are SQL in
command-line scripts.

Again the engine's own confidence did not help: 2 of 53 real at HIGH confidence, 4 of 93 at MEDIUM.

### Set 2, without the one project

| Rule (HIGH and CRITICAL) | Findings | Real | Minor | Wrong |
|---|---|---|---|---|
| SAST-INTEG-001 installer piped to a shell | 12 | 12 | 0 | 0 |
| SAST-SECRET-001 hard-coded secret | 9 | 1 | 5 | 3 |
| SAST-XSS-001 | 7 | 0 | 6 | 1 |
| SAST-SECRET-003 private key | 2 | 0 | 2 | 0 |
| SAST-CRYPTO-004 / JWT-002 | 1 each | 0 | 1 each | 0 |
| SAST-DESIGN-001 / MEM-009 / SSRF-001 | 1 each | 0 | 0 | 1 each |
| **All** | **35** | **13** | **15** | **7** |

MEDIUM, all 53: 13 real, 22 minor, 18 wrong.

### Set 1

| Rule (HIGH and CRITICAL) | Findings | Real | Minor | Wrong |
|---|---|---|---|---|
| SAST-SECRET-001 hard-coded secret | 24 | 1 | 7 | 16 |
| SAST-PATH-001 path traversal | 22 | 2 | 0 | 20 |
| SAST-ACL-001 missing authentication | 18 | 0 | 0 | 18 |
| SAST-SECRET-004 default password | 9 | 3 | 2 | 4 |
| SAST-DEP-001 vulnerable dependency | 8 | 0 | 1 | 7 |
| SAST-XSS-001 | 8 | 0 | 0 | 8 |
| SAST-CRYPTO-004 certificate checks off | 7 | 1 | 6 | 0 |
| SAST-SECRET-003 private key | 6 | 0 | 2 | 4 |
| SAST-DESIGN-001 upload name | 3 | 0 | 0 | 3 |
| SAST-INTEG-001, SAST-CRYPTO-002 | 2 each | 1, 0 | 1, 2 | 0 |
| SAST-CRYPTO-015 / CODE-001 / INCL-001 / REFL-001 | 1 each | 1 / 0 / 0 / 0 | 0 / 1 / 0 / 0 | 0 / 0 / 1 / 1 |
| **All** | **113** | **9** | **22** | **82** |

MEDIUM sample: 15 real, 9 minor, 41 wrong of 65. SAST-PRIV-001 (4 of 4) and SAST-STORE-001 (3 of 4) did well;
SAST-CRYPTO-001, CRYPTO-010, CRLF-001, NET-001, REDIR-001 and WEB-001 were wrong 4 times out of 4 each.

The engine's own confidence did not separate good from bad: 9% real at HIGH confidence, 8% at MEDIUM.

## May a rule fail a build?

A rule needs at least 10 judged HIGH findings, 80% or more *real*, and a real one in at least 3 unseen projects.

| Rule, all four sets | Findings | Real | Projects with a finding | with a real one |
|---|---|---|---|---|
| SAST-INTEG-001 installer piped to a shell | 25 | 22 (88%) | 7 | 6 |
| SAST-SSRF-001 | 38 | 5 | 13 | 4 |
| SAST-SECRET-004 default password | 15 | 4 | 8 | 3 |
| SAST-SECRET-001 hard-coded secret | 84 | 3 | 22 | 3 |
| SAST-PATH-001 path traversal | 538 | 12 | 18 | 4 |
| SAST-ACL-001 missing authentication | 195 | 1 | 7 | 1 |
| SAST-XSS-001 | 32 | 0 | 13 | 0 |
| SAST-SQLI-001 | 31 | 0 | 2 | 0 |

**Enforced since 25 December 2026:** these counts are in `opensast/rule_record.toml`, and a rule that does not meet the bar
is rated MEDIUM at most, with its `impact` beside it. On the 28 projects of set 3 that turns 146 HIGH and CRITICAL
findings into 2 (one real, one wrong); the other 5 real ones are now MEDIUM with impact high or critical. The findings themselves are the
same, so this makes a HIGH believable; it does not make the list any more right.

**Only SAST-INTEG-001 meets it.** It held in set 4 (8 of 9), the first set drawn after the bar was set. Many of its findings
are the same line in several files of one project. The others are far below the bar; the ones rewritten because of set 4
start over with set 5 (`counts_from`).

## Why they were wrong in set 4

204 of the 299 are a check that was not recognised, 80 a value the attacker does not choose, 9 text that looks like a secret.

| Findings | Cause | Now |
|---|---|---|
| 148 | Access checks inside the route's handler (`const denied = need(c, "x"); if (denied) return denied;`) or in an unnamed `app.use("/api/*", …)` | Followed into the helper; an answer nobody looks at still counts as no check |
| 29 | The path an upload library gave a file (`req.file.path`) counted as the client's | Known to be the server's own; the client's file name is not |
| 33 | SQLAlchemy query objects taken for SQL text, and `Depends(get_db)` for request data | Objects are safe, `text()` inside them is still a sink; dependencies that hand request data on are still followed |
| 24 | Patterns outside a fixed list of samples (dates, ids), capture groups, `replace(/[^a-z0-9]/g, "_")`, checks in the same expression | The characters a pattern lets through are worked out from the pattern |
| 13 | A lookup in the project's own fixed catalogue (`if (CATALOGUE.get(id) == null) return`) | Such a map now counts as an allow-list |
| 26 (MEDIUM) | SAST-ACL-003: 34 judged over all sets, none real | Coverage tier: only with `--profile coverage` |

After the fixes 59 of the 299 wrong ones are left on the same projects, and 20 of the 21 real ones. The one that went was
found for a wrong reason: the engine blamed the database connection, while the real path is an id stored by an earlier
request, which it does not follow. As with the other sets this says nothing about new code; set 4 is spent too.

## Why they were wrong in set 3

140 of the 146 were not worth acting on. The mechanisms marked * were reproduced with a file of a few lines.

| Findings | Cause | Example |
|---|---|---|
| 29 | **A check in the project's own function or list is not understood** * | `if (!name_ok($name)) { …; break; }`: the same pattern written in place is understood. Also `array_key_exists`, `isset($allowed[$x])`, a `path.relative()` check that throws, a hand-written HTML escape in JavaScript |
| 25 | **The guard of a route is not seen** * | 20: `async (req: Request<{…}>, res) => {`, where the type argument was read as the handler's body. 5: a wrapper, `Depends(require_api_token)`, `notFound()` |
| 34 | **Text that only looks like a secret** * | 26 translated labels (`"newPassword": "Neues Passwort"`) in a file whose name the exception does not cover; folder paths and section names |
| 18 | **A value the attacker does not choose** * | A temporary file's own name counts as request data once an upload was written to it |
| 9 | **The sink does not do what the rule thinks** * | `var_export($x, true)` prints nothing; a reply declared as JSON is not HTML; `page.evaluate` is not XPath |
| 4 | **A route that does not exist** | Laravel's `except` list |
| 21 | **True, but not HIGH** | Opt-in settings, published keys, tests and samples (3, one of them made up), one folder up with a random name |

**What lies behind it.** These are the same kinds of cause as in sets 1 and 2; only their shape changes. Three habits keep
bringing them back:

1. *The engine assumes the worst about what it cannot read.* A helper it does not understand counts as no check, and
   the finding still says HIGH and "without sanitisation".
2. *Fixes covered the example.* Labels and guards were both fixed after set 1, by file name and by a list of words.
3. *HIGH comes with the rule, not with evidence.* A rule that was never right on unseen code (XSS, 0 of 26) has the
   same rating as one that is right 88% of the time.

If the four largest mechanisms were gone (own checks, type arguments, labels and names, temporary files: 98 findings)
and nothing else changed, 48 findings would be left, 6 of them real (13%).

## Set 5: 16 unseen projects, 27 December 2026

866,000 lines. The scanner (`7e13efe`) reported 153 causes of high impact: **4 real, 22 minor, 127 wrong.** Then the main
causes were fixed, each with a safe and a vulnerable example (`tests/probes/round6`, `test_routes`, `test_secrets`):

| Wrong | Cause | Now |
|---|---|---|
| 51 | Words in a translation file, some written as `\uXXXX` | Skipped by the file's name; a real token in it is still reported |
| 10 | A file name read from a stored record, which the request only picked by its id | The record is not request data; `getFilePath(id)` still is |
| 10 | Go replies that are plain text by their type or by how they start | Not a page |
| 11 | A Python helper that returns `redirect(...)` or a finished reply, taken for HTML | Judged where the reply is built |
| 6 | Laravel groups: `function (): void {`, or a route file that `bootstrap/app.php` loads | The group's login check counts |
| 4 | Next.js handlers that answer 401, themselves or through a function of the same file | A check, if the handler acts on the answer |
| 5 | C#: `new StreamReader(request.Body)` as a path, the expiry time of a JWT as a guessable token | Not reported |

On the same 16 projects **97 of the 127 are gone, and all 4 real and 22 minor ones are still reported.** One project took 173 s
because of a readable webpack bundle; it now takes 25 s. These projects taught the fixes, so this is no forecast for new code: on the 80
projects of sets 1 to 4, scanned before and after, only 6 more judged wrong findings went away. All 78 real ones there are still reported.

What is left (30): SQL whose changing parts are checked against a list or bound (7), addresses the attacker does not choose (5), replies
that are not pages or are escaped (5), stored paths in another form (3), database lookups (3), actions that are public on purpose (3), names of
settings that look like passwords (3), and one other path.

## Why they were wrong in sets 1 and 2, and what was done

| Findings | Cause | Now |
|---|---|---|
| **Set 2** | | |
| 370 | A tool call to a local MCP server (`setRequestHandler(..., (request) => ...)`) was read as an HTTP request | Reading the file or address it is given is a tool's job; commands, code and SQL built from it are still reported |
| 5 | In the same project: the code from a sign-in callback goes into the *body* of a request to a fixed address | Open |
| 9 | Single cases: an event handler name, `user:pass@` in a help text, a commented-out default, the entries of a folder taken for uploads, `delete` in the function above, a wrapper around `fetch`, a token *address* (2), a page showing the visitor's own host name | Fixed, except the last |
| 15 minor | Example code, test keys, databases that live for one CI run | Examples are MEDIUM at most, CI databases LOW |
| **Set 1** | | |
| 17 | ASP.NET guard written as `[TypeFilter(typeof(SomeAuthAttribute))]` | Read as a guard when the name says so, as are own attributes and helpers such as `_check_auth(request)` |
| 15 | `filter_var($email, FILTER_VALIDATE_EMAIL)` was not taken as a check for file paths | A valid address cannot leave the folder; `FILTER_SANITIZE_EMAIL` still can |
| 7 | A version *range* in `package.json` although the lock file has the fixed version | The nearest lock file decides; development-only packages are MEDIUM |
| 7 | Placeholders: `%SECRET:name%`, `$$VARIABLE` | Skipped |
| 12 | Names and labels: event names, translations, alphabets, `REPLACE_ME`, minified editor files | Skipped; a value that asks to be replaced is LOW |
| 4 | A page the app rendered itself counts as request data | Open |

The other 20 in set 1 were single cases: test code (now LOW), desktop forms, an allow-list on the same line.

Checking a finding of set 1 showed one more: the containment check that the .NET, Python and Node guides recommend,
`full == root || full.StartsWith(root + separator, comparison)`, was not understood, so a fixed path traversal kept
being reported. It is now, in every engine that shares the solver.

Two things these fixes got wrong on the way, both caught on the apps we know and both with a test now: a hash
helper (`Md5Sum(text)`) lost its rating although passwords go through it, and a hard-coded Rails key was skipped.

## Pilot: a baseline, then newer commits

Five more random repositories (another seed). A baseline was written at an older commit (up to 40 back), then
later commits were scanned with `--baseline ... --fail-on high`, as a pipeline would.

| | |
|---|---|
| Findings accepted into the five baselines | 385, 42 of them HIGH or CRITICAL |
| Later commits scanned | 19 |
| Would have passed | 18 |
| Would have failed | 1, with 3 HIGH findings, all wrong: the handlers call `_check_auth(request)` (recognised since) |
| Scan time, five to twelve scans at once | 7 to 95 s; alone, the two slowest took 40 s and 67 s |

The baseline does its job: no old HIGH finding came back as new in up to 40 commits. Two of the five
projects are slow for their size: a 1 MB Java library (generic methods in the Java engine) and a Python
project with one file of 10,000 lines. In set 2 it was a JavaScript project with a 5,000-line server file (147 s).

## Repeating it

Sets 1 to 5 and the pilot are **spent**: once a rule is changed because of these findings, these projects no longer count as
unseen. Draw new ones with a new seed. The clones, reports and a verdict with a reason per finding are outside
the repository, in `%USERPROFILE%\opensast-bench\holdout`, `...\holdout2`, `...\holdout3`, `...\holdout3web`, `...\holdout4`, `...\holdout5` and `...\pilot`. They stay there because some
real findings may be unknown to those projects' maintainers.
