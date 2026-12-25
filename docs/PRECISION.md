# Precision on code we never tuned on

Measured twice, on 24 December 2026. The benchmark scores in documentation.md come from apps the rules were developed
against. This page is the other number: what a team sees when it scans its own code for the first time.

**Better than it was, not good enough to block a build. Use OpenSAST in report-only mode.** In the second set, 13 of
412 HIGH and CRITICAL findings were worth acting on (3%). One project made 377 of them, 370 through one
misread pattern; in the other 14 projects it was **13 of 35 (37%)**, 15 true but rated too high (43%), 7 wrong (20%).

| 15 unseen projects each | Set 1, scanner `043b9100` | Set 2, scanner `71e31c7a` | Set 2 without that project |
|---|---|---|---|
| HIGH and CRITICAL findings | 113 | 412 | 35 |
| Real | 9 (8%) | 13 (3%) | 13 (37%) |
| Minor | 22 (19%) | 15 (4%) | 15 (43%) |
| Wrong | 82 (73%) | 384 (93%) | 7 (20%) |

Between the two sets the causes found in set 1 were fixed. On the 14 projects, the scanner from before those fixes
reports 86 such findings, the one from after them 35, and none of the 51 that went was real.

What was left in set 2 is fixed as well now, so **both sets are spent**: 412 is down to 22 with all 13 real ones kept,
and set 1 from 113 to 29 with all 9 kept. Those are not measurements of unseen code. Only a third set would be one.

## How it was measured

- Each set: 15 public repositories drawn at random from GitHub search (fixed seeds, by language, 150 to 4,000 stars,
  licensed, pushed since June 2026): 3 Python, 2 JavaScript, 2 TypeScript, 2 Java, 2 PHP, 1 Ruby and three of
  Go and C#.
- The scanner was frozen first (the trees above), then the repositories were opened. No rule was changed because
  of them before the numbers were taken.
- Every HIGH and CRITICAL finding was judged by reading the code around it, and further away where the verdict
  depended on it. MEDIUM: in set 1 a seeded sample, 65 of 105, at most 4 per rule; in set 2 all 53.
- One reader (the AI assistant that also wrote the fixes), not two, and nothing was run. The verdicts have not
  been checked by a person. A few projects hold most findings (four have 91 of the 113 in set 1), so a
  rule's number can rest on one project.
- This says nothing about what the scanner missed.

*Real*: act on it. *Minor*: the statement is right, but it is a test, a sample, an opt-in setting or fixed by a
protocol, so HIGH is the wrong rating. *Wrong*: the claim does not hold.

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

A rule needs at least 10 judged HIGH findings from 3 or more unseen projects, with 80% or more *real*. **None
qualifies safely.** SAST-INTEG-001 meets it on paper (13 of 14 in 3 projects), but 10 of those are the same line in
ten Dockerfiles of one project; it needs another set. The others are below the bar or have too few to say.

## Why they were wrong, and what was done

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

Both sets and the pilot are **spent**: once a rule is changed because of these findings, these projects no longer count as
unseen. Draw new ones with a new seed. The clones, reports and a verdict with a reason per finding are outside
the repository, in `%USERPROFILE%\opensast-bench\holdout`, `...\holdout2` and `...\pilot`. They stay there because some
real findings may be unknown to those projects' maintainers.
