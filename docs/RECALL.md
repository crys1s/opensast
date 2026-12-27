# Recall: does it find published flaws?

Measured 26 December 2026. [PRECISION.md](PRECISION.md) says how much of what OpenSAST reports is right. This page says how much it misses.

**In mature open-source projects it misses nearly all of them.** Of 23 published advisories whose code it could scan, a normal
scan pointed at 1 and the broad profile (`--profile coverage`) at 2 more.

| 30 advisories | Number |
|---|---|
| Fix commit is not the fix, so nothing to compare | 2 |
| Scan did not finish (5 minutes, or 2.5 GB of memory) | 5 |
| **Scanned** | **23** |
| Found by a normal scan | **1 (4%)** |
| Found only with `--profile coverage`, at low confidence and among many others | 2 (9%) |
| Missed | 20 (87%) |

With the broad profile 3 of the 23 did not finish, so its number can be a little too low.

The one from the normal scan is gone in the fixed version. **The two from the broad profile are still reported after the fix**:
the scanner points at the right line but does not recognise the check that was added.

## By type of flaw

| Type | Scanned | Normal scan | Broad profile | What the flaw was |
|---|---|---|---|---|
| Missing or incomplete permission check | 6 | 0 | 0 | One action, record or caller the project's own permission model should have covered |
| HTML or CSS written unescaped | 4 | 0 | 0 | Inside a renderer, an editor or stored settings |
| Path or file | 4 | 0 | 2 | Values from a library's options or a remote page; two hand-written name checks with a gap |
| Code, SQL or shell text built from values | 3 | 0 | 0 | Parameters of a library or of a code generator |
| Sandbox escape | 2 | 0 | 0 | JavaScript objects leaking out of a sandbox |
| Redirect | 2 | 1 | 0 | Found: an allowed address compared with `startsWith` |
| Upload, server-side request | 2 | 0 | 0 | A field type and an address range missing from an existing check |

## Second round, 27 December 2026

Published flaws in 55 projects that were never used before, with the scanner before and after the engine audit. **Both found 2 of 55 (4%)**: a search
term put into SQL text and a setting put into a shell command, both at MEDIUM. As above, only a finding that names the flaw itself counts.
70 were drawn; the other 15 could not be downloaded.

Why the others were missed: most are a defence with a gap (an HTML cleaner, an address filter) or a flaw inside a library, where no request is
in sight. Three were of an ordinary kind and led to additions (a shell command built from a parameter, `eval()` in PHP, `recv_pyobj()`). They are found
now, and do not count, because the rules were written after reading them.

## What this means

- **Where it can help:** request data that reaches a query, a command, a path or a page in the same project, and checks known
  to be weak, such as a prefix comparison.
- **Where it cannot, today:** a permission check that is missing for one action, an existing check with one case too few, and
  flaws in libraries, where the dangerous value is a parameter and not a request. The broad profile covers part of the last group.
- A clean report is not evidence that an application is safe. Access control in particular needs a person or tests.
- Published advisories in well-known projects are a hard sample: simple flaws were found long ago. They say little about the flaws
  of an ordinary in-house application. The benchmark scores do not show that either, because rules were developed against them.

## What was done with it

- **New check (`SAST-ACL-002`):** a Rails permission filter that covers the form (`only: :new`) but not the action that saves it
  (`create`). It finds one of the 30, in code that was already read, so it does **not** count above. In 250 other
  controllers it reported nothing.
- **Scans that did not finish:** one project went from more than 5 minutes to 18 seconds (a generated table of 10,000 numbers was
  followed number by number), another now finishes within 5 minutes. Both flaws are still missed.
- Three advisory projects still do not finish within the limits.

## How it was measured

- 30 advisories drawn at random (seed 20270301) from the GitHub Advisory Database: reviewed, with a fix commit, in a supported language and
  about a flaw a source scan could in principle see. No project used in an earlier set. One draw was replaced because its
  language is not supported.
- The scanner was frozen before the code was opened. In large repositories only the package around the fix was scanned, so a flow
  that starts in another package cannot be found.
- *Found* means: a finding in the version before the fix that names the flaw itself, at a line the fix is about. Other findings in
  the same file do not count. One reader (the AI assistant that also wrote the fixes) decided; no person has checked it.
- 23 is a small number. It supports "most are missed", not a percentage per type.
