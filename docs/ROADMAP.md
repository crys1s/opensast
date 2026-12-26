# Roadmap to a mature scanner

Written 25 December 2026 from three rounds of measurement on 58 unseen projects ([PRECISION.md](PRECISION.md)).
[NEXT_RUN.md](NEXT_RUN.md) keeps the history and the older backlog; the order of work is decided here.

**Where it stands:** good at reading code and quick to run, not yet trustworthy as a gate. In the last round 6 of 146
HIGH and CRITICAL findings were worth acting on. Removing the four largest causes would leave 6 of 48 (13%), so
fixing causes is not enough: a rule also has to *earn* its HIGH rating.

## Rules to work by

1. **HIGH is earned.** A new or unproven rule reports MEDIUM at most. It becomes HIGH, and may fail a build, with
   10 or more judged findings, 80% or more real, and a real one in at least 3 unseen projects. It loses the rating when a
   later round puts it under 80%. A rule whose checks were rewritten starts over (`counts_from`): old sets then count
   neither for it nor against it.
2. **Fix the mechanism, not the example.** Translated labels were fixed after set 1 and made 26 false findings in
   set 3, because the fix looked at file names. A fix names the mechanism and covers its variants: written in place, in a
   helper, in a helper in another file, in a wrapper, as a declaration.
3. **Every fix has twins.** One safe and one vulnerable example per variant, so that less noise never means missed flaws.
4. **Freeze, then look.** Draw, freeze the scanner, judge, publish the number, and only then change rules. That set is then spent.
5. **One problem, one finding.** The same rule for the same reason in one project is one entry with a list of places.
6. **Say what was not understood.** When a value passes through a check or a helper the engine cannot read, the finding
   says so and is MEDIUM.
7. **Count both ways.** Each release states how much of what it reports is right *and* how many known flaws it finds.
8. **Two readers.** A person checks at least a sample of the verdicts. So far one AI assistant judged them all.

## Steps, in order

| # | Step | Done when |
|---|---|---|
| 1 | **Done 25 December 2026. Rule record and HIGH by merit** (rules 1 and 6). `opensast/rule_record.toml` holds judged / real / projects per rule; unproven rules are capped at MEDIUM and carry their `impact` | `tests/test_record.py` fails when a finding is HIGH without the record |
| 2 | **Understand checks in the project's own functions**: a helper that returns true or false, one that throws, a fixed list (`isset`, `array_key_exists`, `in_array`), a hand-written HTML escape in JavaScript | The small examples behind [PRECISION.md](PRECISION.md) (set 3) are quiet, their vulnerable twins still reported |
| 3 | **Routes**: Express handlers with type arguments, a check inside a wrapper, `Depends(require_api_token)`, `notFound()` as a refusal, Laravel's `except` and `only` | Same, plus the route list shows those guards |
| 4 | **Values the attacker does not choose**: names of temporary files, PHP's `tmp_name`, `var_export(…, true)`, replies declared as JSON | Same |
| 5 | **Secrets**: judge the value, not the file name. Words, labels, paths and section names are not secrets | Same, plus labels in a file with any name |
| 6 | **Group repeated findings** (rule 5) in all report formats, baselines included | A project with 20 cases of one cause shows one entry |
| 7 | **Set 4**: 20 or more unseen projects, at least 10 of them deployed applications, a person re-judges 30 findings | Numbers in PRECISION.md, agreement between the readers stated |
| 8 | **Recall**: 30 published advisories with a fix commit, scanned before and after the fix | Found / missed / still reported after the fix, per type of flaw |
| 9 | **AI triage on the judged findings**. 961 verdicts exist. Needs the owner's budget; never run on a live model so far | Share of real findings kept and of wrong ones removed, with the cost per finding |
| 10 | **Speed**: Java generics, files of 5,000 lines and more (the slowest of the last 28 projects took 133 s with others running beside it) | No project of up to 1,000 files over 60 s |
| 11 | **Coverage**: MCP servers as entry points, then Vue, Svelte, Razor and JSP | Each ships with a measured round, not only with probes |
| 12 | **Release basics**: change log, security policy, contribution guide, signed packages, CI on every branch, `rules-internal/semgrep/` removed with its history before anything is public | A stranger can install, verify and report a problem |

Judge set 4 by **impact**, not severity: a capped rule can only earn HIGH from the findings it would have rated HIGH.
`python -m bench.rule_record` turns the verdicts into the record.

Steps 1 to 6 change what is reported. Step 7 is the first honest look at the result.

## Stages

| Stage | A team can use it to | Enter it when (measured on unseen projects) |
|---|---|---|
| **Now: report only** | Read a list, expect most HIGH findings to be wrong | |
| **Advisory** | Show findings on a pull request | 50% or more of HIGH and CRITICAL real; half of the known advisories in supported frameworks found |
| **Gate** | Fail a build on new HIGH findings | 80% or more real in two rounds in a row; fewer than 1 wrong failure per 50 changes in a pilot of 200 or more; two readers |
| **1.0** | Rely on it | Gate level held over two releases; rule ids, settings and report formats stable; recall published per language; step 12 done |

The percentages are our proposal, not an industry standard. They are the owner's to change.
