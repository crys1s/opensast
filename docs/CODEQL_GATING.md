# Gating the CodeQL model packs (13 November 2026, branch `claude/codeql-gating`)

Plan item 7.3b step 2, and the "TO REVISIT" note of `autonomous-v0.1`: the packs generated from
GitHub CodeQL's models-as-data (`opensast/packs/codeql/{java,csharp,javascript}`, MIT,
THIRD_PARTY.md) were loaded by default without a healthy-code measurement. They are no longer in
`%USERPROFILE%\opensast-bench\staging-packs` (NEXT_RUN.md's 12 November text is out of date): v0.1
moved them into the package, sinks on by default, sources behind `--codeql-sources`.

Done on a separate worktree and branch so it does not collide with the coverage-plan work in
`opensast-autonomous`. `bench/baseline.json` is read, never written, here.

## Measurements

All on the default engines of `autonomous` at `40936ee`, with the benchmark cache at
`%USERPROFILE%\opensast-bench`.

| Run | CodeQL sinks | CodeQL sources | Result |
|---|---|---|---|
| Healthy code: 10 Java, C# and JS projects (petclinic, jhipster, eShopOnWeb, CleanArchitecture, Humanizer, AutoMapper, express, fastify, koa, realworld) | on vs off | off | **identical finding sets** on all 10 (every finding, not only counts) |
| Same 10 projects | on | on vs off | **identical finding sets** |
| Default gate (11 apps, 8 healthy projects) | on | on | every score unchanged |
| Default gate (every run today) | on | off | every score unchanged |

commons-text and gson still time out (plan 1.6) and could not be measured.

So the CodeQL sinks and sources add no noise anywhere measured, and also no recall: none of the
benchmark apps or healthy projects use the libraries they model (Spring resources, Commons Exec,
OkHttp, Dapper, rimraf ...). The probes below show they do find what they model.

**Decision proposed:** keep the CodeQL sinks in the default tier (no measured cost). Keep the
CodeQL sources out of the default tier (no measured gain, and a source widens every sink); the
coverage tier (`--profile coverage`) already turns them on. No family needs routing to the
coverage tier on today's data; `System.Net.Http.StringContent` as an XSS sink (C#) is the one to
watch, since it is also the body of outbound requests.

## Probes

`tests/probes/codeql/{java,csharp,javascript}/{vulnerable,safe}` and `tests/test_codeql_packs.py`:
each `expect:` line is reported with the packs and **not** without them, and the safe twins are
clean.

| Family | Sink | Category |
|---|---|---|
| org.springframework | `new FileSystemResource(..)`, `new PathResource(..)` | path |
| org.apache (Commons Exec) | `CommandLine.parse(..)` | cmd |
| okhttp3 | `new Request(..)` | ssrf |
| Dapper | `SqlMapper.QueryFirstAsync(conn, sql)` and `conn.QueryFirstAsync(sql)` | sql |
| rimraf (JS) | `rimraf.sync(..)` | path |

## Engine changes (C#, `opensast/analyzers/csharp_taint.py`, `opensast/ir/lower_csharp.py`)

- **Extension methods.** `conn.QueryFirstAsync(sql)` is `SqlMapper.QueryFirstAsync(conn, sql)`:
  when a file imports the namespace of a static extension class (a name ending in `Extensions`,
  or one listed in `EXTENSION_TYPES`, today `Dapper.SqlMapper`) and every sink of that method on
  it leaves argument 0 alone (the extended `this` object), a call on an object is checked as the
  static call with the receiver as argument 0. Calls on a class name are left as written. Dapper
  is almost always called this way, so without this its sinks never fired. A first version took
  any sink type whose argument 0 is unused; the gate caught it on eShopOnWeb (`_items.Add(..)`
  matched `IHeaderDictionary.Add(key, value)` through the implicit ASP.NET usings), hence the
  restriction to extension classes.
- **Parameter bags are not sink text.** The importer merges a method's overloads, so Dapper's
  `QueryFirstAsync` has sink arguments [1, 2] (argument 2 is the SQL in the
  `(cnn, Type, sql, param)` overload and the parameter object in the common one). An anonymous
  object (`new { name }`, now tagged `<anonymous>` by the C# frontend) or a `DynamicParameters`
  is never the text a sink interprets, so it no longer counts as a sink argument. The
  parameterised calls in the safe probe were reported before this.

Follow-up: the importer should keep per-overload argument positions (by arity) instead of merging
them; the merge can put a non-text parameter at a sink position in other packs too.

## Gate and C# suites with these changes

| Run | Result |
|---|---|
| Unit tests | 419 OK (adds `tests/test_codeql_packs.py`) |
| Default gate | passed: every target unchanged (the first run, before the extension-class restriction, failed on one SAST-CRLF-001 in Healthy-eShopOnWeb; fixed) |
| NIST SARD C# | 0.978 / 0.856, unchanged |
| NIST Juliet C# 1.3 | 0.947 / 1.0, unchanged |

## For the merge

- New files only, apart from `csharp_taint.py` and `lower_csharp.py` (neither is touched in
  `opensast-autonomous`'s uncommitted changes as of today).
- `bench/baseline.json`: not written here; nothing to merge unless the C# suites move.
- Whoever merges second regenerates `docs/CWE_COVERAGE.md` (no rule changed here).
