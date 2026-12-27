# OpenSAST: audit and plan for the next run

Written 11 November 2026 against OpenSAST 0.9.0 (working copy, not yet committed). This file
is a brief for whoever does the next round of work, human or model. It says what is wrong
today, what to build next, and how to tell when each item is done.

## 27 December 2026: what 16 more unseen projects taught

Numbers: `docs/PRECISION.md` ("Set 5"). The set is spent; the next honest measurement needs new projects.

- **Fixed, each with a safe and a vulnerable twin** (`tests/probes/round6`): translation files (`secrets/__init__.py`), readable bundles
  (`engine.BUNDLED`), Laravel return types and route files loaded in a group (`extract_clike._laravel_files`), Next.js helpers that answer 401
  (`extract_js._refuses_here`), records picked by an id (`js_taint.picks_record`), Go replies (`go_taint.not_html`), Python helpers that return a
  response (`answers_itself`), C# request bodies and JWTs.
- **Every language:** text that starts with a fixed path or host is safe to redirect to (`stays_on_host`, in the shared solver).
- **Next:** allow-list checks before SQL is put together, `request.args.get("n", type=int)`, Java replies with a JSON content type, names of settings
  as secrets, speed of large JavaScript projects (the slowest takes over a minute).

## 27 December 2026: the scanner as an MCP server

- **`opensast mcp`** (`opensast/mcp/`, no new dependency): `protocol.py` speaks both generations of the protocol, `server.py` has ten tools on top
  of the triage code (`context.seed_bundle`, `Tools`, `verdict.check`), `verdicts.py` keeps `.opensast/agent-verdicts.jsonl`. Usage: `docs/MCP.md`.
- **Limits of clients shaped it:** some give up on a call after 60 seconds (hence `scan_status`), some refuse unions or free-form objects in schemas.
- **`cli._scan_options`** builds the options for `scan`, `secrets` and `mcp`, so an agent sees the findings the command line shows.
- **Checked** with the official TypeScript client library on a project of 476 files (61 s, in the background) and with the unit tests in both
  generations. **Not checked:** each client by itself, and how good the verdicts are.
- **Proposed order for what follows:** (1) measure triage on a fresh set through this server; (2) let triage learn from recorded decisions;
  (3) an AI search for missed flaws, stopped unless it finds 5 of 20 published ones; (4) unknown checks read once by AI: they explain only 30 of 192
  wrong findings, so they come later than the entry below says; (5) fixes proved by a new scan; (6) speed.

## 27 December 2026: audit of the detection engine

Numbers: `docs/PRECISION.md` ("Audit of 27 December") and `docs/RECALL.md` ("Second round"). **In short: much better on the projects
the causes came from, nearly unchanged on new ones.**

- **Fixed, each with a safe and a vulnerable twin** (`tests/probes/round5`): `Depends(...)` behind a name, own FastAPI and Django middleware
  (with its path prefix), own default permission class, `asyncHandler` login checks, SQLAlchemy statements passed through helpers, replies that
  are not HTML, URL parts that cannot hold a slash, values that only look like secrets.
- **Flows that wander:** 3 or more returns from functions the flow never entered put it in the coverage tier; 2 lower its confidence
  (`engine._doubt_wandering_flows`).
- **New:** `analyzers/built_calls.py` (`SAST-CMDI-002` from a parameter of the enclosing function; the SQL form is coverage tier). It repairs a
  gap: the `fallback` rules in `languages.py` are not reported for languages the tree-sitter engines took over. Also PHP `eval()` with a
  variable, `recv_pyobj()`, and FastAPI body models called `request`.
- **Tried and dropped:** a rule for webhooks accepted without a signature: one hit in 37,794 files, the one it was written from.
- **Next, in this order:** (1) understand the project's own path and address checks when they return an object or a pair of value and error;
  (2) parameters of public library functions as entry points; (3) AI triage and review for incomplete defences and logic, which rules cannot see;
  (4) wrong line numbers for routes of a project's own DRF view set.

## 26 December 2026: roadmap steps 2 to 12

Numbers: `docs/PRECISION.md` (set 4) and `docs/RECALL.md`. Status per step: `docs/ROADMAP.md`.

- **Triage judges the whole dangerous line** (`open_inputs`, downgrade `other_input_open`, prompt `triage-4`). Proposal for
  raising findings and finding missed flaws with AI: `docs/AI_FINDING_PLAN.md`.
- **`opensast actions`** (`opensast/actions.py`): actions, their permission checks, what differs. On fresh published flaws 3 or 4 of
  14, target 3 of 10 missed, so the AI comparison on top of it is not built. `Inventory.unjudged` holds routes only this list reads.
- **Checks in the project's own code** (`analyzers/checks.py`, used by every engine on the shared analysis), routes, values an attacker
  does not choose, secrets, grouping (`opensast/grouping.py`, one entry with `places`).
- **Compared on 79 judged projects after every step:** 79 of 80 real findings are still reported (lost: one path
  flaw at MEDIUM, whose cause is still reported 64 lines earlier); 565 of 587 wrong findings of high impact are gone. That shows
  the fixes work, not that new code gets the same: set 4 was unseen and had 6% real.
- **Vue, Svelte and JSP** (`opensast/components.py`) become JavaScript and Java, and findings are mapped back to the file. Razor is not done.
- **Speed:** `analyzers/prefilter.py` skips patterns whose required text is absent (92% of checks); tables over
  400 elements are one value; generated files are skipped; assignments are indexed. Findings identical;
  16 to 34% less CPU time on the three slowest projects. A comparison on real projects did not replace the unit tests, see below.
- **Rails** (`SAST-ACL-002`): a permission filter on `new` without `create`. **`SAST-ACL-003`** is in the coverage tier.
- **Tried and dropped:** stopping the type rounds of `js_taint.method_types` early, and pre-checking the CSRF patterns (no gain in CPU time);
  letting the solver forget temporaries at the end of a block (8 to 18% faster on the slowest projects, but the first version lost two real
  findings that only the unit tests noticed, because checks look back at how a value was made).
- **Open:** a person re-judging 30 findings; triage through a paid API (a first sample ran in helper agents, `docs/AI_TRIAGE_NOTES.md`); several processes per scan; signing;
  `sast.yml` fails only on `high`, so it is nearly always green.

## 25 December 2026: roadmap step 1, HIGH is earned

- **The cap.** `opensast/record.py` reads `opensast/rule_record.toml` (built by `python -m bench.rule_record` from the
  verdicts: counts only, no project names). `record.settle()` runs last in `engine._triage`: an unproven rule is MEDIUM at
  most, `Finding.impact` keeps the old rating. Not capped: a credential verified live, a detector the team wrote.
- **What follows from it.** `--fail-on high` (the default, also for `opensast secrets`) now fails only on SAST-INTEG-001 and
  verified credentials. SARIF rule levels are the earned ones, because code scanning shows those. The self-scan in
  `sast.yml` still uses `--fail-on high`, so it is now nearly always green; the owner has to decide on `medium`.
- **AI triage is unchanged:** it selects, orders and describes findings by impact.
- **Checks nobody could read.** `FunctionAnalysisV2.note_unread` leaves a trace step "tested by name_ok()" (all languages on
  the shared analysis); the message names the check, and even a proven rule is MEDIUM there. "without sanitisation" is gone.
  Found by the function's name, so an oddly named check is still missed: 23 of 29 such findings of set 3 name it.
- **Checked:** set 3 scanned again: same 994 findings, none lost, none new; 146 HIGH and CRITICAL became 2. Set 3 is now spent.
- **Next:** step 2, understand those checks.

## 25 December 2026: third unseen set, and a roadmap

No rule was changed for the measurement. Numbers and causes in `docs/PRECISION.md`; **the order of work is now in `docs/ROADMAP.md`** and
replaces the "Next" lists below.

- **28 unseen projects, scanner frozen at `c9f9c12`:** 6 of 146 HIGH and CRITICAL findings real (4%); 17 projects had none.
- **Main causes:** checks in the project's own helpers, route guards the parser misses, labels taken for secrets,
  temporary file names taken for request data. Most were reproduced with a file of a few lines.
- **Fixing the four largest alone leaves 13% real**, so step 1 is to let a rule be HIGH only once it has proved itself.
- SAST-INTEG-001 is the only rule that meets the bar for failing a build (14 of 16 real).

## 24 December 2026: one AI loop, one pass

Tested with a mocked model only; costs in `docs/AI_TRIAGE_NOTES.md` ("One pass or two").

- `--triage` makes one pass with Sonnet, on the owner's word. By our estimate that costs about three times what
  Haiku first and Sonnet when unsure (`--triage-escalate unsure`) does, and nothing yet shows it judges better.
- The conversation is cached (`triage/agent.py`, `_cached_to`), and the model's thinking is sent back on the Anthropic API.
- `--review` is another name for `--triage`; its agent loop and model client are deleted. `--review-hunt` and
  `--ai-explain` run on the triage client. The old `--review-*` settings stop the scan and name their replacement.
- An `SAST-AI-001` lead from the hunt no longer counts for `--fail-on`.
- Corrected prices, and an output limit of 8,192 tokens (was 4,096, thinking included).

**Next:** evidence up front, effort `medium` for Sonnet, then a live run on the hand-judged findings (needs the
owner's go-ahead and a budget) comparing one pass, two passes, and Sonnet for HIGH and CRITICAL only.

## 24 December 2026: noise cut, measured, fixed, measured again

Numbers, method and causes: **`docs/PRECISION.md`**.

- **Set 1, 15 unseen projects:** 9 of 113 HIGH and CRITICAL findings real (8%). Its causes were fixed: ASP.NET filters and
  own auth helpers, `FILTER_VALIDATE_EMAIL`, lock files, placeholders and labels, and the MEDIUM rules that were always wrong.
- **Set 2, 15 other projects, before anything was changed for them:** 13 of 412 real (3%), because one MCP server
  made 377 of them. The other 14 projects: 13 of 35 (37%), 7 wrong. Those causes are fixed too.
- **On the 38 apps we know:** HIGH and CRITICAL findings 484 to about 300; on the 32 healthy ones 249 to 70. In the six
  vulnerable apps nothing real went.
- **Pilot on 5 more, before these fixes:** 18 of 19 later commits pass against a baseline; one would have failed on 3 wrong findings.

New behaviour to know about:
- Severity now depends on where the code is: tests and development settings LOW, `examples/` MEDIUM at most
  (`engine._demote_test_code`). Provider tokens and private keys keep theirs.
- `engine._rate_by_context`: a fast hash is LOW when nothing near it, nor where its helper is called, names something to
  protect; TLS checks switched off by a setting are MEDIUM; a header value is LOW on platforms that reject line breaks.
- `deps.apply_locks`: the lock file decides about a range. It is looked up only inside the scanned folder.
- `either_proves` in the shared solver: `p == base || p.startsWith(base + sep)`.
- MCP servers: arguments of a tool call count for commands, code and SQL only. `server.tool(...)` and
  `registerTool(...)` handlers are not modelled yet.

**Next, in this order:**
1. A third unseen set (new seed; `used4.json` plus set 2 are spent) to see whether 37% holds, and whether
   SAST-INTEG-001 may fail a build.
2. Speed: `method_types` in the Java engine on heavily generic code; Python and JavaScript files of 5,000 lines and more.
3. MCP servers as their own kind of entry point, `server.tool` and `registerTool` included.
4. Still wrong in the judged sets: a page the app rendered itself (XSS), a controller chosen from a fixed list (INCL),
   a fixed host with a variable query (PATH), values the server stored itself (REDIR).

## 24 December 2026: external review, and the regex engine retired

Committed (`ee44486`, `5bc9368`); on top of phases 4 and 5 below. Tested on 38 real applications instead of the benchmark
gate, on the owner's word; **the gate has not been run on this work.**

**Safe code no longer reported** (a review of `a4eaf59` found these; probes in `tests/probes/idioms`, each
with vulnerable look-alikes):
- A request parameter's declared type counts: numbers, UUIDs, dates, booleans, enums (`JavaProject.bound`;
  Java, Kotlin, C# enums) and, in Python, Flask's `<int:n>` and FastAPI's annotations (`route_value_kind`).
- `normalize()` / `getCanonicalPath()` / `GetFullPath()` then `startsWith(base)`: the shared guard only knew
  Python's `startswith` (`JavaFunctionAnalysis.contained`).
- `abort()`, `sys.exit()`, Laravel's `abort()` end the function (`ends_here`), unless a `try` catches it or
  the project defines its own.
- `ALLOWED.get(x, default)` on a dict, a Java `Map` or a JavaScript `Map` gives one of its values, not `x`.
- A GitHub expression is reported only where it becomes code (`run:`, `script:`), not under `env:`.
- Text in translation files is not a secret; provider tokens and long random values there still are.

**Hangs.** Patterns starting with `[\w.-]*` took quadratic time on long unbroken text: httpie did not finish
in 170 s and now takes 15 s. The secret patterns are anchored and bounded, and `lexer.without_blobs` blanks
runs of 1,000 or more characters for the regular-expression rules.

**The regex taint engine is retired** on the owner's word. `GenericAnalyzer.analyze` runs pattern rules only;
`analyze_taint` is deprecated and nothing calls it. Go, C/C++, Ruby and Kotlin grammars are normal
dependencies, and `--engine X=pattern` is gone. Sinks only the regex rules had were added to the packs (logs,
delays, LDAP, XPath, regular expressions, mail, sockets); no CWE is lost in a supported language. Known
losses: request data stored in a PHP or Ruby session (SAST-TRUST-001, LOW), and "dynamically built" fallbacks
without a traced source.

To-Do, in the main engine (Vue, Svelte and JSP were added on 26 December): ERB, Razor, Rust, VB.NET, Web Forms, Scala, Groovy. Then delete `analyze_taint` and the sinks in `languages.py`.

**Workflows fixed.** `ci.yml` installs the package and tests on Linux (3.9, 3.13), Windows and macOS (3.13);
the NIST job runs only by hand. `sast.yml` excludes `tests` and the baselines, and its secrets step no longer
fails on two commit hashes. The self-scan baseline is regenerated with 8 reviewed false positives. Checked
from a fresh clone with a clean install on Windows; the Linux, macOS and Docker jobs have not run yet.
**The benchmark job will fail until `bench/baseline.json` is refreshed:** RailsGoat's XSS label is in an ERB view,
which is no longer analysed.

Both points left open by the review, Go guards after the closure and a holdout set, are done (section above).

## Version 0.14.0 (18 November 2026, `autonomous` branch)

0.14.0 is 0.13.0 plus the work dated 16 to 18 November below: `opensast compare` against Semgrep
(JSON or HTML reports in, `delta.md` and a tabbed HTML report out), gap triage and
`--triage-delta`, several reports from one scan, the tabbed HTML report, triage severity floors
(MEDIUM for OpenSAST, ERROR for Semgrep), Laravel `DB::connection(...)` SQL sinks, CWE-295/319
pairing in compare, `.env.example`, which lists the environment variables and every default, and in
the HTML report Expand all / Collapse all and a filter by AI verdict (triaged, true positive, false
positive, needs human, not triaged; the `--review` verdict counts when triage did not run).

Code triage defaults raised on the owner's word (18 November): `max_candidates` 150 to 500 and
`noise_cap` 20 to 100 (`[triage.code]`). More candidates cost more, so the budget is now the
usual limit; the 13 November dry-run table in the overview used 150.

### Worklist summaries (18 November; plan 1.6, first phase of the cross-function plan)

`JavaProject.compute_summaries` (so Java, C#, PHP, JavaScript, Go and C) no longer runs fixed
rounds. It builds caller and callee maps from the resolved call edges (`_calls`, the only way a
summary is read), summarises callees before callers (iterative post-order), and re-queues only
the callers of a method whose summary changed; recursive groups iterate to a fixed point.
`MAX_SUMMARY_ROUNDS` is now a safety stop (6 runs per method on average; hitting it clears the
cached runs as before). On Benchmark Java: 4,461 `summarise()` calls instead of 17,844, the
summary phase 47 s instead of 119 s, the whole target 137 s (169 s on the previous gate). The
default gate is unchanged. A 10-class chain written caller-first (`tests/probes/interproc`) was
missed by six rounds and is now found; `tests/test_interproc.py`. The Python v2 engine already
summarised callees first by strongly connected component; since phase 4 (below) a recursive
group is summarised on a worklist too (`python_callgraph.compute_summaries`).

### Chained calls, static fields and the serialisation round trip (18 November; phases 2 and 3)

- **Chained calls (phase 2).** A probe of factory chains in Java, C#, Go and PHP found only Java
  losing types, where no variable declares one: `[[returns]]` in `packs/java/jdbc.toml` for
  `DriverManager`/`DataSource`/`Statement.getConnection`, Hibernate `SessionFactory.openSession`,
  `getCurrentSession` and `openStatelessSession`, and JPA `EntityManagerFactory.createEntityManager`
  (javax and jakarta). C#, Go and PHP chains were already found.
- **Static fields (phase 3, Part 3.2).** The Java and C# lowerings record static fields
  (`JavaClass.statics`; C# fields and properties). A static field is an extra input of every
  method that reads it, directly or through a callee: the summary has an entry per field
  (`JSummary.static_reads`, run like a parameter with a `static:` placeholder), and a call site
  supplies the field's value at that point in the caller (written earlier in the method, kept in
  the environment so branches merge, or the caller's own input). A setter's summary records
  "parameter i is stored in field K" (`JSummary.static_stores`). So `data = source; new B().sink()`
  and `Cfg.set(x); new R().go()` are found, and `data = "foo"; new B().sink()` is not.
  A first version kept one project-wide, order-blind store per field: Juliet C# precision fell
  1.0 to 0.973 and Java 0.970 to 0.945, all from variant 68, whose good and bad paths share one
  static field. That store now runs only in the coverage pass (`global_statics`, set from
  `coverage_rules`), for a field written by one entry point and read by another it never calls
  (stored in one request, used in the next); those findings are tier `coverage`. On Juliet CWE-78
  variants 68 and 75: 24 of 24 Java and 10 of 10 C# cases found, no false positives.
- **Serialise, pass, deserialise (Juliet variant 75).** A library call that writes its argument
  into a Java stream or writer (`writeObject`, `write`, `print`, ...; `WRITE_TYPES`) taints the
  receiver and the stream it wraps (`new ObjectOutputStream(bytes)`), so `bytes.toByteArray()`,
  a call into another class and `readObject()` carry the data to the sink. Deserialising
  request-controlled bytes is now also reported there (SAST-DESER-001).
- Probes: `tests/probes/interproc/{vulnerable,safe}/` `Chains.java`, `Statics.java`,
  `Holder.java`, `Runner.java`, `RoundTrip.java`, `Unpack.java`, `Statics.cs`; the coverage-only
  case in `tests/test_interproc.py`. Default gate unchanged.
- **Juliet, phases 1-3 together** (git mirrors, 18 November):

  | Target | 14 November (recall / precision) | Now |
  |---|---|---|
  | Juliet-CSharp | 0.947 / 1.0 | **0.973 / 1.0** |
  | Juliet-Java | 0.798 / 0.970 | **0.836 / 0.972** |

  The remaining Java false positives are the CWE-319 `URLConnection_driverManager` cases, the same
  before these changes. One Juliet Java run took 16,470 s against 1,482 s earlier the same day;
  timed folder by folder the new code is not slower (CWE-78 19 s against 21 s, CWE-89 303 s
  against 439 s), so that run was the machine, not the change.

### Callbacks, Ruby and Kotlin, the Python worklist (18 November; phases 4 and 5)

- **Functions passed as arguments** (phase 4). A summary has two new facts:
  `JSummary.callbacks[(k, i)] = {j: taint}`, "calls its parameter k with parameter j's data as
  argument i" (the taint's steps are the way inside), and `callback_sources[(k, i)]`, "calls it
  with untrusted data of its own" (`wrap(fn)` returning `(req, res) => fn(req.query.cmd)`). A
  call of a parameter is `fn(v)`, `f.accept(v)` / `f.Invoke(v)` (`FUNCTIONAL_METHODS`), `$fn($v)`,
  `call_user_func($fn, $v)` or `yield`. At a call site the data goes to what was passed for k:
  a parameter of the caller (the fact moves up: `twice(fn, v) { run(fn, v) }`), a lambda or
  closure (lowered after the call, its parameters bound to `@cbarg(call, i, k)`, which reads the
  env key `@cb:call:i:k`), or a function value, run there as a call (`run(exec, v)` is `exec(v)`
  at the call site; a project function through its summary; a PHP callable string). Lambdas are
  now lowered in Java (they were opaque), deferred after the call in C# (they were lowered before
  it, with fresh parameters), lowered in PHP (closures were opaque) and in Python (`lambda` was
  opaque, with its parameters renamed apart). Python's v2 engine has the same facts
  (`Summary.callbacks`, `FunctionAnalysisV2.apply_callbacks`), with a synthetic call for a passed
  function such as `os.system`.
  Probes: `tests/probes/callbacks/` (JavaScript across files, Java `Consumer`, C# `Action`,
  Python callback and lambda, PHP closure and callable string); `tests/test_callbacks.py`. The
  default gate was unchanged by phase 4; JuiceShop and NodeGoat recall did not rise (0.842 and
  1.0): their misses are not callbacks.
- **A bug the worklist exposed** (`java_taint.summarise`): sink hits reached through `this` were
  not de-duplicated, so a recursive pair added one hit per round and its summary never settled;
  on Sinatra `render`/`render_ruby` ran 742 times each (47 s for the target, now 7 s).
- **Ruby on tree-sitter** (`ir/lower_ruby.py`, `analyzers/ruby_taint.py`, `packs/ruby/`; the
  grammar is the optional `opensast[ruby]`, `--engine ruby=pattern` keeps the regex engine).
  Classes and modules by constant path, reopened classes joined, superclasses and included
  modules as supertypes; a bare identifier is a local when the method assigns it, else a call
  (`params`); implicit returns; blocks after the call (elements for `each`/`map`, else
  `@cbarg`, `yield` calls the block); heredocs; backticks. `<ruby>` is a receiver-less call
  (Kernel, controller helpers), `<any>` a receiver of unknown type. A SQL method given a hash,
  a `["... ?", x]` array or `params.slice(...)` binds its values; `html_safe` and `constantize`
  are sinks on their receiver; `render inline:` is SSTI; a record lookup (`User.find_by(...)`)
  returns stored data; a route helper (`*_path`, `*_url`) is safe for redirects; signed and
  encrypted cookies are trusted. The regex engine keeps its pattern and fallback findings
  (untraced) for `.rb` files, and ERB views.
  RailsGoat: recall 0.923 -> **0.929**, precision 1.0. The one new finding is
  `app/models/benefits.rb:7`, `File.open("#{data_path}/#{file.original_filename}", "wb+")`, with
  the upload traced from `params` in `benefit_forms_controller.rb:25`: a real path traversal the
  labels did not list. On the owner's word (23 November) it is now a label in
  `bench/labels/railsgoat.json`, and the baseline has the new RailsGoat and Healthy-sinatra
  scores (`--write-baseline`). The command injection in `benefits.rb:15` is now a traced
  CMDI-001 instead of the CMDI-002 fallback.
  Healthy-sinatra 12 findings to 10, Healthy-jekyll 15 (unchanged).
- **Kotlin on tree-sitter** (`ir/lower_kotlin.py`, `analyzers/kotlin_taint.py`; optional
  `opensast[kotlin]`). Lowered to the Java structures and run with the Java packs: file classes
  `<File>Kt` for top-level functions and properties, `object`/`companion object` as static
  members, the primary constructor storing `val`/`var` parameters, Kotlin's types mapped to
  Java's, `a.b` on a library type as the getter `getB()`, `Foo(x)` as `new Foo(x)`, `$x` and
  `${...}` templates, `?:`, `!!`, `if`/`when`/`try` as values, lambdas in parentheses or trailing
  (`forEach`/`map` elements, `let`/`also` the receiver, `it`), Kotlin's `toInt()` family as
  numeric conversions, Spring parameter annotations as sources. No benchmark has Kotlin: probes
  only (`tests/probes/kotlin/`), and a crash check on semgrep-rules' 14 Kotlin files.
- **Python worklist.** Inside a recursive group (`python_callgraph.compute_summaries`) a member
  is redone only when a member it calls changed, with a budget of `MAX_SCC_ROUNDS` runs per
  member instead of four fixed rounds; on a ring of six functions 8 summary runs instead of 13.

### To-Do: the rest of the cross-function plan

- [x] **Callbacks, lambdas and closures** (phase 4): done, above. Left: Python decorators
  (`@with_cmd def view(cmd)`), method references (`Runtime.getRuntime()::exec`, `::foo`),
  functions stored in fields or containers and called later, and a callback's return value
  flowing back into the callee.
- [x] **Ruby and Kotlin on tree-sitter** (phase 5): done, above. Left: ERB views (`<%= raw x %>`
  with the controller's `@x`), Rails strong-parameter mass assignment as a flow, Kotlin
  extension functions, Ktor's request API, a Kotlin benchmark target.
- [x] **Python engine worklist**: done, above (the v1 fallback engine keeps its rounds).
- [ ] **Benchmark Java under 70 s.** The summary phase fell from 119 s to 47 s; most of what is
  left is the final per-method analysis (trace sharing and caps in `apply_summaries`, plan 1.6).
- [ ] **Static fields elsewhere.** Go package variables, JavaScript module-level variables shared
  through exports and PHP static properties (`self::$x`, `Store::$x`) are not in the static store.
- [ ] **Write-through beyond Java streams.** C# `BinaryFormatter.Serialize(stream, obj)` and
  `StreamWriter`, and other languages' buffers, do not taint the stream they write into.
- [ ] **Instance fields across objects.** A field set on one object and read on another instance of
  the same class (singletons, injected services) is not followed; only static fields are.

## Status at 15 November 2026: version 0.13.0 (`autonomous` branch)

0.13.0 is `autonomous` with `claude/acl-labels` (below) and `claude/next-run` merged in: the triage
hardening and Phase 5 work (second-model challenge and reconciliation, evidence at its cited line,
critical checklist questions, `--activity-log`, human feedback and `opensast triage stats`; see
`docs/AI_AGENT_PROGRESS.md`). `claude/parallel-jobs` (`--jobs`, uncommitted in `opensast-jobs`) is
not merged, on the owner's word. Every other branch was already in `autonomous`.

### HTML report tabs (17 November)

`reporters/html.py`: the page has CSS-only tabs (radio buttons, so it works without its script):
OpenSAST findings, then with `opensast compare` Semgrep findings, Semgrep found and OpenSAST did
not, and OpenSAST found and Semgrep did not (confirmed); then coverage tier, AI-only leads, and
OWASP / CWEs / errors. Each findings tab has its own filter and two views, By file and By finding
(grouped by rule; the findings are rendered in both, so a page is about twice as large). compare
now re-renders the page from the report's data (`compare.result_from_report`, with the triage and
review summaries) instead of inserting a section; an older page without data still gets the
section. The delta keeps `semgrep_matched` (each with the OpenSAST findings it matched) and the
code at each Semgrep line (Semgrep's `extra.lines`, else read from the scanned file).

### Several reports from one scan (17 November)

`-f` and `-o` of `scan` and `secrets` are repeatable (`_resolve_outputs` in `cli.py`): they pair
in order into `args.outputs`, and an `-o` without its own `-f` takes the format from its extension
(.json, .html, .md, .sarif; otherwise text). Before, a second pair silently replaced the first, and
`-o report.json` alone wrote a text report. Several `-f` without `-o`, more `-f` than `-o`, or two
reports to one file are refused. `tests/test_cli_reports.py`, 4 tests.

### compare reads HTML reports (17 November)

`opensast compare REPORT.html --semgrep FILE` reads an HTML report: `-f html` now embeds the JSON
report in a `<script type="application/json" id="opensast-data">` block (`<` escaped, never run;
the CSP is unchanged), and an older page is read back from its markup (file, line, rule, CWE,
severity, AI verdict; no trace). It writes `REPORT.semgrep.html`, the page with a "Semgrep found,
OpenSAST did not" section before the findings (`--html-out`; in place and re-run safe, between
`<!-- opensast-compare -->` markers), and `delta.md` (`--delta-md`, alias `--improvements`): the gap
work list with `--triage-gaps`, else the plain delta. A JSON report gets the same files, the page
rendered from its data (`compare.result_from_report`); `--no-files` writes neither. Reports are
read as UTF-8, UTF-8 with a BOM, UTF-16 or UTF-32, with lines before the JSON skipped; an empty
file or a text report is refused with the command that writes the right one (the bare
"Expecting value: line 1 column 1" the owner hit). `--triage-delta` also triages the OpenSAST-only
findings without a verdict (`triage.run` on that subset, verdicts written back, delta recomputed),
then runs gap triage on what is left of the budget. `tests/test_compare.py` HtmlReport, 5 tests;
`tests/test_gaps.py` 5 tests.

### Gap triage: the agent reviews the Semgrep delta (17 November)

`opensast compare REPORT --semgrep FILE --triage-gaps` (`opensast/triage/gaps.py`,
`tests/test_gaps.py`, 4 tests): the triage agent checks each Semgrep-only finding against the code
(verdict, quoted evidence through `verdict.check`, escalation and reconciliation as in `--triage`).
A true positive names why the engine missed it (missing source or sink, wrong sanitiser, flow lost,
missing rule, unsupported). For a missed sink the engine re-scans the files with
`record_unmodelled`, proposes a pack entry from its own record of the call and re-runs with it
(`CodeTriage.rerun`); only a new trace at the Semgrep line marks it engine-confirmed. Output:
`delta.md`, a work list grouped by kind of engine work, with to-do items. Missed
sources cannot be engine-confirmed yet (the engine records only tainted calls). Not yet run
against a live model.

Correction: `--triage-only` cannot be combined with `--triage-code` (the CLI refuses it: code
triage needs a scan). The workflow commands given on 16 November did; the overview is fixed.


Triage can be limited by severity: `--triage-min-severity HIGH`, or `min_severity` in `[triage]`
(default MEDIUM since 17 November, on the owner's word: critical, high and medium; INFO for
everything). Gap triage has its own floor on Semgrep's severities, `--gap-min-severity` /
`gap_min_severity` (default ERROR: WARNING and INFO are counted as not sent). Findings below it are left out before grouping, stay in the report
without a verdict, and are counted in the summary (`below_severity`; the dry run says how many it
would leave out). Code triage (`--triage-code`) is unaffected. Two tests in `tests/test_triage.py`.

### Fixes from a real-project Semgrep delta (17 November)

- PHP/Laravel: `DB::connection('name')->select(...)` (and `statement`, `insert`, ...) is now an SQL
  sink. A `[[returns]]` entry in `packs/php/laravel.toml` types `DB::connection()` as
  `Illuminate\Database\Connection`; the probe twins in `tests/probes/modern/*/lara.php` cover it.
- compare: CWE-295/297 and CWE-311/319 are one family, so OpenSAST's SAST-CRYPTO-004 on
  `CURLOPT_SSL_VERIFYPEER, false` pairs with Semgrep's `curl-ssl-verifypeer-off` (CWE-319).
- Default gate unchanged. The rest of that delta was project wrappers (a project pack), WARNING
  `unlink-use` and `http://` links in vendored samples (not shipped: too noisy).

### `opensast compare`: the delta against Semgrep (16 November)

New subcommand (`opensast/compare.py`, `tests/test_compare.py`, 7 tests): an OpenSAST JSON report
against Semgrep's `--json` or `--sarif` output. It lists the Semgrep findings OpenSAST did not
report and the OpenSAST findings triage (or a human) confirmed that Semgrep did not report, with
counts for both, both-but-false-positive, and OpenSAST-only by verdict. Matching: same file, lines
within 2 (trace lines count), compatible CWE family. Not detection work, so no benchmark change. Not
yet tried on real Semgrep output (Semgrep is not installed here); tested on hand-written JSON and
SARIF and a real OpenSAST report.

### G6.1 and G6.9, the rest (15 November, after 0.13.0)

- **SAST-JWT-006** (new, CWE-347; also 22, 89, 918): `kid`, `jku` or `x5u` read from the token header
  (`jwt.decode(..., {complete: true}).header`, `get_unverified_header()`, `token.Header["kid"]`,
  `getHeader().getKeyId()`, `$header->kid`, `.Header.Kid`, destructuring) and used as a file path,
  inside SQL text built by interpolation or concatenation, or as the URL keys are fetched from
  (`jwksUri`, `PyJWKClient`, `fetch`, `requests.get`, ...). A kid used as a map key or a bound SQL
  parameter, and a value checked against an allow-list, are not reported.
- **SAST-OAUTH-002, prefix matching:** a redirect or callback URI accepted by `startsWith` /
  `startswith` / `StartsWith` / `strings.HasPrefix` / `str_starts_with` / `strpos(...) === 0` /
  `indexOf(...) === 0` against something other than `"/"`.
- **SAST-ACL-005** (new, CWE-639; tenant isolation): a route queries a model (Django, SQLAlchemy,
  Sequelize/Mongoose/TypeORM, Prisma, Rails, Laravel, EF Core, Spring Data) with no tenant filter in
  the statement or the handler, while at least two other routes of the same app filter that model by
  tenant. Admin and role-guarded routes are skipped; so are projects with global tenant scoping
  (acts_as_tenant, django-tenants, EF `HasQueryFilter`, Hibernate `@TenantId`, stancl/tenancy,
  row-level security).
- **`opensast routes --openapi SPEC`** (API9): routes the code serves that the spec does not
  document, and operations the spec documents that no route serves; OpenAPI 3 `servers` and
  Swagger 2 `basePath` are honoured; JSON, YAML with PyYAML, and a small built-in YAML reader.
- Probes: `tests/probes/auth/{vulnerable,safe}/jwt_keys.{js,py}`, `tests/probes/routes/*/flask_tenant/`;
  `tests/test_openapi.py`. 141 rules; 494 tests OK.
- Precision: the JWT-006 and redirect checks were run over 177,225 files of every cached benchmark
  app and healthy project: 0 findings. SAST-ACL-005 over the same apps: 0 findings. None of them is
  multi-tenant, so ACL-005 is measured only by its probes for now.
- Checklists: web 101, 105 and API 13, 27, 74 to Covered; API 5 and 75 from Gap to Partial.
  G6.9 left: nothing static. G6.1 left: per-tenant labels on a real multi-tenant app.

### Work merged from `claude/acl-labels`

Access-control labels (handoff step 4), the rest of G6.8 SAML, and the C engine's speed on large
projects. Full suite OK; default gate passes (every score at its baseline except RailsGoat, below).

- **Access-control labels.** `bench/labels/{dvna,nodegoat,juiceshop,railsgoat,pygoat}-acl.json`
  list each app's documented access-control and brute-force flaws (CWE 285, 269, 306, 307, 565,
  639, 862) and the routes that look like flaws but are not (JuiceShop's admin version and
  configuration endpoints, its accounting-role delivery toggle, RailsGoat's public tutorials,
  PyGoat's JWT issue/verify endpoints as brute-force targets). A target's `acl_labels` is scored
  apart, as `acl:*` keys beside the injection scores, so those are unchanged. First scores
  (recall / precision): DVNA 1.0 / 1.0, NodeGoat 0.5 / 1.0, JuiceShop 0.25 / 0.40, RailsGoat
  0.7 / 0.7, PyGoat 0.83 / 0.83; in `bench/baseline.json`.
  Misses to work on: NodeGoat's benefits pages (the isAdmin middleware is defined and not used),
  JuiceShop's basket by id, Forged Feedback/Review and Product Tampering (finale-generated
  routes), RailsGoat's `before_action :administrative, if: :admin_param`, PyGoat's admin cookie
  and role-from-request token. False positives: SAST-ACL-004 on JuiceShop's public
  `/rest/admin/application-*`, SAST-AUTHZ-003 on RailsGoat's password reset and tutorials.
- **Rails route lines were one early.** `_RB_DEF` / `_RB_CLASS` used `^(\s*)`, which matched the
  newline before `def`: every Rails route sat on the line above its `def`, and the handler body
  ran past its `end` (hiding IDORs behind the next method's `current_user`). Now `[ \t]*`.
  Effects: RailsGoat messages#show IDOR found; RailsGoat recall 0.917 -> 0.923 (a mass-assignment
  finding now on its labelled line); one snapshot line 34 -> 35 (`def login`).
- **SAST-ACL-003 for ids from the body or query string** (G6.1, API 2): a lookup whose arguments
  hold `req.body.x` / `req.query.x`, `request.form[...]` / `.args` / `.json`, `params[:a][:id]`,
  `$_POST[...]`, `$request->input(...)` or `getParameter(...)`, when the id names, or is looked up
  in, a record a user owns (user, account, order, basket, message, ...), and no line compares the
  record with the caller or calls an authoriser. DVNA user edit and RailsGoat work info found;
  shared records (DVNA's products) are left alone. Probes: Express, Flask, Rails, each with an
  owner-checked twin. 0 findings of this kind on the 15 healthy repositories checked so far.
- **G6.8 SAML, rest.** New **SAST-SAML-003** (SHA-1 signature, digest or fingerprint algorithms;
  20-byte fingerprints; CWE-327/328) and **SAST-SAML-004** (XML signature wrapping in hand-rolled
  checks: xml-crypto `checkSignature` then `getElementsByTagName`, signxml `verify()` without
  `signed_xml`, Java `DOMValidateContext` with a tag-name lookup; CWE-347). SAML-001 also covers
  `wantAuthnResponseSigned: false` and Spring validators returning `success()`; SAML-002 unsigned
  logout (`want/requireLogout{Request,Response}Signed` false) and ruby-saml `allowed_clock_drift`
  of 5 minutes or more. Probes in `tests/probes/auth/` (JS, Ruby, Java, Python). 139 rules.
  Not done: `wantNameIdEncrypted` (off is the library default, not a weakness alone).
  CHECKLIST_COVERAGE.md: web 95, 96, 99, 100 and API 19, 20, 22 Gap -> Covered.
- **C engine on large projects.** Every call the engine could not resolve in the caller's file
  (every libc call) scanned every function of the project: quadratic. On Juliet CWE-78 (8,200
  files) "types and calls" was heading for 35 minutes; with a name index it takes 10 s, the whole
  scan 2:49, peak working set 1.4 GB, the same findings. Memory grows about 1.4 GB per 8,200 C
  files (all Juliet C targets are split per CWE; the largest, CWE-122, is about 1.7 GB).
  **Juliet-C on the engine, all 28 mirrored CWEs** (24 min): recall 0.105 -> **0.306**, precision
  0.53 -> **0.825**, score 0.012 -> **0.241**; baselined. Every CWE is at precision 1.0 except the
  buffer-overflow pattern rules on CWE-121/122 (0.51, firing in good and bad code alike: all
  2,352 false positives). Per CWE: 78 0.65, 134 0.72, 90 0.78, 114 0.66, 369 0.56, 400 0.40,
  789 0.33, 415 0.29, 416 0.31, 23/36 0.24, 15 0.81, 242 1.0.
- Healthy-flask's test-file count is 50, not the baseline's 47: the same on ec170b0, so from the
  commits merged after the baseline was written, not from this work.

Next: drop or rework the CWE-121/122 pattern rules now that the engine runs (they are all the
false positives), the full NIST C/C++ zips on the engine, per-file memory in the shared IL (the
engine keeps every file's lowered functions), and the access-control misses listed above.

## Status at 14 November 2026 (`autonomous` branch, pushed)

Everything below is committed on `autonomous` and pushed to `origin/autonomous`:

| Commit | Work |
|---|---|
| `c4a7d94` | AI triage Phases 1-4 (`--triage`, `--triage-code`), scan progress and logging |
| `40936ee` | Engine work E0-E9 for PHP (DVWA 0.306 -> 0.944) |
| `1de82df` | Coverage plan: coverage tier, `bench.run --triage`, rules 121 -> 132 |
| `1359d34` | Engine facts for the triage agent (call graph, summaries, stopped flows) |
| `2110cc5` | Merge: authentication, authorization, SQL injection and session checks; 21 auth triage checklists (`docs/AUTH_COVERAGE.md`) |
| `ec170b0` | Merge: CodeQL pack gating, C# extension-method sinks and Dapper (`docs/CODEQL_GATING.md`) |

137 rules; full suite 469 OK at `ec170b0` (the two merges and `ccb27dd` are local, not yet pushed).
The last default gate (13 November, after `1359d34`'s changes) passed with every score at its
baseline (RailsGoat recall 0.917 -> 0.923 after the merge: a new label the auth checks find):

| Target | Recall | Precision |
|---|---|---|
| BenchmarkJava | 1.0 | 1.0 |
| BenchmarkPython | 0.927 | 0.853 |
| DVWA / DSVW / DVPWA / PyGoat | 0.944 / 0.524 / 1.0 / 0.938 | 1.0 / 0.647 / 1.0 / 1.0 |
| JuiceShop / DVNA / NodeGoat | 0.842 / 1.0 / 1.0 | 0.696 / 0.857 / 1.0 |
| RailsGoat / GoVWA | 0.917 / 1.0 | 1.0 / 1.0 |

### Full benchmark run, 14 November (`ec170b0`)

Every application, the NIST samples and every healthy project, from a clean worktree at
`ec170b0`. The scanner code on `claude/next-run` is the same apart from the two fixes below.

| Target | Recall | Precision | Baseline (recall / precision) |
|---|---|---|---|
| BenchmarkJava | 1.0 | 1.0 | same |
| BenchmarkPython | 0.927 | 0.853 | same |
| DVWA / DSVW / DVPWA / PyGoat | 0.944 / 0.524 / 1.0 / 0.938 | 1.0 / 0.647 / 1.0 / 1.0 | same |
| JuiceShop / DVNA / NodeGoat | 0.842 / 1.0 / 1.0 | 0.696 / 0.857 / 1.0 | same |
| RailsGoat / GoVWA | 0.923 / 1.0 | 1.0 / 1.0 | 0.917 / 1.0 (auth checks) |
| SARD-CSharp (NIST C#) | 0.978 | 0.856 | same |
| SARD-PHP (NIST PHP, SARD 103) | 0.59 | 0.699 | same |
| SARD-PHP-2022 (sample) | 0.848 | 0.922 | same |
| Juliet-CSharp | 0.947 | 1.0 | same |
| Juliet-Java | **0.798** | **0.970** | 0.645 / 0.964 |
| Juliet-C | **0.306** | **0.825** | 0.105 / 0.530 (the tree-sitter C engine, `a4eaf59`) |

Healthy projects: every count equals its baseline except:

- **Healthy-cli** now finishes (14 findings, 580 s); its baseline is a timeout.
- **Healthy-commons-text** and **Healthy-gson** still time out after an hour (Java performance,
  step 6).
- **Healthy-starlette** rose by 1 and **Healthy-koel** by 1, two false positives, fixed on
  `claude/next-run`:
  - **starlette:** `location.replace(location.href.replace(/^https?:\/\/starlette\.io/,
    "https://starlette.dev"))` is the page's own URL with its origin swapped for a constant
    one. It now counts as a fixed host (`js_taint.host_fixed`; it accepts only the whole page
    URL, not `location.hash`).
  - **koel:** `Folder::find($id)` and `$repo->findOneBy([...])` with a request id: the id
    picks a stored record, and the record is not the request data
    (`PHPProject.RECORD_LOOKUP`, unmodelled ORM lookups only).
  - The koel fix also removes 9 similar false positives (redirects and headers built from records
    fetched by id): koel goes from 98 to 88 findings (baseline 97).
  - Gates after both fixes: the PHP gate (DVWA, SARD-PHP, SARD-PHP-2022, the four PHP healthy
    projects) and the JavaScript gate (Juice Shop, DVNA, NodeGoat, six healthy projects) passed;
    491 tests OK.

The NIST full suites failed to download in that run: NIST's server answers HTTP 403 to
Python's default user agent. `bench/run.py` now sends `opensast-bench/1.0`; the full-suite results
are under "Full NIST suites" below.

Never run yet: any AI feature against a live model.

Next, in order:

1. **First live triage run** (plan 1.5): `--ai-dry-run`, then `python -m bench.run --triage` on
   DVWA, DVNA, NodeGoat and BenchmarkPython. Record retention of true positives and false
   positives removed per target, and how often the agent uses `callers`, `callees`,
   `inspect_symbol` and `find_sanitiser`, and how often `contradicts_engine` fires.
2. **Triage hardening** (from the blueprint review; tracked in `docs/AI_AGENT_PROGRESS.md`).
   - Done on 14 November (`claude/next-run`):
     - evidence must sit at its cited line (`misplaced_evidence`);
     - critical checklist questions (`critical_unknown`);
     - the strong model is told the first verdict and asked to challenge it;
     - both outputs are kept, and a weak reversal becomes `model_disagreement`;
     - `status: not_investigated` for budget and provider stops;
     - a `tools_used` audit record;
     - the checklist version in the cache key;
     - coverage-tier findings keep a quarter of the triage slots;
     - offline tests in `tests/test_triage_validation.py`.
   - Left: claim-support rules ("parameterised", "authenticated", "unreachable"), evidence ids and
     `limitations` in the output, configurations A-D in the evaluation, and adversarial probes.
3. **Triage Phase 5**, done on 14 November (`claude/next-run`):
   - `opensast triage review REPORT.json FINDING_ID true_positive|false_positive` records human
     decisions in `.opensast/triage-feedback.jsonl`;
   - `opensast triage stats REPORT.json [--activity LOG]` shows verdicts, downgrades, escalations,
     reversals, findings not investigated, tool use, cost, per-rule counts, and how often the AI
     agreed with humans;
   - `--review-gate` warns that it is deprecated.

   Also new: `--activity-log FILE`, a JSON Lines audit of the scan and the agent (`opensast/activity.py`):
   - phases, notes and file errors;
   - every model call (tokens, cost, seconds);
   - every tool call (input, output size, seconds);
   - first-pass, escalation and final verdict per finding;
   - code-triage reviews.

   No code, prompts or tool outputs are written. A dry run on DVWA (`--triage --ai-dry-run`)
   would send 131 findings at an estimated $4.48. The model check needs `boto3` and AWS access,
   which is the owner's setup for step 1.
4. **Stopped flows as coverage-tier findings**, only if step 1 shows triage can bring them to the
   coverage gate (see the engine-facts section below).
5. The open items of `docs/COVERAGE_PLAN.md` (CWE 620, 1236, 525, 539, 204, 138, 213, 436, 362,
   1059; language parity for E2/E4/E9; CSRF and ACL labels for DVNA and NodeGoat).
6. Plan 1.6, performance: commons-text and gson still crawl in Java summary round 4.

## Engine facts for the triage agent (13 November 2026, commit `1359d34`)

The engine now keeps what it already computed (functions, resolved call edges with the number of
candidates when dispatch is ambiguous, function summaries) when triage runs, in `opensast/facts.py`.
The triage tools `callers`, `callees` (new), `inspect_symbol` (new) and `find_definition` answer from
it instead of regexes; Ruby, Rust and the other pattern-only languages get a labelled name search.
`PROMPT_VERSION` is `triage-2`. Findings and timings are unchanged on JuiceShop, PyGoat, DVWA,
petclinic, eShopOnWeb and BenchmarkJava. Tests: `tests/test_facts.py`.

Also done: flows a sanitiser stopped and the sanitisers on a reported flow's path (`Taint.cleared`,
`project.stopped`, `project.applied`), which `find_sanitiser` lists before its text search; engine
facts as an evidence category in the validator (an `engine` note per evidence item, and the
`contradicts_engine` downgrade); `--save-facts` and `REPORT.json.facts.json` for `--triage-only`,
with per-file SHA-256 so facts of edited files are dropped.

Not done: stopped flows as coverage-tier findings. On BenchmarkJava the engine records 955
stopped flows (scan time unchanged, 211 s); 897 are in test files labelled for another category,
and all 58 in files labelled for the same category are labelled safe. As findings their
engine-only precision would be 0, and the coverage gate (post-triage precision >= 0.80,
retention >= 0.98) can only be measured with a live triage run. Revisit after the first live run.

## Checklist coverage work from COVERAGE_PLAN.md (13 November 2026, commit `1de82df`)

Rules 121 -> 132; full suite 437 OK; default gate passes with every score unchanged and the same
finding counts on the healthy apps. No live model call was made.

- **Phase 0:** `bench.run --triage` scores the triaged report next to the raw one (retention of
  true positives, false positives removed); the cached-rerun bug is fixed. The coverage-tier gate is
  in CLAUDE.md: post-triage precision >= 0.80 and retention >= 0.98 before a rule is promoted.
- **Coverage tier:** `--profile coverage` (`Rule.tier`, `ScanOptions.profile`, `opensast/packs/coverage/`)
  adds a broader low-confidence pass tagged `tier: coverage`, shown in its own report section and
  never counted for `--fail-on`. `bench.run` refuses `--write-baseline` for a coverage run.
- **New rules:**
  - SAST-XMLI-001: XML built from input, CWE-91; Java, C#, PHP, JS and Python.
  - SAST-SECRET-004: well-known default passwords in config files, CWE-1392.
  - SAST-SQLI-003: HQL/JPQL.
  - SAST-CSRF-002: a cookie-session route with no CSRF defence; coverage tier.
  - SAST-HDR-001, -002 and -003: clickjacking, security headers turned off, TRACE allowed; CWE-1021, 693, 650.
  - SAST-CONF-009: the project folder served as static files, CWE-538.
  - SAST-DOS-003: upload limits removed, CWE-770.
  - SAST-RESET-001: a reset link built from the Host header, CWE-640.
  - SAST-AUTHZ-004: access decided on the raw request path, CWE-863; Java, JS and PHP only, because
    Go's ServeMux and ASP.NET Core clean the path first.
  - SAST-SESS-001 also reports session ids and reset tokens made from the clock (Java, C#, JS, Python).

  Probes are in `tests/probes/coverage/`; config-file probes (web.config, server.xml, httpd.conf,
  application.properties) are in its `conf/` folders.
- **Inline scripts:** JavaScript in HTML, JSP, Razor, ERB, EJS, Handlebars, Twig and Jinja
  templates is now analysed.
- **Tags:** CWE 1395, 564, 311 and 331 added to existing rules. Juliet Java misses 400, 789, 259,
  321 and 329 are fixed; 256 and 598 are still open.
- **SAST-CSRF-002 on real apps:**
  - DVNA reports 5, including the documented modifyproduct and useredit flaws.
  - NodeGoat reports 4, including the documented `/profile`.
  - PyGoat and the Flask tutorial report 3 each, all real.
  - JuiceShop, RailsGoat, JHipster, eShopOnWeb, Koa, Express and Laravel report 0.

  These are not labelled in `bench/labels` yet.
- **Noise check:** the headers, CONF-009, DOS-003, RESET-001 and AUTHZ-004 rules were run over 47
  benchmark and healthy apps (all but commons-text and gson). They found only 2 hits, both in
  Flask's own tests (`static_folder=""`).
- **Performance:** the Java `predictable` name sink first walked every definition for a CSPRNG
  call on every tainted store. On commons-text that made summary rounds 2 and 3 about 9x slower.
  The name and category are now checked first, and the walk keeps a visited set.
  Separately, commons-text and gson still crawl in summary round 4 on `StrBuilder`-style fluent
  classes (2 methods/s and falling). This happens at both earlier commits too, so it is the
  `apply_summaries` growth in plan 1.6, not new.
- **Open:**
  - CWE 620 (password change without the old password), 1236 (CSV injection), and 539, 204, 138,
    213, 436, 362 and 1059, all coverage tier or documented as runtime-only.
  - Language parity for E2 (Flask session, Java `setAttribute`), E4 (stored flows and ORMs outside PHP)
    and E9 beyond routes.
  - CSRF and ACL labels for DVNA and NodeGoat.
  - A first `--profile coverage --triage` benchmark run against a live model.

## Engine work E0-E9 from EngineWork.md (13 November 2026, commit `40936ee`)

DVWA: recall 0.306 -> **0.944** (11 -> 34 of 36), precision 0.917 -> **1.0**. `bench/baseline.json`
updated for DVWA only (`--only DVWA --write-baseline`, after each item); every other target
unchanged after each item: the default gate passed, and SARD-PHP (0.59/0.699), SARD-PHP-2022
(0.848/0.922) and the healthy PHP projects (laravel, PHPMailer, guzzle, koel) did not move.

- **E0, per-element checks.** `is_numeric($octet[0])` (and the other type checks and validating
  `filter_var()`) now refine that element only (`php_taint.slot_of`, a slot fact in
  `python_taint_v2.out_edges`). The join now gives a slot that one path never split off the
  container's taint on that path (`join_into`), so a check inside an `if` no longer clears the
  element after the `if`. Fixes the `exec/source/impossible.php` false positive.
- **E1, include/require flow.** At an include whose file can be worked out, the included file's
  top-level code runs with the includer's variables, and what it leaves on the paths that carry
  on (not those ended by `exit`/`die`: `stops_here`, `fallthrough_env`) comes back, joined over the
  possible files. Paths are resolved from constants, `define()` in the flow, `__DIR__`/`__FILE__`,
  `dirname()`, concatenation and interpolation, and variables only ever assigned constants
  (DVWA's `switch` over levels); relative to the including file, then to the entry file. Depth
  8, recursion guarded, at most 16 values per path, 20,000 nested runs per project. DVWA fi
  0/3 -> 3/3, xss_r 0/3 -> 3/3.
- **Every way in is kept.** `Taint.also` records the other files (with what each is sanitised
  for) whose data merged into a value; a finding lists them as `other_sources` in the JSON
  report, so one sink reached from `low.php` and `medium.php` names both, and an `impossible.php`
  that escapes is not named.
- **Scorer (owner's decision).** File-scope labels (`bench/score_labels.py`, only DVWA uses them)
  are hit by a finding in the file, or by one whose trace starts in the file or lists it in
  `other_sources`. Test: `tests/test_bench_labels.py`.
- Probes: `tests/probes/php/{checks,include,session,stored,dom,upload,csrf,tokens,brute}/{vulnerable,safe}`;
  `tests/test_php.py` `Probes` walks every topic and checks the rules each topic expects.
  `tests/test_inline_scripts.py`, `tests/test_bench_labels.py`. Full suite 417 OK; probes for
  upload, csrf, tokens and brute too.
- Gate: default gate passed (exit 0). SARD-PHP 0.59/0.699 and SARD-PHP-2022 0.848/0.922
  unchanged; healthy PHP (laravel, PHPMailer, guzzle, koel) unchanged findings.
- **E2, session values set from the request.** `$_SESSION['k'] = <request data>` anywhere in the
  project makes reads of the same constant key a source (`session value set from request data
  (file:line)`, medium confidence, carrying the sanitisation of the stored value). Keys only set
  from server values, and dynamic keys, stay trusted; `$_SESSION` is still a source everywhere only
  with `--local-sources`. The stores are learned in a first pass (`PHPProject.compute_summaries`
  runs every method's analysis, which `analyze()` reuses); when there are any, everything is
  analysed once more. DVWA sqli 2/3 -> 3/3. Python `session[...]` and Java `setAttribute` are open.
- **E3, heredocs.** Already worked (heredoc interpolation, nowdoc literal, URL and `<script>`
  contexts); `test_heredoc_and_nowdoc_output_contexts` pins it.
- **E4, stored XSS through a table.** At a SQL call (`mysqli_query`, `->query()`, ...) the query's
  pieces are parsed: `INSERT INTO t (cols) VALUES (...)` / `UPDATE t SET c = ...` record which file
  wrote untrusted data to which column and what it was sanitised for; a constant
  `SELECT cols FROM t` marks its result, and rows fetched from it (`mysqli_fetch_*`, `->fetch*()`)
  are `stored data from t.col (written at file:line)`, medium confidence, trace starting at the
  write. Only HTML output is checked for stored data for now (`STORED_ONLY_FOR`); second-order SQL
  injection is left for a later, separately gated step. No ORM; prepared statements with bound
  parameters are not followed (DVWA impossible.php uses them and stays clean). DVWA xss_s 0/3 -> 3/3.
- **E5, DOM XSS in inline scripts.** `opensast/inline_scripts.py` cuts `<script>` blocks that read
  something the browser controls out of PHP pages, blanks the rest (lines kept) and gives them to
  the JavaScript engine under the page's path. Finds DVWA's `xss_d/index.php:53`. DVWA's xss_d
  labels are on `source/*.php`, which the flow never touches; by the owner's decision a label may
  name `covered_by` files (`bench/labels/dvwa.json`), and the three vulnerable xss_d levels are
  covered by `xss_d/index.php` (impossible.php is not mapped: the engine cannot tell that level's
  page apart). DVWA xss_d 0/3 -> 3/3. `.html` and template files are not covered yet.
- **E6, uploads** (the existing SAST-DESIGN-001, now with data flow in the PHP engine):
  `move_uploaded_file()` to a name built from request data, in a function that compares no
  request value with a file extension (`== "jpg"`, `in_array($ext, [...])`, `preg_match('/\.(png|jpg)$/')`).
  A check of `$_FILES[..]['type']` does not count. DVWA upload 2/3 (high checks the extension of
  the same name: quiet, as the brief expects); impossible clean.
- **E7, missing CSRF protection** (new SAST-CSRF-001, CWE-352): an UPDATE/INSERT/DELETE driven by
  request data (a tainted value, or a dynamic query in a function that reads `$_GET`/`$_POST`) in a
  function or page, with what it includes, that checks no anti-CSRF token (`checkToken()`,
  `*verify*token*`, `wp_verify_nonce`, `hash_equals($_SESSION['..token..'], ...)`, a comparison
  with a session token). A Referer/Origin check is named as weak; GET is high severity. PHP pages
  only: the framework-route version (middleware, Spring, Django, Express) is still to do and must
  be measured on DVNA, NodeGoat, JuiceShop and RailsGoat first. DVWA csrf 2/3 (high uses
  checkToken); it also reports DVWA's guestbook, bac and captcha pages, which change data with no
  token (at captcha high a per-request CAPTCHA arguably blocks forgery: review).
- **E8, predictable session tokens** (new SAST-SESS-001, CWE-330/340): `setcookie()` of a
  session-like name with a value built only from counters (`$x++`, `$_SESSION['k']++`), `time()`,
  `microtime()`, `uniqid()` without more_entropy, `date()`, and hashes of those; any CSPRNG part
  makes it unpredictable (weak PRNGs stay with SAST-CRYPTO-003). Needed a frontend fix:
  `$a['k']++` / `$o->n++` now write back (only `$x++` did). DVWA weak_id 3/3, impossible clean.
- **E9, brute force on plain PHP logins** (SAST-RATE-001): a query on a users-like table with a
  password condition, built from request data, in a function with no failed-attempt state (an SQL
  text mentioning fail/attempt/lock), rate-limit or CAPTCHA call; `sleep()` is noted, not counted.
  Prepared statements with bound parameters are not recognised as login queries yet. DVWA brute
  3/3, impossible clean.
- Docs: README (PHP engine), `opensast/checklists.py` (SESS-01, SESS-05), `docs/CWE_COVERAGE.md`
  regenerated, and `docs/CHECKLIST_COVERAGE.md` rows 23, 42 and 45 (the owner checks that file
  before it is published).
- Windows fix (plan 1.3): redirected CLI output (`opensast cwe -f markdown > file`, a pipe) was
  written in the ANSI code page and failed with UnicodeEncodeError on the check marks;
  `cli._utf8_output()` now writes UTF-8 to files and pipes (a console is left alone). Checked from
  Git Bash and Windows PowerShell 5.1; test: `tests/test_cli_output.py`. Full suite 418 OK.

## AI triage, Phases 1-4 (13 November 2026, commit `c4a7d94`)

`--triage` (an agent that annotates findings with a cited verdict) and `--triage-code` (looks
where the engine was silent, proposes model-pack entries, confirms them by an engine re-run and
reports the rest as AI-only leads) are built, with the `packs proposals|approve|reject`
subcommands, `--triage-only`, `--triage-diff`, `--triage-show` and the `[triage]` settings. New
code is in `opensast/triage/`. Engine changes are opt-in: `ScanOptions.record_unmodelled`, and
`.opensast/packs/local.toml` is loaded when present. Tests: `tests/test_triage.py` (47, mocked
model), full suite 382 OK. Never run against a live model; that check and Phase 5 (feedback,
`triage review`/`stats`, deprecating `--review-gate`) are open. Details, decisions and open items:
`docs/AI_TRIAGE_NOTES.md`. This also addresses plan item 1.5 in part: the new layer is fully
tested offline, but the live check is still to do.

## Scan progress and logging (13 November 2026, commit `c4a7d94`)

`--progress auto|bar|log|off` and `--log-file FILE` (`opensast/progress.py`). The scan reports its
phases (discovery, reading files, each tree-sitter engine's types, summary rounds and taint
analysis, the Python call graph and analysis, secrets, routes, filtering, AI triage and the
code-triage re-run) with an ETA based on the phase's average rate. The default `auto` is silent
unless stderr is a terminal, so tests, benchmarks and reports are unchanged. With no reporter
installed, library calls hit a no-op. Tests: `tests/test_progress.py` (20); full suite 404 OK.
Checked on `samples/vulnerable` and JuiceShop: same findings in every mode and no measurable
overhead. The log's per-phase timing table is a starting point for plan item 1.6.

## NIST's full downloads wired in (12 November 2026, first run on Windows)

The six zips from samate.nist.gov in `%USERPROFILE%\opensast-bench\Downloads`:

| Zip | Layout | Target |
|---|---|---|
| `2017-10-01-juliet-test-suite-for-java-v1-3` | Juliet (113 CWE folders) | `NIST-Juliet-Java-full` (`juliet`) |
| `2020-08-01-juliet-test-suite-for-csharp-v1-3` | Juliet (106 CWE folders) | `NIST-Juliet-CSharp-full` (`juliet`) |
| `2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3` | Juliet | `NIST-Juliet-C-full` (`juliet`) |
| `2022-05-12-php-test-suite-sqli-v1-0-0` | per case, 248,592 folders | `NIST-PHP-2022-full` (now `manifest`) |
| `2016-09-12-csharp-vulnerability-test-suite` | per case, 32,003 folders | `NIST-CSharp-VTSG-full` (new, `manifest`) |
| `2022-08-11-juliet-c-cplusplus-v1-3-1-with-extra-support` | per case, 64,099 folders | `NIST-Juliet-C-1.3.1-full` (new, `manifest`) |

NIST now serves suites as one folder per case (`<id>-v1.0.0/src/...` plus a `manifest.sarif`
with the state `bad`/`good`/`mixed` and the CWE), not the flat `<id>_CWE89_0.php` files of the
sample the `php2022` scorer reads, so `NIST-PHP-2022-full` as written would have scored zero
cases. New `bench/score_manifest.py` scores that layout (whole-case labels; Juliet's `mixed`
cases by bad/good regions; safe VTSG cases, which carry no CWE taxon, by the CWE in the file
name), and `bench/sample.py` copies every Nth case so a run can start small
(`tests/test_bench_manifest.py`). The archive URLs of the two new targets follow NIST's naming
for the other four; they were not fetched (the zips were already local).

First runs, one slice per suite (`--local-sources`; samples under `opensast-bench\samples`):

| Suite, slice | Cases | Recall | Precision | Score (TPR-FPR) | Time |
|---|---:|---:|---:|---:|---:|
| PHP 2022 full, every 500th case | 498 | 0.899 | 0.973 | 0.894 | 6 s |
| C# VTSG full, every 100th case | 321 | 0.979 | 0.894 | 0.812 | 6 s |
| Juliet C/C++ 1.3.1, every 200th case | 321 | 0.062 | 0.513 | 0.003 | 17 s |
| Juliet C/C++ 1.3, CWE-78 folder | 4,800 | 0.0 | - | 0.0 | 116 s |
| Juliet Java 1.3, CWE-89 folder | 2,220 | 0.919 | 1.0 | 0.919 | 405 s |
| Juliet C# 1.3, CWE-89 folder | 999 | 0.946 | 1.0 | 0.946 | 91 s |

Against the git mirrors: Juliet Java and C# CWE-89 equal the baseline exactly (0.919 and 0.946,
no false positives), so the full zips and the mirrors hold the same cases. PHP 2022 (sample 0.848 / 0.922) and C# VTSG (SARD-CSharp 0.978 /
0.856) agree within sampling noise; both full suites hold up. C/C++ agrees with Juliet-C's 0.105
recall: CWE-78 is 0 in both (no command-injection finding at all in 4,800 cases: the regex engine
has no socket/file/environment sources, step 7), and the hits that do exist are buffer-overflow
pattern rules firing equally in bad and good code (CWE-121/122/134/789 at precision 0.5).
PHP misses concentrate in `xss_javascript_no_enclosure` (8 of 12). Not put in `bench/baseline.json`:
these are slices, and the scores should be baselined from complete runs.

Complete runs (12 November, `--local-sources`, per-case suites in batches of 10,000 and 5,000,
Juliet per CWE folder; every CWE of each suite, so CWEs OpenSAST has no rule for count as misses):

| Suite | Cases | Recall | Precision | Time |
|---|---:|---:|---:|---:|
| PHP 2022 (SARD #114) | 248,592 | 0.886 | 0.911 | 86 min |
| C# VTSG (2016) | 32,003 | 0.978 | 0.884 | 17 min |
| Juliet Java 1.3, all 112 CWEs | | 0.286 | 0.964 | 72 min |
| Juliet C# 1.3, all 105 CWEs | | 0.225 | 0.994 | 56 min |
| Juliet C/C++ 1.3, all 118 CWEs | 64,099 bad + 64,099 good parts | 0.059 | 0.530 | 35 min |
| Juliet C/C++ 1.3.1 (per case) | 64,099 | 0.059 | 0.530 | 97 min |

The two per-case suites agree with their slices and with the git mirrors: PHP and C# taint is as
good on the full suites as on the samples. Juliet Java and C# score low overall only because most
of their CWEs have no OpenSAST rule (numeric, resource, error-handling classes); on the CWEs
OpenSAST covers they match the mirrors (Java 0.645 on 27 CWEs, C# 0.947 on 19), and precision
stays at 0.96 and 0.99. C/C++ has hits in only 8 of 118 CWEs: use-after-free and double free at
precision 1.0 (recall 0.30), dangerous functions (CWE-242) 18 of 18, and the buffer-overflow and
format-string pattern rules (CWE-121/122/134) firing equally in bad and good code (precision
0.50, score 0): 7.2's C/C++ work. Not baselined yet: the gate runs the mirrors; decide whether
`-Set full` gets its own baseline file. The Juliet runs also scan the zips' `antbuild` folders
(Ant scaffolding, no test cases): harmless, but `split` could skip them.

Next for this item: pin SHA-256s for the zips in `corpus.json`.

## Status after the route-inventory run (12 November 2026, 0.11.0)

Done, with tests (`tests/test_routes.py`, `tests/test_jwt.py`, `tests/test_checklist.py`; probes in
`tests/probes/routes/` and `tests/probes/jwt/`, a vulnerable and a safe twin per framework):

- **G6.1 / 2.3 (first half)**: `opensast/routes/` builds a route inventory (method, path, handler,
  guards, explicit public markers, the handler's source) for Flask, Flask-RESTful, FastAPI, Django,
  DRF (views, viewsets, routers), aiohttp, Express (router mounts, `use()` order, `route()` chains),
  NestJS, Next.js (app and pages router, middleware matchers), Spring MVC (class prefixes,
  `@PreAuthorize`, `SecurityFilterChain` with `permitAll`/`hasRole` matchers), JAX-RS, servlets,
  ASP.NET Core (controllers, conventional MVC actions, minimal APIs, `MapGroup`, `FallbackPolicy`),
  Laravel (nested groups, resources, controller middleware), Symfony (attributes, `access_control`),
  Slim, Rails (`before_action`/`skip_before_action` through the controller chain) and gin/echo/chi/mux.
  `opensast routes` prints it (text, JSON, CSV, `--unguarded`).
  New rules on top of it: **SAST-ACL-001** missing authentication (only in an app that
  authenticates other routes; the app is the folder of the nearest manifest), **SAST-ACL-002** a
  path guarded for one method and not another, **SAST-ACL-003** IDOR (an id from the URL into a
  lookup with no owner, tenant or permission check; low confidence), **SAST-ACL-004** admin route
  with only a login check, **SAST-RATE-001** credential endpoints with no limiter or lockout.
  On the benchmark apps: NodeGoat's `/allocations/:userId` IDOR, DVNA's admin pages open to every
  user, DVPWA's unauthenticated grade and student POSTs and JuiceShop's basket-item update are found.
- **G6.9 (most)**: SAST-JWT-001 algorithm not pinned or HMAC/RSA mixed, SAST-JWT-002 literal or
  literal-default keys, SAST-JWT-003 sensitive claims (or a whole user object), SAST-JWT-004
  lifetime over 30 days / no expiry / long clock skew, SAST-JWT-005 aud/iss checks off,
  SAST-OAUTH-001 state or PKCE off and the implicit flow, SAST-OAUTH-002 wildcard redirect URIs;
  for JavaScript, Python (AST, incl. Flask-JWT-Extended and SimpleJWT settings), Java, C#, PHP, Go,
  Ruby and Spring config. ASP.NET `ValidateAudience = false` moved from AUTH-001 to JWT-005.
- **Part 6 `checklist` field**: every rule carries WSTG test ids and API Top 10 2023 risks
  (`opensast/checklists.py`), shown in JSON, SARIF tags, HTML and Markdown; `--checklist wstg|api2023|
  WSTG-ATHZ-04|API1` filters scan results and `opensast rules`; `opensast checklist` prints the
  rule-per-item table. CHECKLIST_COVERAGE.md still holds the per-test-case notes (it quotes the
  checklists, which are not bundled with the tool).
- **Performance**: the lexer jumps to the next comment or quote instead of stepping one character
  at a time: same output on 3,685 files, 5x faster, which is most of the regex engine's time.
  The route checks add about 5 s to a 60 s BenchmarkJava scan; `--no-routes` turns them off.

Checklist coverage now: 61 test cases covered (was 47), 65 partly (49), 49 gaps (79), 31 runtime-only.
P1: web 32 of 35, API 22 of 26 covered or partly covered.

Default gate unchanged (every score equal to the baseline). Not done yet from G6.1: ids taken from
the request body, tenant isolation, CSRF middleware missing on cookie-session apps (2.3 CSRF-001),
authorisation decided on the raw path string, the OpenAPI diff, and access-control labels for the
benchmark apps (the label sets do not list access-control flaws yet, so these rules are measured
only by the probes). G6.9 left: jku/x5u/kid from the token header, prefix-matched redirect URIs.

## Status after the 0.10 run (12 November 2026)

Done, with tests (`tests/test_robustness.py`, `tests/test_owasp2025.py`, `tests/test_modern_probes.py`
and `tests/probes/modern/`, a vulnerable and a safe twin per stack):

- **1.1** deep nesting costs only the method (and one error line per file), not the language.
- **1.2** minified/bundled JavaScript is skipped by default (`--include-minified`), still checked for secrets.
- **1.7** stale docstrings and `--engine` help, dead code in `js_taint`, unused imports, the
  placeholder-free f-strings, `splitlines()` in `deps.py`; C# lambdas and anonymous methods are
  lowered in place (Java lambdas are not yet).
- **1.8** (part) Juliet Java 1.3 and Juliet C/C++ 1.3 (git mirrors), RailsGoat and GoVWA (hand
  labels) added; NIST's full zips (Juliet Java/C#/C, PHP 2022 all 248,592 cases) are optional
  `archive` targets the harness downloads and unpacks; `--suite NAME=PATH`, `--list`, and
  `--write-baseline` now merges. `docs/LOCAL_RUN.md` and `scripts/*.ps1` run them on Windows.
- **2.1** every rule has an OWASP Top 10:2025 category (`Rule.owasp2025`), shown in all reports,
  `--owasp 2025:A01`, `opensast owasp --year 2025`.
- **2.2** items 1 to 7: Fetch API `Request`/`Response` (Next.js, SvelteKit, Hono), ASP.NET Core
  minimal APIs (lambda parameters, `Results.*`, `HttpClient`, untyped EF Core raw SQL, implicit
  usings), Laravel/Symfony (`laravel.toml`, `{property}` sources, untyped `whereRaw`), Spring
  (`RestTemplate`, `WebClient`, SLF4J/Log4j 2, `@RestController` String returns as XSS), httpx /
  aiohttp clients and typed client objects in Python, Express cookie flags, credentialed CORS,
  `res.render(view, req.body)`.
- **2.4** (part) prototype pollution: new rule SAST-PROTO-001 (CWE-1321) with lodash, deepmerge
  and friends as sinks.
- **2.5** (part) LLM-001: Python `[[source]] threat = "model"`; `llm.toml` makes OpenAI,
  Anthropic, Bedrock, Google, Mistral, Ollama and LiteLLM call results sources.
- Ruby: `constantize` is unsafe reflection (new `receiver` sink kind in the regex engine).
- Java: local sources (`java/local.toml`: getenv, system properties, readers, `ResultSet`,
  `Properties`), `sendError` as an XSS sink, XML escaping safe for XPath, and format-string,
  `setCatalog`/`System.setProperty` and `Class.forName` sinks. Juliet Java went from 0.13 to 0.62
  (injection CWEs 0.23 to 0.92).

Measured this run: Juliet Java 0.62 (recall 65%, precision 96%), Juliet C/C++ 0.01, RailsGoat
11/12, GoVWA 1/6; the default gate, the Python v1 gate and the NIST C#/PHP gate all pass.

New finding for **1.6**: scanned as one project, Juliet Java (20,840 files) grew past 4 GB and
had not finished after 40 minutes, inside `apply_summaries` (sink hits re-created with longer
traces on every call path). Per CWE folder (`"split"` in `bench/corpus.json`) it takes 12
minutes. Cap the hits a summary keeps per (category, sink line), share trace prefixes instead of
copying them, and test on Juliet Java without `split`.

Added after the run: **Part 6** maps the PT-Web and PT-API Essential v2.0 pentest checklists
(206 test cases) onto the rules; 47 are covered, 49 partly, 79 are SAST-closable gaps (G6.1 to
G6.10) and 31 are runtime-only.

Still open from this brief: 1.3 (Windows CI), 1.4 (needs the owner), 1.5 (live AI run), 1.6,
Java lambdas, the rest of 1.8, Spring mass assignment, 2.3 (route inventory and access control),
2.4 DOM/postMessage/ReDoS/zip slip, 2.5 LLM-002..005, 2.6 to 2.9, and Parts 3 to 5. GoVWA shows
the Go regex engine's limits (1 of 6: the SQL injection is cross-function, and a sanitiser in
one branch of an `if` removes the taint on both).

## How to use this brief

- Work in priority order: Part 1 (defects) first, then Part 2 (detection for today's
  applications), then Part 3 (engine depth). Each item is independent unless it says otherwise.
- The rules of the house, which every change must keep:
  1. `python -m unittest discover -s tests` passes on Python 3.9 and 3.13.
  2. `python -m bench.run --gate` passes; no category's recall or precision may drop. If a
     score moves on purpose, re-baseline in the same change and say why.
  3. Snapshot changes (`tests/snapshots/`) are reviewed line by line, never blindly regenerated.
  4. Sources, sinks and sanitisers go in TOML packs (`opensast/packs/<language>/`), not in
     engine code. Engine code is for semantics a pack cannot express.
  5. Every new rule gets a vulnerable line and a safe line in `samples/`, and a test.
  6. No new required dependencies. Do not commit or push unless the owner asks.
- Evidence in this file comes from three things run on 11 November: a lint pass, a probe of
  seven small files written in the style of current frameworks (reproduced in Appendix A),
  and three malformed JavaScript files. Reproduce a gap before fixing it; add the probe line
  to the tests when it is fixed.

## Where things stand

- Gate: passes (re-run after all 0.9 engine changes). OWASP Benchmark Java 1.00, Python 0.72;
  Juliet C# 1.3 0.95 with no false positives; NIST PHP 2022 sample 0.83; NIST C# 0.72;
  NIST PHP (SARD 103) 0.49; Juice Shop 16/19, DVNA 6/6, NodeGoat 9/9.
- 278 tests pass. 106 rules. Five languages on the IL solver (Python, Java, C#, PHP,
  JavaScript/TypeScript); the rest on lexer + regex packs.
- Never run on Windows by the author of these changes. Six Windows test failures the owner
  saw before 0.8 are unexplained.
- The AI features (`--ai-explain`, `--ai-summary`, `--review`) have only been run against a
  scripted model and a botocore stub, never against a live Bedrock or Anthropic endpoint.

---

## Part 1. Defects to fix first

### 1.1 One bad file can silence a whole language (high)

A JavaScript file with 3,000 nested parentheses makes the scan report
`<javascript>: recursion limit hit during javascript analysis` and drop **every** JavaScript
taint finding in the project. `engine.scan` catches `RecursionError` around
`ts.analyze()` for the whole project, and `JavaProject.compute_summaries`/`analyze` re-raise it.
The same structure serves Java, C# and PHP.

Fix: catch `RecursionError` per file at parse/lowering (`add_file`) and per method in
`method_types`, `summarise` and the final analysis loop; record a `skipped` error naming the
file and carry on. Lower expressions iteratively where the recursion is in our code
(`JSLowerer._jexpr` on long `a + b + c ...` chains is the common case in minified bundles).
Done when: the three files in Appendix B produce findings for the other files in the folder,
and each bad file is listed once under errors.

### 1.2 Minified and generated JavaScript (high)

Related to 1.1: bundles (`*.min.js`, `dist/`, webpack output, files with lines over ~5,000
characters) are analysed like source. They are slow, recursion-prone and produce findings
nobody can act on. Fix: skip them by default (name patterns plus a long-line heuristic), list
them as skipped, add `--include-minified`. Done when Juice Shop's and Parse Server's scan
times do not rise and a bundle in a test folder is reported as skipped.

### 1.3 Windows has never been verified (high)

Do this on a real Windows machine or CI runner, not by reasoning:
- add `windows-latest` (and `macos-latest`) to the test matrix in `ci.yml`;
- run the suite; fix path handling (`os.sep` in `module_id`/`resolve_spec`, report paths,
  `fnmatch` on backslashes in `Workspace`), CRLF in snapshot comparison and sample files
  (`.gitattributes` with `* text=auto eol=lf` for `samples/` and `tests/snapshots/`), console
  encoding for the text report (`→`, `·` on cp1252), and long paths in the bench cache.
Done when the suite is green on Windows in CI.

### 1.4 CI workflow is out of date (done 24 December 2026, see the top; the stale baseline files remain)

`.github/workflows/ci.yml` could not be edited from the session that made 0.8/0.9. It still
needs: `pip install . jsonschema` in the tests job (tree-sitter is required now); removal of
`--engine java=treesitter` steps and `baseline.*-treesitter.json` references; an optional
job for `python -m bench.run --gate --only Juliet-CSharp,SARD-PHP-2022,SARD-CSharp,SARD-PHP`.
Four stale baseline files should be deleted: `bench/baseline.java-treesitter.json`,
`.csharp-treesitter.json`, `.php-treesitter.json`, `.python-v2.json`.

### 1.5 The AI features are unverified against a real model (high)

Run each once against Bedrock and the Anthropic API with a tiny budget and record what
happens: `--ai-explain --ai-max-findings 2`, `--ai-summary`, `--review --review-max-findings 2`,
`--review-hunt --review-hunt-files 1`. Things likely to need attention: the default model id
(`us.anthropic.claude-sonnet-5-5`) may not be enabled in the account, so the error path
matters; `temperature: 0` may be rejected by some models; tool-use replies with parallel
tool calls; token accounting; throttling backoff under `--review-workers 4`. Add a
`opensast ai-check` (or `--ai-check`) command that sends one small request and prints a
plain pass/fail with the fix, so users can test their setup without a scan.

### 1.6 Performance regressions to measure (medium)

- (Done 18 November for the tree-sitter engines: worklist summaries, see the status section.)
  `MAX_SUMMARY_ROUNDS` went from 4 to 6 and `main_runs` is now cleared when the round limit
  is hit. OWASP Benchmark Java rose from about 67 s to about 95 s, Juliet C# from 385 s to
  463 s. Replace the fixed-round loop with a worklist over the call graph: re-summarise a
  method only when a callee's summary changed, in reverse topological order with SCCs
  iterated to a fixed point. This should be faster than 4 rounds and exact.
- No parallelism. Parsing and lowering are per-file and independent: do them in a process
  pool (`--jobs`, default CPU count), keeping the solver single-process. Tree-sitter nodes do
  not pickle, so lower to IL in the worker and return the IL.
- No incremental mode. Add a cache keyed by file hash + pack hash + version for per-file IL
  and for whole-file pattern/secret findings (`--cache DIR`), so CI on a pull request
  re-analyses only changed files and their dependants.
Done when Benchmark Java is back under 70 s single-process and scales with `--jobs`.

### 1.7 Correctness debts found in review (medium)

- `Finding.snippet` was wrong for any file containing a form feed until `source_lines` was
  introduced this round. Audit every remaining `splitlines()` (`deps.py`, `config_analyzer`,
  `secrets`, `GenericAnalyzer` line arithmetic) and the lexer's line counting for the same
  class of bug; add a test file with `\f`, `\v`, `\x1c` and a lone `\r`.
- `engine._binary` is a new heuristic (a few NUL bytes are tolerated). Add tests for UTF-16
  without a BOM, a PNG, and a text file with one NUL.
- Dead code: `JSFunctionAnalysis.is_json` has a branch that returns False either way;
  `nosql_objects` has `self.summary_mode and False`. Remove or finish.
- `JSProject.callees` does not resolve calls on `this` to class methods through
  `receiver_type` when the class is a constructor function with prototype methods defined in
  another file. Add a test and fix.
- The C# frontend skips lambdas, anonymous methods and local functions entirely
  (`lower_csharp._SKIP`, `_jexpr`), and the Java frontend skips lambdas. JavaScript lowers
  closures in place; port that (`closure()` in `lower_js.py`) to C# and Java. This is what
  makes ASP.NET minimal APIs invisible (see 2.2).
- Stale text: module docstrings in `lower_java.py`, `lower_csharp.py`, `lower_php.py`,
  `java_taint.py`, `php_taint.py` still call tree-sitter optional and mention
  `--engine java=treesitter`; `cli.py` `--engine` help omits JavaScript; README says
  "105 rules" (106) and "12 languages".
- Two f-strings without placeholders (`reporters/markdown.py:23`, `languages.py:989`).
- 19 broad `except Exception` blocks: each should either name the exceptions or record the
  error in `result.errors`. Silent ones hide engine crashes.
- Suppression comments are not checked: a `sast-ignore SAST-XYZ-999` with a rule id that
  does not exist, or one that suppresses nothing, should be reported (`--report-unused-ignores`).

### 1.8 Benchmark hygiene (medium)

- `SARD-PHP-2022` is a 1,955-case sample from a third-party repository of NIST suite #114
  (248,592 cases). Get the full suite from samate.nist.gov on a machine that can reach it,
  host a pinned copy, and re-baseline. Expect the score to move.
- Juliet C# is scored on 19 CWE folders. Add the remaining folders OpenSAST has rules for
  (CWE-15, 129, 190/191, 209, 256/259, 313-319, 321, 329, 336, 369, 400, 476, 523, 539, 598,
  606, 613, 643 done, 789) and report honestly which are out of scope.
- Add Juliet Java 1.3 (SARD #109): the Java engine has only the OWASP Benchmark, which it
  scores 1.00 on, so it no longer measures anything.
- Hand labels (`bench/labels/`) were written by the same author as the engine. Have a second
  reviewer check `juiceshop.json` and add the bugs the engine does not find; a label set
  built from the tool's own hits flatters it.
- Add one benchmark per regex-only language (Go: `govwa` or `OWASP Go-SCP` examples; Ruby:
  RailsGoat; Kotlin/Android: `DIVA`/`InsecureShop`) before deciding which gets an engine next.
- Add a precision benchmark on real, healthy code: scan five popular repositories per
  language at pinned commits and track findings per 10k lines by rule. A rise there is a
  false-positive regression that the vulnerable-app benchmarks cannot see.

---

## Part 2. Detection for today's applications

The 2025 lists changed what "covered" means. OWASP Top 10:2025 (final January 2026) is:
A01 Broken Access Control (now includes SSRF), A02 Security Misconfiguration, A03 Software
Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design,
A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging
& Alerting Failures, A10 Mishandling of Exceptional Conditions (new). Every OpenSAST rule
is still tagged with a 2021 category.

The 2025 CWE Top 25 has eight entries with no OpenSAST rule: CWE-862 Missing Authorization
(rank 4), CWE-863 Incorrect Authorization, CWE-306 Missing Authentication for Critical
Function, CWE-639 Authorization Bypass Through User-Controlled Key, CWE-770 Allocation
Without Limits, CWE-77 Command Injection (trivial: add as a related CWE on SAST-CMDI-001),
CWE-476 NULL Pointer Dereference and CWE-122 Heap Overflow (C/C++ only).

### 2.1 Re-map to OWASP Top 10:2025 (small, do first)

Add `owasp2025` to `Rule`, keep the 2021 field. `--owasp` accepts `2025:A01` and bare codes
keep meaning 2021 for one release, then flip the default. Reports show both. SSRF rules move
to A01; dependency rules to A03 (supply chain); logging to A09; new exception-handling rules
(2.7) to A10. Add CWE-77 to SAST-CMDI-001. Update `opensast owasp`, `coverage.py`, the SARIF
tags and `docs/CWE_COVERAGE.md`.

### 2.2 Framework coverage: the probe's misses (highest value)

A 2026 codebase is more likely Next.js, FastAPI, Spring Boot, ASP.NET minimal APIs and
Laravel than Express, Flask, servlets, Web Forms and raw PHP. The probe found:

| Stack | Result on the probe | What is missing |
|---|---|---|
| Next.js route handlers (TS) | 0 of 6 found | everything below |
| ASP.NET Core minimal API (C#) | 0 of 4 found | lambdas not lowered; EF Core sinks |
| Laravel (PHP) | 2 of 5 (pattern rules only) | `Request` as a source; `DB::`, Eloquent raw sinks; `redirect()` |
| Spring Boot (Java) | 5 of 8 | `RestTemplate`/`WebClient` SSRF, Log4j/SLF4J log injection, returned HTML |
| FastAPI (Python) | 12 of 14 | `httpx.AsyncClient().get` SSRF, missing auth on a route |
| Express extras (JS) | 6 of 10 | prototype pollution, cookie flags, `res.render(view, req.body)`, CORS reflection with credentials |
| Go net/http (regex) | 6 of 6 | nothing on this probe |

Packs and small engine changes, in order:

1. **Web-standard `Request`/`Response` (JS/TS)**: one pack serves Next.js route handlers,
   Remix, SvelteKit, Hono, Cloudflare Workers, Deno and Bun.
   - Sources: `Request.json()/text()/formData()/url/headers`, `NextRequest.nextUrl`,
     `URL.searchParams.get/getAll`, `URLSearchParams.get`, `Headers.get`, `FormData.get`,
     `cookies().get` and `headers()` from `next/headers`, `params`/`searchParams` props of
     pages and route handlers (the second argument `{ params }`).
   - A TypeScript annotation `Request` with no import must mean the global Fetch `Request`,
     not `express.Request`; `req`/`request` by name should stay Express only when the file
     imports express or the handler has `(req, res)` shape.
   - Sinks: `new Response(html, {headers: {'content-type': 'text/html'}})`,
     `NextResponse.redirect`, `redirect()` from `next/navigation`, `Response.redirect`.
   - Server Actions (`'use server'`): every exported async function's parameters are
     untrusted, and an action without an auth check is a 2.3 finding.
2. **ORMs and query builders**: Prisma (`$queryRawUnsafe`, `$executeRawUnsafe`; and
   `Prisma.raw`; tagged `$queryRaw\`` is safe), Drizzle (`sql.raw`), TypeORM
   (`query`, `createQueryBuilder().where(string)`), Knex raw, Sequelize `literal`;
   SQLAlchemy `text()` with f-strings (done), Django `raw/extra/RawSQL`; EF Core
   `FromSqlRaw`, `ExecuteSqlRaw` (and `FromSqlInterpolated`/`FromSql` are safe), Dapper
   `Query/Execute` with concatenation; Spring `JdbcTemplate` (done), JPA
   `createQuery/createNativeQuery`, MyBatis `${}`; Laravel `DB::select/statement/raw`,
   `whereRaw/selectRaw/orderByRaw/havingRaw`; Go `database/sql`, GORM `Raw/Exec/Where(string)`.
3. **ASP.NET Core minimal APIs and controllers**: lower C# lambdas in place (1.7), treat
   `MapGet/MapPost/...` lambda parameters as request-bound, add `Results.Redirect`,
   `Results.Content/Text` with HTML, `HttpClient.GetAsync(url)` SSRF,
   `Process.Start(file, args)` argument injection, `File.ReadAllText`/`PhysicalFile`.
4. **Laravel and Symfony**: type `Illuminate\Http\Request` (and `request()` helper) with
   sources `input/query/post/get/all/only/cookie/header/file/route` and magic properties
   (`$request->name`); `redirect()`, `Redirect::to`, `response()->make`, Blade `{!! !!}`;
   Symfony `Request->query/request/cookies/headers->get`.
5. **Spring**: `RestTemplate.getForObject/exchange/postForEntity`, `WebClient...uri(x)`,
   `HttpClient`, `URL.openConnection` as SSRF; SLF4J/Log4j2/JUL loggers as log sinks;
   a `String` returned from a `@RestController`/`@ResponseBody` method built from request
   data as reflected XSS (medium confidence unless `produces` is JSON); `@ModelAttribute`
   and entity-typed `@RequestBody` saved straight to a repository as mass assignment.
6. **Python**: `httpx` (sync and async clients, module functions), `aiohttp.ClientSession`,
   `urllib3`; FastAPI/Starlette `Request.query_params/path_params/headers/cookies/json()/
   form()`; Pydantic models as taint carriers (a field of a request model is tainted);
   Django REST Framework `request.data/query_params`; Flask is done.
7. **Express extras**: `res.cookie` flags, `res.render(view, req.body)` (template option
   injection, CWE-1336), `cors({origin: true, credentials: true})` and origin reflection,
   `helmet` absent (low confidence, project-level), `express-session` weak/hard-coded secret
   and missing `cookie.secure`, `express.static` on a user-supplied root.

Done when the Appendix A probe finds every commented line and a safe twin of each file
finds none; then add Next.js, FastAPI, Spring Boot and Laravel apps to the benchmark set
(candidates: `vulnerable-nextjs` style apps, `DVGA` for GraphQL, `VAmPI` (FastAPI/Flask),
`crAPI` (multi-language APIs), `spring-petclinic` forks with seeded bugs, `OWASP WebGoat`).

### 2.3 Broken access control: the top category has no data-flow rule (large)

CWE-862/863/306/639 are ranks 4, 17, 21 and 24 in the 2025 Top 25 and A01 in OWASP 2025.
OpenSAST has only pattern rules here. Proposed checks, all route-aware:

- **Route inventory.** Build, per project, the list of HTTP entry points with method, path,
  handler and the middleware/decorators/attributes/filters that apply: Express/Koa/Fastify
  routers (including `app.use` order and router mounting), Next.js `app/**/route.ts` and
  `middleware.ts` matchers, FastAPI/Flask/Django routes with `Depends`, decorators and
  `permission_classes`, Spring `@RequestMapping` family with `@PreAuthorize`/`SecurityFilterChain`
  matchers, ASP.NET `[Authorize]`/`RequireAuthorization()`/`[AllowAnonymous]`, Laravel route
  groups and middleware. Expose it as `opensast routes` (useful on its own and for 2.9).
- **SAST-AUTHZ-001 missing authentication/authorisation (CWE-306/862).** A state-changing
  or sensitive-looking route (`POST/PUT/PATCH/DELETE`, or a path/handler name matching
  admin, delete, export, user, account, payment, config) with no auth guard, in a project
  where other routes have one. Confidence medium; the "other routes are guarded" condition
  is what keeps noise down.
- **SAST-AUTHZ-002 IDOR (CWE-639).** An identifier from the request (path/query/body id)
  reaches a data-access call (`findById`, `get(pk=)`, `WHERE id =`, `findUnique({where:{id}})`)
  and the same query or the handler does not also constrain by the authenticated principal
  (`req.user.id`, `request.user`, `Principal`, `User.Identity`, `auth()->id()`), and the
  result is returned or mutated. This is a taint query with a second, required "owner" fact.
- **SAST-AUTHZ-003 mass assignment (CWE-915).** The whole request body bound to a
  model/ORM create or update (`Model.create(req.body)`, `Object.assign(user, req.body)`,
  `User(**request.json)`, `repo.save(entityFromBody)`, `$request->all()` into
  `create/update/fill` with no `$fillable`), generalising today's SAST-INTEG-004.
- **SAST-CSRF-001 (CWE-352, rank 3).** Cookie-session apps with state-changing routes and
  no CSRF middleware/token (`csurf`, Django middleware removed or `@csrf_exempt`,
  Spring `csrf().disable()`, ASP.NET missing `[ValidateAntiForgeryToken]`, Laravel `except`
  list), and `SameSite=None` cookies. Skip pure bearer-token APIs.
- **SAST-JWT-00x.** `algorithms` containing `none` (done for JS), `verify=False`/
  `verify_signature: False` (done for PyJWT), missing `algorithms` allow-list (algorithm
  confusion), secret from a short literal, `jwt.decode` used where `verify` is needed, no
  expiry check; the same for jose, jjwt, System.IdentityModel, firebase/php-jwt.

### 2.4 Client-side and JavaScript-specific classes (medium)

- **Prototype pollution (CWE-1321).** Sources: request JSON. Sinks: recursive merge
  (`_.merge`, `_.defaultsDeep`, `_.set`, `deepmerge`, `$.extend(true, ...)`,
  `Object.assign` in a hand-written recursive copy), and `obj[a][b] = v` with both keys
  tainted. Sanitisers: key checks for `__proto__`/`constructor`/`prototype`,
  `Object.create(null)`, `Map`.
- **DOM XSS completeness.** `postMessage` handlers without an `origin` check feeding a DOM
  sink; `href`/`src` from URL data (`javascript:`) in React/Vue/Svelte/Angular templates;
  `v-html`, `{@html}`, `[innerHTML]`, `dangerouslySetInnerHTML` in `.vue`/`.svelte`/Angular
  templates (needs template parsing: tree-sitter grammars exist for Vue and Svelte);
  `document.location` assignment; `eval`-like sinks `setTimeout(string)`, `new Function`.
- **Open redirect and SSRF hardening.** Treat `startsWith('/')` as insufficient (`//evil`),
  flag allow-lists checked with `includes`/`indexOf` (Juice Shop's bug), and recognise the
  real fixes (`new URL(x).origin === allowed`, host allow-list after parsing). For SSRF add
  cloud metadata awareness (169.254.169.254) to the message and recognise
  `ssrf-req-filter`-style guards.
- **ReDoS (CWE-1333).** Today only nested quantifiers by regex. Add a small static
  checker for exponential and polynomial ambiguity in literal patterns (the
  `safe-regex`/`recheck` approach) and keep the taint rule for patterns built from input.
- **Path traversal on upload and archive extraction (CWE-22/434).** Zip slip and tar slip
  in every language (`extractall`, `ZipInputStream.getNextEntry` name joined to a path,
  `unzipper`, `adm-zip`, `System.IO.Compression`), original file names from multipart
  uploads used in paths, missing type/size checks on upload handlers.

### 2.5 LLM and agent applications (new area, medium-large)

Applications that call models are now ordinary application code. The OWASP Top 10 for LLM
Applications 2025 lists Prompt Injection (LLM01), Sensitive Information Disclosure, Supply
Chain, Data and Model Poisoning, Improper Output Handling (LLM05), Excessive Agency
(LLM06), System Prompt Leakage, Vector and Embedding Weaknesses, Misinformation and
Unbounded Consumption. Four of these are statically checkable:

- **SAST-LLM-001 Improper output handling (LLM05; CWE-94/78/89/79 by sink).** Make model
  output a **source** in the packs: OpenAI/Azure OpenAI (`chat.completions.create(...)
  .choices[].message.content`, Responses API `output_text`), Anthropic
  (`messages.create(...).content[].text`), Bedrock (`converse`/`invoke_model` bodies),
  Google GenAI, Cohere, Mistral, Ollama, LangChain (`invoke`, `predict`, `run`,
  `AIMessage.content`), LlamaIndex, Vercel AI SDK (`generateText().text`, `streamText`),
  Semantic Kernel, Spring AI. Sinks are the existing ones: `eval/exec`, shells, SQL,
  HTML responses, file paths, deserialisers, HTTP clients. Label `LLM output`, so the
  message says "model output flows into eval()". Today the probe's three such lines are
  reported, but as request data and only because the prompt was tainted.
- **SAST-LLM-002 Prompt injection surface (LLM01; CWE-1427).** Request data, fetched web
  content, file contents or database rows concatenated into a `system` message or into
  the instruction part of a prompt template, as opposed to passed as a separate user
  message. Low severity, informational on its own; raised to high when the same model call
  has tools (`tools=`, `functions=`, agent executors) whose implementations reach sensitive
  sinks, because that is the exploitable combination.
- **SAST-LLM-003 Excessive agency (LLM06).** Tool/function definitions exposed to a model
  whose implementation reaches a shell, arbitrary SQL, file write/delete, HTTP to arbitrary
  hosts, or code execution without an argument allow-list or a human confirmation step.
  Recognise `@tool` (LangChain, CrewAI, Agents SDKs), MCP server `tool` handlers,
  OpenAI/Anthropic tool schemas wired to functions, `PythonREPLTool`, `ShellTool`,
  `allow_dangerous_code=True`, `allow_dangerous_deserialization=True`.
- **SAST-LLM-004 Secrets and system prompts.** API keys for model providers in code (the
  secret detectors cover most; add any missing 2025-2026 key formats), credentials or
  internal URLs inside system prompt literals, and system prompts returned to the client.
- **SAST-LLM-005 Unbounded consumption (LLM10; CWE-770).** Model calls in request handlers
  with no `max_tokens`, no timeout, user-controlled `n`/`max_tokens`/model name, or inside
  an unbounded loop driven by model output (agent loops with no step cap).
- Unsafe model loading belongs here too: `pickle`-based `torch.load` without
  `weights_only=True`, `joblib.load`, `numpy.load(allow_pickle=True)`, Keras `Lambda`
  layers, `trust_remote_code=True` (CWE-502).

### 2.6 Supply chain (A03:2025) (medium)

Today: pinned dependencies against a built-in advisory list, OSV.dev opt-in. Add:
- lockfile-first resolution for every ecosystem and transitive dependencies (OSV batch API,
  cached; an offline database option `--osv-db DIR`);
- reachability: mark an advisory "imported" or "called" using the import graph the engines
  already build, and rank reachable ones first;
- hygiene rules: unpinned versions and `latest` tags, missing lockfile, `curl | sh` in
  Dockerfiles/CI, GitHub Actions pinned by tag instead of SHA (and known-compromised actions),
  `pull_request_target` with checkout of the PR head, `npm install` scripts enabled for
  untrusted packages, dependency confusion (private-looking names without a scope or
  registry mapping), typosquat distance to popular packages, `postinstall` scripts in the
  project's own `package.json`;
- SBOM output (`-f cyclonedx`), which also gives the report a dependency inventory.

### 2.7 Mishandling of exceptional conditions (A10:2025, new) (small-medium)

No rules today for CWE-248/390/703/754/755. Cheap, mostly AST-pattern checks on the five
parsed languages:
- empty `catch`/`except: pass` around security-relevant calls (auth checks, signature
  verification, permission lookups): the dangerous form is **fail-open**, where the handler
  falls through to the success path;
- authentication/authorisation functions that return a truthy default or `None` on error;
- `catch (Exception)` that swallows and continues in a request handler;
- unhandled promise rejections in Express 4 async handlers, missing `await` on a promise
  whose result gates access;
- resource cleanup without `finally`/`with`/`using` for locks and transactions;
- error details sent to clients (exists as SAST-DESIGN-002; move under A10).
Report fail-open at high severity and the rest at low, or this category becomes noise.

### 2.8 Secrets, crypto and configuration refresh (small)

- Detectors: check coverage for current key formats (model-provider keys, new GitHub
  fine-grained tokens, cloud workload identity files, Supabase/Vercel/Clerk/Stripe
  restricted keys, PyPI/npm granular tokens, Hugging Face, Slack app-level). Add entropy +
  context scoring for `.env.example` vs `.env`.
- Crypto: AES-GCM nonce reuse or static IV, PBKDF2 iteration counts below current guidance,
  bcrypt cost < 10, RSA < 2048 / PKCS#1 v1.5 encryption, ECB (done), hard-coded keys and
  salts reaching `Cipher/createCipheriv/AES.new` by data flow (not only by name),
  `Math.random`/`random.random` for tokens by data flow (the Java `weakrand` mechanism
  exists: extend it to JS, Python, C#, PHP), TLS verification disabled in every client.
- IaC: Terraform and CloudFormation basics (public S3/storage, `0.0.0.0/0` on admin ports,
  unencrypted volumes, IAM `*:*`, hard-coded secrets), Helm values, Kubernetes
  `securityContext` gaps. The config analyser has Dockerfile/K8s/CI only.

### 2.9 GraphQL and API-specific checks (small-medium)

Resolvers as entry points (Apollo, graphql-js, Strawberry, Graphene, gqlgen, Hot Chocolate):
arguments are sources; missing depth/complexity limits and introspection enabled in
production as config findings; resolver-level authz feeds 2.3. gRPC handlers and message
fields as sources. WebSocket/Socket.IO `on(event, data)` payloads as sources.

---

## Part 3. Engine depth

Ordered by expected gain per unit of work.

1. **Closures passed to project functions, and higher-order flow.** JavaScript lowers a
   closure where it is written and binds its parameters by heuristics. A closure passed to a
   project function (`withAuth(handler)`, `router.use(wrap(fn))`, promise chains through
   helpers) is not run with the values that function passes. Add function values to the IL
   (a `FuncRef` operand), summaries that say "calls parameter i with parameter j", and
   resolution of `Call(func=...)`. Same mechanism gives Java lambdas/streams, C# LINQ and
   delegates, Python callbacks and decorators, PHP closures.
2. **Fields across methods and files.** Juliet variants 68 (static field shared between
   classes) and 75 (serialise, pass, deserialise) are the remaining misses. Add a global
   field store: taint written to a static or instance field in one method is readable in
   another (flow-insensitive across methods, with the class or object allocation site as the
   key). Round-trip pairs (`Serialize`/`Deserialize`, `JSON.stringify`/`parse`,
   `pickle.dumps`/`loads`) as identity propagators.
3. **PHP `include`/`require` flow and unusual calls.** DVWA recall is 31% because the sink
   is in an included file. Treat an include with a resolvable constant path as inlining that
   file's top-level code; support `call_user_func(_array)`, by-reference parameters as
   outputs of project functions, variable functions with constant names, `extract()`,
   `compact()`, `list()`.
4. **HTML output contexts everywhere.** PHP got a first version this round (URL attribute
   and script contexts where HTML escaping is not enough). Generalise: track the HTML context
   at each output (text, attribute quoted/unquoted, URL attribute, script string, script
   code, style, comment) and the encoder applied, then report mismatches. Apply to template
   files too: Jinja2/Django (`|safe`, `autoescape off`), ERB (`raw`, `html_safe`), Razor
   (`Html.Raw`), Blade (`{!! !!}`), EJS (`<%-`), Handlebars triple-stash, Thymeleaf
   `th:utext`, JSP scriptlets/EL without `c:out`. This is the weakest area on both NIST PHP
   suites and is where real XSS lives.
5. **Typing for JavaScript without annotations.** Types come from requires, `new`,
   annotations and parameter names. Add: return types of project functions inferred from
   their `return` statements; object-literal shapes (`{db: mysql.createPool()}` then
   `ctx.db.query`); class fields assigned in constructors; JSDoc `@type`/`@param`; module
   re-export chains and `tsconfig` path aliases (`@/lib/db`); `.d.ts` files for imported
   libraries when present in `node_modules/@types` (optional, off by default).
6. **Sanitiser precision.** Validation by schema libraries as sanitisers with field-level
   effect: Zod, Joi, Yup, class-validator, Pydantic field types (`int`, `EmailStr`,
   `constr(pattern=)`), Jakarta Bean Validation (`@Pattern`, `@Min`), FluentValidation,
   Laravel validation rules. A value that passed `z.string().uuid()` is not an injection
   source; one that passed `z.string()` still is.
7. **New parsed languages.** Go first (most-used regex-only language for web services;
   tree-sitter-go exists; explicit types make the Java engine a good base), then Ruby
   (Rails), then Kotlin (shares Java packs). Each needs a benchmark first (1.8).
8. **Second-order flows.** Stored XSS/SQLi: taint written to a database column and read
   back elsewhere. Model per ORM entity/table and field: a field ever assigned request data
   is a `stored` source at medium confidence when read and sent to a sink.
9. **Solver hygiene.** Per-finding path feasibility is ad hoc (guards per language).
   Centralise guard facts in the IL solver with a small predicate language packs can use
   (`[[guard]] method = "startsWith", arg = ..., safe_for = [...]`), so new checks stop
   needing engine code.

## Part 4. The AI layer

- Verify live (1.5) before anything else.
- **Evaluate it.** Nothing measures whether review verdicts are right. Build an eval from
  the benchmarks: for every finding on OWASP Benchmark, Juliet and the NIST PHP sets the
  ground truth is known, so run `--review` on a stratified sample (true and false positives,
  each CWE) and report verdict accuracy, false-positive-removal rate at zero true-positive
  loss, cost per finding, and agreement between two runs. Gate prompt changes on it. Do the
  same for `--review-hunt` on the labelled apps (how many of the three Juice Shop misses does
  it find; how many invented findings).
- **Use the route inventory and call graph as tools.** Give the agent `callers_of`,
  `definition_of`, `routes`, `finding_trace` and `taint_path(from, to)` tools backed by the
  engines, instead of only `read_file`/`search`. It will need fewer turns and can check
  reachability, which is most of triage.
- **Pack generation.** The highest-leverage use: `opensast packs suggest` asks the model to
  read a project's imports and unknown call targets and propose `[[source]]`/`[[sink]]`/
  `[[sanitizer]]` entries as a TOML file for a human to review. Validate with the pack
  loader, test against the project (new findings shown as a diff), never auto-apply.
- **Fix suggestions as patches.** `--ai-fix` returns a unified diff per finding, applied
  only with `--apply` to a clean git tree, re-scanned to confirm the finding is gone and
  nothing new appeared. Emit SARIF `fixes`.
- **Prompt-injection hardening.** Test the reviewer against repositories seeded with
  instructions in comments, strings, file names and README files; the suite should show the
  verdict does not flip. Keep `--review-gate` limited to high-confidence verdicts, and add a
  cap (for example no more than 30% of failing findings may be gated out in one run without
  `--review-gate-unlimited`).
- Provider notes: confirm current model ids per provider at implementation time, make the
  default configurable in `.opensast.toml`, support Bedrock application inference profiles
  and cross-account roles, add prompt caching for the system prompt and tool definitions,
  and a `--ai-max-cost` in dollars alongside tokens.

## Part 5. Product and reporting

- HTML report: (done 18 November: group by rule, Expand/Collapse all, a filter by AI verdict) a diff view
  against a baseline ("new since last scan"), and print styles. Add `-f junit` and
  `-f gitlab` (GitLab SAST JSON), `-f github` (workflow annotations), `-f csv`.
- `opensast diff old.json new.json`; `opensast explain RULE-ID` with a vulnerable and a
  fixed example per language; `opensast init` writing a starter `.opensast.toml` and CI file.
- Pre-commit hook and `--changed-only` (files changed against a git ref, plus dependants).
- Severity policy: let `.opensast.toml` override severity per rule and per path, and set
  `fail-on` per path (stricter for `src/`, looser for `tests/`).
- Editor integration: a minimal LSP server (diagnostics from the JSON report on save).
- Docs: `docs/RULES.md` generated from the catalogue with examples; a threat-model page that
  says what `--local-sources` changes; a "writing a pack for your framework" tutorial.
- Packaging: publish to PyPI (the README still installs from a checkout), signed releases,
  a pinned Docker image, and a GitHub Action wrapper.

## Part 6. Pentest checklist coverage (PT-Web and PT-API Essential v2.0)

The two pentest checklists (PT-Web-Essential v2.0, 111 WSTG test cases; PT-API-Essential v2.0,
95 OWASP API Top 10 2023 test cases) were mapped case by case onto OpenSAST's rules in
[CHECKLIST_COVERAGE.md](CHECKLIST_COVERAGE.md). Result:

| Checklist | Covered | Partial | Gap a SAST tool can close | Runtime only |
|---|---:|---:|---:|---:|
| PT-Web (111) | 28 → 34 | 28 → 34 | 37 → 25 | 18 |
| PT-API (95) | 19 → 27 | 21 → 31 | 42 → 24 | 13 |

(First numbers at the 0.10 mapping; second after the route inventory and JWT/OAuth rules.)

Runtime-only rows (TLS server configuration, request smuggling, MFA bypass, business-flow abuse,
non-production exposure) stay with DAST and manual testing; the report should say so rather than
imply coverage. The rest become the work items below. The `Plan` column of CHECKLIST_COVERAGE.md
points each test case at one of them; when an item lands, flip its rows to Covered and add a
vulnerable/safe probe pair under `tests/probes/` per framework, as for Appendix A.

Done: a `checklist` field on rules (WSTG and API Top 10 2023 ids, e.g. `WSTG-ATHZ-04`,
`API1:2023`), shown in SARIF tags and the reports, `--checklist wstg|api2023` to filter and
`opensast checklist` to print the rule-per-item table from the rule catalogue.

**G6.1 Route inventory and access control** (P1; extends 2.3). Web 4, 18, 23, 24, 36, 38-40,
42, 43, 92, 93, 107; API 1-7, 23, 31, 33, 37, 43-46, 48, 49, 71, 74, 75. Build the route
inventory first (method, path, handler, the guards that apply), then: SAST-AUTHZ-001 missing
authentication / authorisation on state-changing or sensitive routes; SAST-AUTHZ-002 IDOR and
**tenant isolation** (a query keyed by a request id with no owner or tenant constraint from the
principal); SAST-AUTHZ-003 mass assignment and property-level write (privileged fields such as
role, isAdmin, verified, balance, tenantId, owner assignable from the body; Spring `@RequestBody`
entities, Django `ModelForm`/DRF `fields = "__all__"`, ASP.NET binding without `[Bind]`);
SAST-AUTHZ-004 inconsistent guards (GET guarded, POST/PUT/DELETE of the same path not);
SAST-AUTHZ-005 authorisation on the raw path string (`req.url.startsWith("/admin")`, Spring
`antMatchers` with a trailing-slash or suffix mismatch); SAST-RATE-001 login, password-reset,
OTP and token routes with no rate limiter or lockout (express-rate-limit, Flask-Limiter,
`AddRateLimiter`, bucket4j, Laravel `throttle`); CSRF-001 as in 2.3. `opensast routes -f json`
doubles as the API inventory (API 74, 75) and can be diffed against an OpenAPI file to list
undocumented and old-version endpoints.

**G6.2 Security headers and platform configuration** (P2-P4). Web 7-13, 15, 26, 84; API 47, 63-65,
68, 73. Mostly config-file and framework-call checks, one rule family SAST-HDR-*:
HTTPS redirect and HSTS off or short (`SECURE_SSL_REDIRECT`, `SECURE_HSTS_SECONDS`,
`UseHttpsRedirection`/`UseHsts` missing in `Program.cs`, `requiresChannel`, helmet `hsts:
false`); CSP disabled or with `unsafe-inline`, `unsafe-eval`, `*` or `data:` in script-src;
clickjacking protection off (`frameOptions().disable()`, `@xframe_options_exempt`,
`XFrameOptionsMiddleware` removed, helmet `frameguard: false`); `noSniff`/Referrer-Policy off;
CORS per framework (Spring `@CrossOrigin(origins = "*")` with `allowCredentials`, ASP.NET
`AllowAnyOrigin` + `AllowCredentials`, Flask-CORS `supports_credentials` with `*`, trusting the
`null` origin, broad `exposedHeaders`); TRACE enabled and method-override middleware; management
endpoints (`management.endpoints.web.exposure.include=*` is done; add `heapdump`/`env`/`jolokia`,
`management.security.enabled=false`, mod_status, Django debug toolbar, GraphQL playground or
GraphiQL in production); Swagger/OpenAPI served unconditionally (`UseSwagger()` outside
`IsDevelopment()`, `springdoc.swagger-ui.enabled`, FastAPI `docs_url` left on); password inputs
without `autocomplete="off|new-password"` and authenticated responses without `Cache-Control:
no-store` (low). Precision matters here: report "header disabled" at medium, "header never set"
only at low and only when the app sets no headers anywhere.

**G6.3 Authentication and session hygiene** (P1-P3). Web 14, 19, 22, 25, 29, 31, 35, 44, 47-49;
API 8, 10, 67. Default and demo accounts in seed files, fixtures, `tomcat-users.xml` and config
(admin/admin, test/test pairs, not just "a password literal"); user enumeration (login or reset
handlers returning different messages or status codes for "no such user" and "wrong password");
remember-me cookies built from the password; reset links built from the `Host` header
(`request.get_host()`, `req.headers.host`, `Request.Host` flowing into a mail body: CWE-640);
passwords or credentials flowing into a mail body (CWE-319); logout handlers that clear the
cookie but never call `session.invalidate()`/`destroy()`/`SignOutAsync` or revoke the refresh
token; session and token lifetimes set very long (`SESSION_COOKIE_AGE`, `cookie.maxAge`,
`expiresIn`, `server.servlet.session.timeout`); sensitive values in persistent cookies; cookies
with `SameSite=None` or a broad `Domain=`.

**G6.4 Injection additions** (P1-P4). Web 54, 58, 66, 67; API 56, 57, 70, 76, 78, 79, 88, 90.
XML injection (XML documents built by concatenating request data, CWE-91); CRLF into mail
headers per mail API (`MimeMessage.setSubject`, `MailMessage.Headers`, PHP `mail()` additional
headers, CWE-93); CSV/formula injection (request data into `csv.writer`, OpenCSV, CsvHelper,
PhpSpreadsheet, exceljs, `fputcsv` without neutralising leading `= + - @`, CWE-1236); Express
parameter type confusion (`req.query.x` used as a string where `?x=a&x=b` gives an array,
CWE-843); JSON built by string concatenation (CWE-116); SSRF hardening (allow-lists checked
with `startsWith`/`includes` before parsing, user URLs fetched with redirects followed, and a
cloud-metadata hint in SSRF messages); JSON endpoints that also accept XML (Jackson XML module,
`express-xml-bodyparser`, `XmlSerializerInputFormatters`) feeding XXE; **upstream API data as a
source**: a pack threat `"upstream"` (like `"model"` for LLM output) for HTTP-client responses,
so data from integrated services reaching sinks is reported (API10:2023); webhook routes
(`/webhook`, `/callback`, Stripe/GitHub/Slack handlers) that never verify a signature
(`stripe.webhooks.constructEvent`, `hmac.compare_digest`, `X-Hub-Signature-256`).

**G6.5 Real-time and GraphQL** (P2-P3). Web 87, 94, 109, 110; API 42, 94. WebSocket and
Socket.IO servers without an origin check or authentication (`ws` without `verifyClient`,
Socket.IO `cors: {origin: "*"}`, Spring `setAllowedOrigins("*")`, SignalR without
`[Authorize]`); `ws://` endpoints in client code (NET-001); GraphQL (plan 2.9): introspection
on in production, no depth/complexity/cost limit, batching and aliasing unbounded, resolver
arguments as taint sources (Apollo, graphql-js, Strawberry, Graphene, gqlgen, Hot Chocolate,
graphql-java).

**G6.6 Data exposure and resource limits** (P2-P3). Web 79, 90, 91; API 32, 38, 40, 41.
SAST-EXPO-001 excessive data exposure: an ORM entity or user object returned whole
(`res.json(user)`, `return Ok(user)`, `jsonify(user.__dict__)`, a Spring `@Entity` as the
response body) when it has password, hash, token or internal fields, and serializers with
`fields = "__all__"` (API3:2023); unmasked PII fields in responses (low); SAST-DOS-003 pagination
without a cap (`limit`/`pageSize`/`offset` from the request into `.limit()`, `LIMIT`, `Take()`
with no `Math.min`/clamp, CWE-770: a taint rule with a numeric source and a "clamp" sanitiser);
upload and body-size limits missing or disabled (`multer()` without `limits`, Flask
`MAX_CONTENT_LENGTH` unset, `[DisableRequestSizeLimit]`, `client_max_body_size 0`) and
decompression without a size cap (zip bombs); uploads served back with the client's
`Content-Type` or from the application's own origin; LLM calls without `max_tokens` (2.5
LLM-005).

**G6.7 Race conditions** (P2). Web 82; API 52. Check-then-act on a record without a transaction,
lock or conditional update: read a balance/coupon/stock row, test it, then write it in separate
statements (`if coupon.used: ...; coupon.used = True; save()`); recognise `select_for_update`,
`SELECT ... FOR UPDATE`, `@Transactional(isolation=SERIALIZABLE)`, optimistic `@Version`,
atomic `UPDATE ... WHERE used = false`. Medium confidence at best; report only when the
read and the write are on the same model in one handler.

**G6.8 SAML** (P1-P3). Web 95-97, 99, 100; API 19-22. Library settings that turn checks off:
python3-saml/OneLogin `strict: false`, `wantAssertionsSigned`/`wantMessagesSigned: false`,
`wantNameIdEncrypted` off; passport-saml / node-saml `wantAssertionsSigned: false`,
`validateInResponseTo: false`, large `acceptedClockSkewMs`; ruby-saml `skip_*` options and
`allowed_clock_drift`; Spring Security SAML / OpenSAML signature validation disabled; SHA-1
fingerprints for the IdP certificate; unsigned logout accepted. Plus hand-rolled XML signature
verification that reads the assertion with `getElementsByTagName` after verifying a different
node (XML signature wrapping, CWE-347).

**G6.9 JWT and OAuth** (P1-P3; extends 2.3 SAST-JWT). Web 101, 103, 105, 106, 108; API 13,
15-18, 26-29, 34. `verify()`/`decode()` without an algorithm allow-list (algorithm confusion when
the key is a public key); without `audience`/`issuer`; HMAC secrets that are short literals or
read from a default; `kid`/`jku`/`x5u` from the token header used as a file path, in SQL or as
the JWKS URL; password, hash or PII fields in `jwt.sign` payloads; very long `expiresIn`;
OAuth server config with wildcard or prefix `redirect_uris`; OAuth clients with `state` or PKCE
turned off (passport `state: false`, missing `code_challenge`), and implicit flow enabled.

**G6.10 Exposed files** (P2-P3). Web 2, 3, 41. Static-file middleware that serves dotfiles or the
project root (`express.static(".")`, `dotfiles: "allow"`, `app.UseStaticFiles` over the content
root, nginx `root` on the repo); source maps (`*.map`, `devtool: "source-map"`,
`productionBrowserSourceMaps: true`) in production builds; developer comments with credentials,
internal hostnames or TODO-security notes in templates shipped to the client (low).

Suggested order inside Part 6: G6.1 (it is most of the P1 gap and 2.3 needs it anyway), G6.9,
G6.8, G6.2, G6.3, G6.6, G6.4, G6.5, G6.10, G6.7.

## Part 7. Gaps against commercial tools (to do, 12 November 2026)

Found when the owner asked how OpenSAST compares with commercial SAST. On injection-class taint in
the five parsed languages it is competitive; these three are where it is not, in this order.

- [ ] **7.1 Real applications score far below the synthetic suites.** DVWA recall 0.31 and GoVWA
  0.17 (JuiceShop precision 0.70), against 0.9+ on Juliet and NIST. Real vulnerabilities cross
  files, `include`s and framework magic that Juliet's one-case-per-file flows never exercise.
  Work: PHP `include`/`require` inlining and dynamic calls (Part 3.3, the DVWA misses); closures
  and higher-order flow (Part 3.1); fields across methods and files (Part 3.2); a second
  reviewer for the hand labels, plus the bugs the engine misses (1.8); more real apps per
  language (2.2's candidates: VAmPI, crAPI, WebGoat, DVGA); and the precision benchmark on
  healthy repositories (1.8), which nothing measures today.
  Done when: DVWA recall reaches 0.6 and GoVWA 0.5 with no precision drop, and findings per
  10k lines on healthy code are tracked in the gate.
- [ ] **7.2 Uneven language coverage.** C/C++ is near zero: 0 of 4,800 Juliet command-injection
  cases (12 November, full zip); Juliet C/C++ recall 0.105 overall. Go, Ruby, Kotlin and Rust
  have only the lexer + regex engine; commercial tools ship data-flow engines for 20 to 30
  languages. Work: socket, file and environment sources for C/C++ in the regex engine as a
  stopgap (step 7 of the handoff), then tree-sitter engines in Part 3.7's order (Go, Ruby,
  Kotlin on the Java packs, C/C++), each with its benchmark first (1.8).
  Done when: Juliet C/C++ injection CWEs reach 0.5 and Go has an IL engine that finds GoVWA's
  cross-function SQL injection.
  Status 12 November: **the Go engine is built and merged** (commit `14fea21`):
  `opensast/ir/lower_go.py`, `opensast/analyzers/go_taint.py`
  on the Java engine, packs `opensast/packs/go/` (stdlib, gin/echo/fiber/chi/mux/httprouter,
  database/sql, sqlx, GORM, pgx), optional install `pip install "opensast[go]"` with the regex engine
  as the fallback (`--engine go=pattern`). Packages are keyed by directory, so no `go.mod` is read.
  GoVWA 6 of 6 (was 1 of 6), precision 1.0, including the SQL injection across two packages; probes
  `tests/probes/go/` (12 expected, safe twins quiet) and `tests/test_go_engine.py`; 316 tests pass.
  Two snapshot lines dropped, both reviewed: a command's output written to the response is no
  longer XSS (the Java/C# rule), and `os.WriteFile(constPath, data)` is no longer path traversal (a
  regex false positive). On gin (99 files) and the gin/GORM RealWorld app it reports the same as
  the regex engine (no new false positives), about 5x slower (15 s against 3 s on gin).
  Not done: log-injection sinks (the regex engine still reports those), Go's CodeQL models (156
  files) through the importer, closures' captured variables, and a larger Go benchmark than GoVWA.
  **The C/C++ engine is built and on `main`** (commit `a4eaf59`, with Go): `opensast/ir/lower_c.py`,
  `opensast/analyzers/c_taint.py`, `opensast/packs/c/libc.toml`, optional `pip install "opensast[c]"`.
  Juliet C/C++ 1.3 slices, all at precision 1.0: command injection 0.71 (regex 0.0), format string
  0.79 (regex 0.36 at precision 0.50), LDAP 0.78, process control 0.66, memory allocation 0.61,
  divide by zero 0.66 (regex 0.08 and 0.12 at about 0.49). Default gate and snapshots unchanged;
  on cJSON two regex false positives gone, none added. A full Juliet-C run (now split per CWE) has
  not been done on the engine yet.
- [ ] **7.2a C/C++ low-recall CWEs** (to do next for C; measured on Juliet slices, `s01`):
  - path traversal CWE-23/36 at 0.24: model the file APIs the cases use (C++ `std::ifstream` /
    `ofstream` constructors as sinks are in the pack; check `open()` flags, `CreateFile` under
    `_WIN32`, `wchar_t` variants, `_wfopen`);
  - resource exhaustion CWE-400 at 0.22: the `for (i < count)` variants have no call to sink on;
    a loop bound taken from input needs a loop-condition sink;
  - flow variants missed in every CWE: data in globals and statics shared between functions
    (Juliet 45, 68; plan Part 3.2), function pointers (44, 65), pointer/reference/union aliasing
    (32, 33, 34), constructor/destructor field flow (83, 84);
  - the rest of the 118 Juliet C CWEs have no taint rule (integer overflow 190/191, buffer overflow
    121/122 beyond the `strcpy` pattern, use-after-free beyond the current pattern rule); decide which
    are worth a numeric/size analysis;
  - run the full Juliet-C target and the NIST C/C++ zips on the engine and baseline them.
  Next languages on tree-sitter, in order: Kotlin (Java packs), Ruby (RailsGoat), Rust, Scala, and
  Vue/Svelte `<script>` blocks through the JS engine; Razor, ASPX, VB.NET, JSP, ERB and Groovy stay
  on the regex engine (no usable grammar).
- [ ] **7.3 Scale and workflow.** Juliet Java grew past 4 GB as one project (`apply_summaries`);
  there is no incremental or parallel scanning, no IDE plugin or PR bot, and 119 rules against
  the thousands a commercial ruleset carries. Work: worklist summaries, trace sharing and
  `--jobs` (1.6); a per-file cache and `--changed-only` (1.6, Part 5); a GitHub Action wrapper
  and PR annotations (`-f github`), then a minimal LSP server (Part 5); rule growth driven by
  the checklist gaps (Part 6) and by `opensast packs suggest` (Part 4) rather than by count.
  Done when: Juliet Java scans as one project under 4 GB, BenchmarkJava is under 70 s and
  scales with `--jobs`, and a pull request gets inline annotations from the Action.

### 7.3a Parallel scanning (`--jobs N`)

`engine.scan` is one loop over the files (`opensast/engine.py`, the `for full in files` loop),
then one whole-program pass per language. The work splits into four stages:

| Stage | Today | Parallel? |
|---|---|---|
| 1. Per-file checks: `GenericAnalyzer`, `config_analyzer`, `deps`, `secrets.scan_text` | in the loop | yes: each file is independent |
| 2. Parse and lower: `add_file` per language (tree-sitter → IL, Python `ast` → IL) | in the loop | yes, once lowering returns picklable IL |
| 3. Summaries: `compute_summaries` / `apply_summaries` | per language, after the loop | partly: languages, and code that never calls each other, are independent |
| 4. Final per-method analysis against frozen summaries | per language | yes: summaries are read-only by then |

In order, each its own change:

1. **`--jobs N` for stage 1** (default: CPU count; `--jobs 1` keeps today's path). A
   `ProcessPoolExecutor` over chunks of about 200 files, so worker start-up is paid once per
   chunk; threads do not help (the GIL). Windows starts workers with `spawn`, so the worker is a
   top-level function taking `(rel, text, opts)` tuples and returning findings, secret candidates
   and `source_lines`; `secrets.finalize`, routes and `_finish` stay in the parent.
2. **Split `add_file` into `lower(rel, text) -> FileIL` (worker) and `register(FileIL)`
   (parent)** for Java, C#, PHP, JS and Python. tree-sitter trees do not pickle; IL must. First
   check that `opensast/ir` classes pickle and that nothing in IL holds a node reference. Parsing
   is a large share of the Java, C# and JS time.
3. **Languages in parallel, then independent components.** Run each language project in its own
   process. Then split a language project into connected components of its import/call graph
   and solve them separately: what `bench.run`'s per-CWE `split` does by hand for Juliet, found by
   the engine. Stage 4 can then fan out per component.
4. **Determinism.** Sort merged findings and errors by (file, line, rule); add a test that
   `--jobs 1` and `--jobs N` give byte-identical JSON on `samples/` and on one benchmark target,
   and run the gate with `--jobs` on in CI.

Checked 12 November (step 2's precondition): `PythonProject` pickles as it is (57 KB for the
three Python samples), so Python's stage 2 can move to workers now. The Java, C#, PHP and JS
projects do not: `units`, `classes`, `by_simple` and `unit_of` hold `tree_sitter.Node`s, because
each `JavaMethod` keeps its `node` and is lowered lazily during analysis, when every class in the
project is known (lowering resolves types across files). So step 2 for these four is two passes:
(a) workers parse and return a node-free outline per file (classes, supertypes, fields, method
signatures, imports); (b) the parent merges the outlines into the project's type table; (c)
workers parse again and lower each method to IL against that table, returning IL without nodes.
Parsing twice costs little next to analysis. `has_body` and the other `m.node` uses move to the
outline (a `has_body` flag) or to lowering.

Memory: N workers hold N copies, so this does not fix the 4 GB Juliet Java case and can make it
worse. Do 1.6's algorithmic fix (worklist summaries, capped and shared traces in
`apply_summaries`) in the same round, and cap workers by memory as well as CPUs.
Done when: BenchmarkJava and Juliet C# scale at least 4x on 8 cores with identical output.

### 7.3b More rules and models from public, permissively licensed sources

The value is mostly in **models** (sources, sinks, summaries per framework), not rule count;
commercial counts include per-language duplicates and quality checks. Licence first: OpenSAST is
a SAST tool, so anything licensed "not for competing products" is out. Check the licence of the
exact commit before importing; as understood on 12 November 2026:

| Source | Licence | Use |
|---|---|---|
| Semgrep Pro rules | proprietary | **no**, nor rebuilt from their output or docs; cover the CWE classes with our own rules from CWE and library docs |
| `semgrep/semgrep-rules` | Semgrep Rules License (since late 2024): no use in competing products | **no** |
| SonarQube rules, Brakeman | proprietary / restrictive | no |
| `github/codeql` queries and models-as-data YAML | MIT | **yes: the main source** |
| Bandit, gosec, eslint-plugin-security | Apache 2.0 | yes, with attribution |
| Gitleaks secret patterns | MIT | yes |
| find-sec-bugs | LGPL 3.0 | with care: separate, attributed data files |
| TruffleHog | AGPL 3.0 | do not copy; our detectors stay our own regexes |

Status 12 November: step 1's importer is written (`scripts/import_codeql_models.py`, tests in
`tests/test_codeql_import.py`) for Java and C#, and validated against the pack loader. On CodeQL
commit `7b9ee04e` it yields, beyond what the built-in packs already model, **700 Java sink
methods and 195 sources in 91 packs** and **100 C# sinks and 43 sources in 15 packs**
(hand-written rows only; `--include-generated` adds CodeQL's machine-generated ones,
`--propagators` its summaries). The packs are in `%USERPROFILE%\opensast-bench\staging-packs`,
not yet in `opensast/packs`: each family is gated first (step 2). Not convertible today and
counted by the importer: receiver sinks (`Argument[this]`, 85 Java rows), nested types (`$`),
annotation-based rows, Android-only kinds, and CodeQL's `barrierModel` rows (22, a natural
source of sanitisers later). CodeQL's model files are read with a small line reader (no PyYAML).
JS (27 files, access-path rows such as `Member[exec].Argument[0]` on a module) is the next
language; Python has almost no models-as-data, and Go/Ruby wait for their engines.

Work, in order:

1. **CodeQL models-as-data importer.** `scripts/import_codeql_models.py`: read CodeQL's
   `ext/*.model.yml` (sourceModel, sinkModel, summaryModel, neutralModel) for Java, C#, Python,
   JS/TS, Go and Ruby; map CodeQL `kind`s (`sql-injection`, `command-injection`, `path-injection`,
   `request-forgery`, `remote` ...) to our sink categories and source threats; write
   `opensast/packs/<lang>/codeql-*.toml` with a header naming the CodeQL commit and its MIT
   licence. Unmappable kinds are listed, not guessed. Neutral models become explicit non-sinks.
2. **Gate it.** Import per framework, not all at once: run the benchmark gate after each pack and
   drop any pack that lowers precision anywhere. Add a vulnerable/safe probe pair for each
   framework it adds. Go and Ruby entries wait for their IL engines (7.2).
3. **Pattern rules from Bandit and gosec** (Python, Go) and **eslint-plugin-security** (JS):
   compare their checks with `opensast rules`, write the missing ones as our own rules (CWE, OWASP,
   checklist ids, fix text) with probes; credit the source in the rule's notes.
4. **Secrets from Gitleaks:** diff its patterns against `secrets/` detectors and add the
   missing formats (also 2.8's list), with a test string each.
5. **Provenance.** Every imported entry records its source and commit (TOML header or rule
   field), and `docs/THIRD_PARTY.md` lists each source, licence and what was taken.

Track progress by CWE and checklist coverage (`opensast cwe`, `opensast checklist`) and by the
real-app scores (7.1), not by rule count.
Done when: the CodeQL Java, Python and JS packs are imported and gated, with JuiceShop and
DVWA recall up and no precision drop anywhere.

## Suggested order for the next run

1. Part 1.1, 1.2, 1.7 (stale text, dead code, lambdas for C#/Java), 1.4 with the owner.
2. Part 2.1 (OWASP 2025 mapping) and 2.2 items 1-4 (web-standard Request, ORMs, minimal
   APIs, Laravel), with the Appendix A probe turned into tests.
3. Part 2.3 route inventory and SAST-AUTHZ-001/003, then CSRF.
4. Part 2.5 LLM-001 (model output as a source) and LLM-003.
5. Part 1.6 worklist summaries and `--jobs`.
6. Part 4 evaluation of the review agent.
7. Part 6 in its own order (G6.1 and G6.9 largely done; the `checklist` field is in): next
   G6.8 SAML, G6.2 headers and platform config, G6.3 session hygiene, then the rest of G6.1
   (ids in the body, tenant isolation, CSRF-001) with access-control labels for the benchmark apps.
Leave new languages (Part 3.7) until their benchmarks exist.

---

## Appendix A. The probe (11 November 2026)

Seven files, one commented line per expected finding. Results with 0.9.0:

- `next_route.ts` (Next.js route handler: Prisma `$queryRawUnsafe`, `fetch(url)`,
  `NextResponse.redirect`, `exec`, `Object.assign(config, body)`, HTML `Response`): **0 of 6**.
- `Min.cs` (ASP.NET minimal API: `FromSqlRaw`, `ExecuteSqlRaw`, `Process.Start`,
  `Results.Redirect`): **0 of 4**.
- `lara.php` (Laravel: `DB::select`, `whereRaw`, `User::create($request->all())`,
  `unserialize`, `redirect`): mass assignment and unserialize only, **2 of 5**.
- `Spring.java`: SQLi, deserialisation, path, command, SpEL found; `RestTemplate` SSRF,
  Log4j log injection, `repo.save(@RequestBody)` and returned HTML missed, **5 of 8**.
- `fast.py` (FastAPI): SQLi, command, SSTI, YAML, pickle, JWT, tar slip, MD5, path and the
  three model-output sinks found; `httpx.AsyncClient().get(q)` and the unauthenticated
  `DELETE /admin/users/{uid}` missed.
- `misc.js` (Express): JWT `none`, `jwt.decode`, ReDoS, NoSQL, path, postMessage found;
  `_.merge({}, req.body)`, `res.cookie` without flags, `res.render('page', req.body)` and
  `cors({origin: true, credentials: true})` missed.
- `main.go` (regex engine): 6 of 6.

Recreate these as `tests/probes/modern/` with a safe twin for each, and assert line by line.

## Appendix B. Robustness inputs

1. `deep.js`: `x = ((((...1...))));` with 3,000 nested parentheses.
2. `min.js`: `var a = req.query.a + req.query.a + ...` 20,000 terms, then `eval(a)`.
3. `big.js`: 4,000 chained `const vN = vN-1 + 'a'` declarations.
Today the three together make the run report `recursion limit hit during javascript analysis`
for the whole project and return one finding.

## Sources for the 2025 lists

- OWASP Top 10:2025: https://top10.owasp.org/2025/0x00_2025-Introduction/
- 2025 CWE Top 25: https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25
- OWASP Top 10 for LLM Applications 2025 (OWASP GenAI Security Project)
