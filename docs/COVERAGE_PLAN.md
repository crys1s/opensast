# Coverage plan: maximum recall now, stability later

Written 13 November 2026 for the next agent run. It answers one question: how do we cover as many
PT-Web / PT-API checklist cases and CWEs as possible, given that AI triage (`--triage`) can now
confirm or dismiss findings? Read it with `docs/NEXT_RUN.md` (Part 6, items G6.x),
`docs/CHECKLIST_COVERAGE.md` and `docs/ENGINE_WORK.md`.

**Coordination.** Claude Code is working through `docs/ENGINE_WORK.md` items E0 to E9 in the same
worktree. Those items already cover CWE-434 (upload, E6), CWE-352 (CSRF, E7), CWE-330/331
(predictable ids, E8), CWE-307 (brute force, E9), CWE-98 (include flow, E1) and stored/DOM XSS
(E4, E5). Don't duplicate them here; pick them up as done once they land. Pull before starting,
and keep each item below in its own commit so the two streams merge cleanly.

## 1. The strategy in one paragraph

Keep two tiers. The **default tier** stays as it is: precise, gated by `scripts\bench.ps1`, and
safe to run in CI without a model. Add a **coverage tier** (`--profile coverage`) that turns on
low-confidence rules and broader source and sink models, and expects `--triage` to remove the noise.
Triage is only allowed to act as the precision filter once it has been **measured**: on labelled
benchmarks it must keep at least 98% of the real vulnerabilities (true-positive retention). A
rule starts in the coverage tier. It is **promoted** to the default tier when its engine-only
precision passes the existing gate, usually after triage's false-positive reasons have been
turned into sanitiser models. That is the "stability later" half: triage verdicts become pack
entries, and the default tier gets more precise without a model.

Why this order: triage cannot raise recall, it can only remove findings. Every percentage point
of coverage has to come from the engine. A triage pass that wrongly dismisses real bugs is worse
than noise, because a dismissed bug is invisible. Measuring retention therefore comes first.

### Status, 13 November 2026 (`autonomous` branch, commit `1de82df`)

- **Phase 0 is built:** `bench.run --triage`, with retention and false positives removed. It has
  not been run against a live model yet.
- **Phase 1 is built:** `--profile coverage`. The gate is in CLAUDE.md. Coverage-tier findings
  never count for `--fail-on`.
- **4.1 is done:**
  - 1395 is on the dependency rule, 564 is set per finding on HQL sinks, and 331 is on
    SAST-CRYPTO-003.
  - 311 is on SAST-NET-001 and SAST-STORE-001.
  - 922 was already covered by SAST-STORE-001 (localStorage). 329 is on SAST-CRYPTO-012.
- **4.2 is done:** SAST-XMLI-001 (91), SAST-SECRET-004 (1392) and the HQL sinks (564).
- **4.3:**
  - Done: SAST-RESET-001 (640, the Host-header part), SAST-DOS-003 (770, removed upload limits),
    SAST-AUTHZ-004 (863, raw-path checks; Java, JS and PHP) and SAST-CONF-009 (538).
  - Open: 620, 213, 436, 362 and 1059; reset-token expiry and invalidation; method-specific guards.
- **4.4:**
  - Done: SAST-HDR-001 (1021), SAST-HDR-002 (693) and SAST-HDR-003 (650, TRACE). CRLF-001 now
    carries 93. 922 is covered.
  - Open: 525 (Cache-Control on auth responses), catch-all method mappings, 1236 CSV injection,
    539, 204, 138/116 and 112.
- **Related, from 2.3:** SAST-CSRF-002 is in the coverage tier: a cookie-session route with no CSRF
  defence.

## 2. Phase 0: measure triage before relying on it (do this first)

What we know so far: on DVWA (106 groups, about $1.95), all 16 labelled verdicts were right and
all 7 known false positives were dismissed. That is a good sign, but the sample is too small to
build a tier on.

1. **Triage-aware benchmark mode.** Add `--triage` passthrough to `bench/run.py`, so that the
   scorers report two columns per target: engine-only, and after triage. After triage means
   findings with a `false_positive` verdict are removed; `needs_human` counts as kept. Use the
   triage cache so that reruns are free.
2. **Metrics per target and per CWE:**
   - true-positive retention: TP after triage divided by TP before. Target 0.98 or higher; any
     CWE below 0.95 is blocked from the coverage tier.
   - false-positive removal rate: the share of engine FPs that triage dismisses.
   - `needs_human` rate, and cost per finding.
3. **Where to run it.** Use the targets with the most false positives, because that is where
   triage has to earn its place:
   - BenchmarkPython: codeinj P 0.377, xxe P 0.286, deserialization P 0.60, cmdi P 0.65.
   - SARD-PHP: CWE-78 P 0.457, CWE-98 P 0.50, CWE-95 P 0.518, CWE-91 P 0.621, CWE-90 P 0.643.
     Use a sample of 200 to 300 cases per CWE, not the full suite, to keep the cost down.
   - JuiceShop (P 0.696), DSVW (P 0.647) and DVNA (P 0.857).
   - Two or three `Healthy-*` projects. Every finding there is a false positive, so these
     directly measure noise removal.
4. **Cost model.** The guide is about $0.018 per group with `escalate = unsure,high`. Try
   `escalate = unsure` on the coverage tier; high-severity groups going to the strong model are
   most of the cost. Record the cost per run in `docs/NEXT_RUN.md`.
5. **Fix first.** On DVWA, a cached rerun of `--triage-code` reported 0 proposals and 0 leads,
   while the original run had 4 proposals and 2 leads. Check whether the cache path skips the
   proposal collection. If it does, Phase 3 below loses its input.

Exit criterion: retention of 0.98 or higher, measured over at least 300 labelled true positives
across at least four languages, with the per-CWE table recorded in `docs/NEXT_RUN.md`.

## 3. Phase 1: the coverage tier

The design is small: rules and models carry a tier, and the profile decides what runs.

- `Rule` gains `tier: "default" | "coverage"`, and packs gain a `[coverage]` section with extra
  sources, sinks and weaker sanitiser handling. `--profile coverage` (or `profile = "coverage"`
  in `opensast.toml`) enables them. The default profile ignores them, so the benchmark gate and
  CI output are unchanged.
- Coverage-tier findings get `Confidence.LOW` and `extra["tier"] = "coverage"`. Reports show
  them in a separate section unless triage has confirmed them.
- The profile makes `--triage` the expected companion. Without a model it still runs, but it
  prints a warning that the output is unfiltered.
- Candidates for the coverage tier, on day one:
  - Broader taint sources: environment variables, files, sockets, the database (second order)
    and `--local-sources`-style parameters of public functions.
  - Sanitisers treated as partial: for example `htmlspecialchars` without `ENT_QUOTES` in
    attribute context, or `is_numeric` on part of a value. The coverage tier keeps the finding,
    and triage decides.
  - Heuristic rules that are too noisy for the default tier (section 4, marked "coverage").
- The gate for a coverage-tier rule: probes and a test as usual, plus post-triage precision of
  0.80 or higher and retention of 0.98 or higher on whichever benchmarks have labels for it.
  **This changes the precision rule in `CLAUDE.md`, so the owner has to agree to it and add it
  to that file. Ask before building on it.**

## 4. Phase 2: the CWE gaps, in priority order

The analysis reads the CWE column (H) and priority column (D) of both checklists, compared with
each rule's primary CWE and its extra `cwes`. Of the 81 distinct CWEs in the checklists, **32 have
no rule at all**. The Mend CWE list is already fully covered (`docs/CWE_COVERAGE.md`), so all of
these gaps come from the checklists. A second list follows: CWEs where a rule exists but
misses on labelled benchmarks.

"Static" means a SAST rule can find it. "Coverage" means it goes in the coverage tier first.
"Runtime" means it needs a running app, so don't build a rule; list it as runtime-only in
`CHECKLIST_COVERAGE.md`.

### 4.1 Tag-only quick wins (an hour, no new detection)

Add a CWE to an existing rule only where the rule really detects that weakness. Each one moves
a checklist row from gap to covered.

| CWE | Checklist | Change | Check before tagging |
|---|---|---|---|
| 1395 vulnerable third-party component | web P3 | add to `SAST-DEP-001` (vulnerable dependency, CWE-1035) | it is the 2023 successor of 1035/937 |
| 564 SQL injection: Hibernate | web P1 | add to `SAST-SQLI-001`, or set it per finding when the sink is `createQuery`/HQL | per finding is better; a whole-rule tag would mislabel JDBC hits |
| 311 missing encryption of sensitive data | web P2/P3, api P2 | add to `SAST-NET-001` (cleartext transmission, 319) and `SAST-STORE-002` (plaintext password storage) | 319 is a child of 311 |
| 331 insufficient entropy | web P2, api P3 | add to `SAST-CRYPTO-003` (insecure random, CWE-338/330) | coordinate with E8 |

### 4.2 P1: no rule yet

| CWE | Case | Plan | Kind | Rule idea |
|---|---|---|---|---|
| 91 XML injection | api P1, web P3 | G6.4 | static | Taint into string-built XML: `"<tag>" + input` passed to `DocumentBuilder.parse`, `loadXML`, `SimpleXMLElement`, `etree.fromstring`, or written into `XMLWriter` raw. SARD-PHP already labels CWE-91 (n=1264, R 0.544, P 0.621 through XPath findings); score the new rule there. New `SAST-XMLI-001`. |
| 1392 default credentials | web P1 (2), api P1 | G6.3 | static | Literal `admin/admin`, `root/""` or `password`-style pairs in config and seed files; framework defaults left on (Spring `spring.security.user.password`, Django `createsuperuser` scripts, docker-compose `POSTGRES_PASSWORD=postgres`). Extends the secret scanner. Start in coverage. |
| 564 HQL injection | web P1 | G6.4 | static | Covered by tagging (4.1). Then make sure the Java pack has `Session.createQuery`, `EntityManager.createQuery` and `createNativeQuery` sinks; add probes if they are missing. |

CWE-639 and CWE-917 are covered (`SAST-ACL-003` and `SAST-EL-001`). The remaining P1 work for
639 is ids taken from the request body and tenant isolation (G6.1, NEXT_RUN step 4), plus labels
on the real apps so that SAST-ACL-* is measured.

### 4.3 P2: no rule yet

| CWE | Plan | Kind | Rule idea |
|---|---|---|---|
| 640 weak password recovery | G6.3 | static | Reset links built from the `Host` / `X-Forwarded-Host` header; reset tokens from non-CSPRNG sources or with no expiry; the reset handler doesn't invalidate the token. New `SAST-RESET-001`. |
| 620 unverified password change | G6.3 | coverage | A route that updates the password field without reading a current-password parameter. Uses the route inventory; DVWA `csrf` is a labelled example. |
| 770 allocation without limits | G6.5/G6.6 | static + coverage | Static: body parsers with no limit (`express.json({limit})` missing, or `limit: '1gb'`), GraphQL with no depth or complexity limit, `MAX_CONTENT_LENGTH` unset. Coverage: list endpoints with no pagination (`findAll()` returned directly). |
| 213 exposure through intended behaviour | G6.6 | coverage | ORM entities serialised whole in responses (`res.json(user)`, `return user` in FastAPI with no `response_model`, Spring returning `@Entity`), with sensitive fields such as `password`, `ssn` or `token`. |
| 863 incorrect authorisation | G6.1 | static | Authorisation decided on unnormalised paths (`startsWith("/admin")` on `getRequestURI()`), method-specific guards (`antMatchers(HttpMethod.GET, ...)` only), and role checks compared case-sensitively against request data. |
| 538 file in externally accessible directory | G6.10 | static | Static serving of the project root or a parent (`express.static('.')`, `app.mount("/", StaticFiles(directory="."))`), plus `.env`, `.git` or backups inside the web root. |
| 436 interpretation conflict | G6.4 | coverage | JSON APIs that also accept XML or form bodies (Spring `consumes` missing on `@RequestBody`, JAX-RS `@Consumes(*/*)`, `bodyParser.urlencoded` beside `json`). Pairs with XXE. |
| 362 race condition | G6.7 | coverage | Check-then-act on balances, quantities and coupons without a transaction or lock: read, compare, write in one handler, with no `SELECT ... FOR UPDATE`, `@Transactional(isolation=...)` or atomic update. Extend `SAST-RACE-001`, which only covers file TOCTOU today. |
| 1059 insufficient technical documentation | G6.10 | coverage | Route inventory against the OpenAPI spec: routes not in the spec (shadow), and old versions (`/v1/` next to `/v2/`) still mounted. |
| 668 exposure to wrong sphere | none | runtime | Mostly non-production hosts and buckets. The static part (IaC public buckets) is done by `SAST-CONF-*`; tag 668 only if that rule fits. |
| 841 workflow enforcement | none | runtime | Business-flow order. Leave it to triage leads (`--triage-code`); no rule. |
| 444 request smuggling | none | runtime | Proxy and server pairing. Runtime only. |

### 4.4 P3 and P4: no rule yet

| CWE | Plan | Kind | Rule idea |
|---|---|---|---|
| 1021 clickjacking, 693 protection mechanism, 525 cache of sensitive data | G6.2 | static | One headers rule family, `SAST-HDR-*`: helmet disabled or `frameguard: false`, Django `X_FRAME_OPTIONS` removed, `SECURE_*` settings off in production settings, no `Cache-Control: no-store` on auth responses. Config-file based, so precise. |
| 650 HTTP methods / TRACE | G6.2 | static | TRACE enabled (`allowTrace="true"` in Tomcat, `TraceEnable On`), and catch-all `app.all()` / `@RequestMapping` without `method=` on state-changing handlers. |
| 1236 CSV injection | G6.4 | static | Taint into CSV writers (`csv.writer.writerow`, `fputcsv`, `CSVPrinter`) without a sanitiser for a leading `=+-@`. New `SAST-CSV-001`. |
| 93 CRLF injection | G6.4 | static | Extend `SAST-CRLF-001` and `SAST-MAIL-001` to mail headers (`mail()` additional headers, `MimeMessage.setHeader`) and add 93 to them. DSVW's `crlf` label is a current miss (FN 1). |
| 922 insecure storage | G6.6 | static | Tokens and secrets in `localStorage` / `sessionStorage` (`localStorage.setItem('token', ...)`). Simple and precise. |
| 539 persistent cookies with sensitive data | G6.3 | static | Session or auth cookies with long `maxAge`/`expires` and no rotation. Extends the cookie-flag rules. |
| 204 response discrepancy (user enumeration) | G6.3 | coverage | Login and reset handlers returning different messages or status codes for "no such user" versus "wrong password". |
| 138/116 JSON or neutralisation | G6.4 | static | JSON built by string concatenation with tainted data (`'{"name":"' + input + '"}'`). |
| 308 single-factor auth | none | runtime | Policy, not code. Runtime or checklist only. |
| 602 client-side enforcement | none | coverage | Very hard statically. Leave it to triage code leads. |
| 158 null byte | none | skip | Only matters for PHP before 5.3.4 and old C paths; low value. |
| 112 missing XML validation | G6.4 | coverage | XML parsed with no schema. Too noisy for the default tier. |

### 4.5 Rules that exist but miss on labelled benchmarks

These are often cheaper than new rules, because the labels exist and the score moves in the gate.

| Suite | CWE (n) | Recall / precision | Likely cause and fix |
|---|---|---|---|
| Juliet Java | 400 (1460), 789 (1571) | 0 / 0 | `SAST-DOS-001` and `SAST-ALLOC-001` don't treat Juliet's sources (`readLine`, `getParameter`, socket, properties) as feeding loop counts or `new T[n]`. Add sinks for array size and loop bound. |
| Juliet Java | 259 (111), 256 (37), 321 (37), 329 (17), 598 (17) | 0 / 0 | The rules exist (`SAST-STORE-002`, `SAST-CRYPTO-007`, `SAST-WEB-002`), but Juliet writes literal passwords into `DriverManager.getConnection(url, user, "pw")` and static IVs into `IvParameterSpec`. Add those sinks; check the scorer's CWE mapping too. |
| Juliet Java | 319 (370), 327, 614 | P 0.5 | Fires on the good variants too. Precision work for the default tier (it fires the same on both halves of the test). |
| Juliet C | most CWEs, recall 0 | 0 | The baseline predates the C tree-sitter engine. Rerun first, then follow NEXT_RUN Part 3 (sources from sockets, files and the environment). |
| SARD-PHP | 79 (4352) | R 0.287 | HTML context modelling (attribute, script, URL). E3/E5 cover part of it; the rest is Part 3.4. |
| SARD-PHP | 78, 90, 91, 95, 98 | P 0.46 to 0.64 | Sanitiser modelling (`escapeshellarg`, `ldap_escape`, casts, `in_array` allow-lists). The best test bed for Phase 0 and Phase 3. |
| BenchmarkPython | codeinj, xxe, deserialization, cmdi | P 0.29 to 0.65 | As above; triage should remove most of these. Measure it, then turn the reasons into sanitisers. |
| DSVW | crlf, infoleak | R 0 | Small; folds into the CWE-93 and G6.6 items. |

## 5. Phase 3: stability, by turning triage verdicts into engine precision

1. **Collect FP reasons.** Triage already records a reason with each `false_positive` verdict,
   and `--triage-code` writes `.opensast/packs/proposed.toml` (sanitisers and sources). Run the
   coverage tier with triage over the Phase 0 targets and gather the proposals.
2. **Review and merge proposals into the language packs.** Each merged proposal needs a probe pair
   and a test, as usual, and the benchmark gate must show no precision drop.
3. **Promote rules.** When a coverage-tier rule's engine-only precision passes the default gate
   (no drop on any benchmark, and no new findings on the `Healthy-*` projects), move it to the
   default tier and update `bench/baseline.json` with the reason.
4. **Keep measuring.** Rerun Phase 0 retention after every batch of promotions, because a
   sanitiser that is too broad lowers recall quietly.

## 6. Order for the next run

1. Phase 0 items 1, 2 and 5 (bench triage mode, metrics, the cached-rerun bug). Run on
   BenchmarkPython and a SARD-PHP sample. Record the retention table.
2. The tag-only quick wins in 4.1, then regenerate `docs/CWE_COVERAGE.md` and update
   `opensast/checklists.py` and `docs/CHECKLIST_COVERAGE.md`.
3. The Juliet Java misses in 4.5 (about 3,400 labelled cases at recall 0, all in existing rules).
   This is the biggest single score move available.
4. P1 rules: `SAST-XMLI-001` (91), then default credentials (1392).
5. With the owner's agreement on the coverage-tier gate: Phase 1 (`--profile coverage`), then
   the P2 rules in the order of the 4.3 table.
6. The G6.2 headers family (1021, 693, 525, 650) and the small static P3 rules (922, 1236, 93,
   539, 138).
7. Phase 3, once the coverage tier has produced triage data.

Every item follows the definition of done in `CLAUDE.md`: probes and a test, the default gate
with no precision drop, README / NEXT_RUN / CHECKLIST_COVERAGE / `checklists.py` updated, and
`docs/CWE_COVERAGE.md` regenerated when rules change.

## 7. How the gap list was produced

Both checklists were read from their xlsx files (CWE in column H, priority in column D, sheet 1),
and every CWE was compared with each rule's primary `cwe` plus its `cwes` extras in
`opensast/rules.py`. The benchmark misses come from the per-CWE scores in `bench/baseline.json`.
To refresh: rerun the same comparison after rules change. A CWE counts as covered only if some
rule lists it; partial coverage is tracked case by case in `docs/CHECKLIST_COVERAGE.md`.
