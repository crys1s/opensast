# AI triage: implementation notes (Phases 1-4)

The design is in the task file (AI_TRIAGE_TASK.md). This file records what was reused from the
existing AI features, the decisions the task file left open, how each phase gate is checked, and
what is still open. Status at 14 November 2026: Phases 1-4 are built and tested with a mocked model
(commit `c4a7d94`), and the tools answer from the engine's facts (commit `1359d34`).

**Changed on 24 December 2026.** There is one agent loop (`triage/agent.py`) and one model client
(`triage/bedrock.py`). `review/agent.py` and `review/providers.py` are gone, `--review` is another
name for `--triage`, and the hunt and `--ai-explain` run on the triage client. One pass with Sonnet
is the default; `--triage-escalate` turns the two passes back on. The conversation is cached, not
only the system prompt. The table below describes the state before that.

## First measurement with a real model (26 December 2026)

**On 48 hand-judged finding groups, triage removed most wrong findings and kept most real ones. It is good enough to sort a list, not to
hide findings unseen.**

| Answer key says | Groups | AI: true positive | AI: needs human | AI: false positive |
|---|---|---|---|---|
| Real | 18 | 14 | 2 | **2** |
| Minor (right, but of little weight) | 13 | 5 | 2 | 6 |
| Wrong | 17 | 0 | 1 | 16 |

- **Real findings not dismissed: 16 of 18 (89%).** Groups that are not real dismissed: 22 of 30 (73%).
- **Scaled to all 209 judged groups** (18 real, 9%): about 3 of 10 groups marked *true positive* would be real, the rest nearly all
  minor. That is an estimate from a small sample.
- **The answer key was wrong too.** The code behind six disagreements was read again. In three the AI was right: two findings
  called minor and wrong are real, one called real is not. With those corrected, 18 of 19 real findings survive. Only disagreements
  were read again, which favours the AI; where both agree, both can be wrong.
- **The clear miss:** the AI cleared the value named in the trace (a file name) and said itself that it had not checked another part of the
  same path (a folder the user names). A verdict should cover the dangerous line, not only the reported flow. Changed, see
  "The whole line" below.
- **The guards worked:** three answers under 0.70 confidence and one with a quote from another case became *needs human*.

How it was done, and what it does not show:

- All 18 groups with a real finding of set 4 and 30 random others (seed 20270601), drawn before any answer. The 18 come from only
  4 projects and 4 rules, and 6 are the already proven SAST-INTEG-001. 48 groups do not carry a percentage to the last digit.
- The product's prompt, tools (5 calls at most), answer check and confidence limit, one pass. The model was **Claude Sonnet 5.6** in helper
  agents of Claude Code, on the owner's plan, six cases per conversation. The product uses Sonnet 5.5 through an API with one
  conversation per case, so **its API path, caching and real cost are still untested**.
- The helpers never saw the key; their transcripts were checked for other files and commands. The key has one reader.
- The gate for the coverage tier asks for 98% of real findings kept. By the original key this is 89%, so it is **not met**.

### The whole line, not only the reported flow (same day)

The answer now has a field `open_inputs`: other values in the dangerous call that can come from outside and were not shown to be
safe. A *false positive* that lists one becomes *needs human* (`other_input_open`).

Checked on ten of the 48 groups with Sonnet 5.6: the missed one and nine that had been dismissed. **The missed flaw is now a true
positive, seven stay dismissed, two changed.** Both changes hold up in the code: one is the same user-named folder in a second
place, a real flaw that the answer key calls wrong; in the other, a version number from the request does reach the path, and
the answer is *needs human*. This does not measure how often triage is right: the groups were used before and picked by hand.

What comes next is proposed in [AI_FINDING_PLAN.md](AI_FINDING_PLAN.md).

## Step 0: what existed and what happened to it

| Existing piece | What it does | Decision |
|---|---|---|
| `opensast/review/workspace.py` (`Workspace`) | Read-only file access jailed to the scanned folder (realpath, so `..` and symlinks are refused), denies credential files (`.env`, keys, `*.pem`, `.npmrc` ...) and dependency folders, and withholds lines the secret detectors flagged and private-key blocks | **Reused.** `triage/tools.py` subclasses it as `TriageWorkspace`, adding the `send_paths_exclude` globs and refusing absolute and drive-letter paths before resolving. The secret exclusions are therefore the same as `--review` and `--ai-explain`. |
| `opensast/review/providers.py` | Bedrock (Converse) and Anthropic providers behind `complete(system: str, messages, tools)` | **Not reused for triage, left unchanged.** It takes the system prompt as one string, so it cannot place prompt-cache breakpoints. It also does not meter cache-read and cache-write tokens or cost, and treats a refusal as an ordinary answer. Triage needs all four, so `triage/bedrock.py` is a new client. It follows the same retry, backoff and "boto3 optional" conventions. |
| `opensast/review/agent.py` | The review agent loop: tools `read_file`, `search`, `list_dir`; a verdict tool | **Pattern reused, code not.** `triage/agent.py` is a smaller loop that adds a per-conversation tool-call cap, one retry for invalid output, refusal and budget stops, and the evidence corpus (every tool result is recorded so quotes can be verified). |
| `opensast/review/__init__.py` (`run_review`, `gated_out`, `--review-gate`) | Runs the review, caches verdicts in JSON, optional gate on high-confidence false positives | **Left as is** (the owner's choice: aliasing is Phase 5). `--review-gate` conflicts with the triage rule "the AI never changes the exit code"; see Open items. |
| `opensast/ai.py` (`--ai-explain`, `--ai-summary`) | One-shot explanations and a summary, 17-line snippets, secret lines replaced by a marker | **Left as is.** Triage reuses its flags `--ai-provider`, `--ai-region`, `--ai-aws-profile` and `--ai-dry-run`. |
| Route inventory (`opensast/routes`) and SAST-ACL-* / SAST-RATE-001 | Routes, handlers, guards, public markers | **Reused** by the `route_guards` tool, the repository summary, the seed bundle's route field and code-triage candidate types 3 and 4. |
| Model packs (`opensast/packs`) | Sources, sinks and sanitisers per language | **Reused**: `find_sanitiser` reads them, code triage uses them to skip modelled calls, and proposals are written as real pack files the engines load. |
| Call resolution and summaries of the taint engines (`JavaProject._calls` and `summaries` for Java, C#, PHP, JS, Go and C; `CallGraph.calls` and `summaries` for Python v2) | Which project function each call runs, what each function does with its inputs | **Exported** as engine facts (`opensast/facts.py`, `ScanOptions.record_facts`, on with `--triage`/`--triage-code`). `callers`, `callees`, `inspect_symbol` and `find_definition` answer from them; without facts for a language they fall back to a name search labelled "name match only". Recording adds no measurable time (BenchmarkJava 209 s either way; 7.5k symbols, 8.2k edges). JavaScript functions inlined by the lowerer are recorded through `FunctionIL.inlined_calls`. Sanitisers are recorded on the taint (`Taint.cleared`, excluded from equality so the fixpoints are unaffected); sink checks that skip already-safe data add a stopped flow (`project.stopped`, at most 20 per file and sink kind, 5,000 per project), and reported flows keep the sanitisers on their path (`project.applied`). `find_sanitiser` and the verdict validator (`contradicts_engine`) use both. |

## One pass or two: what it costs (24 December 2026)

Calculated, not run live: real prompts built from 113 finding groups of 28 real projects, December 2026 list
prices, and 863 output tokens per call as in the DVWA run of 13 November. A round of tool calls is taken to return
2,000 tokens; that number was fitted to the same run (1,496 uncached input tokens per call), so it is not a check.
With 1,500 or 2,700 the order of the rows stays the same.

| USD per finding group | Half need 1 tool round | All need 2 | All need 4 |
|---|---|---|---|
| two passes, 24% escalated (the rate of 13 November) | 0.006 | 0.020 | 0.051 |
| two passes, all HIGH and CRITICAL escalated too (`unsure,high`) | 0.010 | 0.032 | 0.082 |
| one pass with Sonnet, conversation not cached | 0.018 | 0.048 | 0.109 |
| **one pass with Sonnet, conversation cached (default now)** | **0.019** | **0.044** | **0.079** |
| the same, evidence up front, no round saved | 0.020 | 0.046 | 0.080 |
| the same, evidence up front, half the rounds saved | 0.016 | 0.029 | 0.046 |

The run of 13 November made at most 1.44 calls per conversation, so the first column is the closest to it.

- **One Sonnet pass costs more**, about three times what that run's two passes did: Haiku's price is a twentieth
  of Sonnet's, so the first pass was nearly free. What one pass buys is one model, one prompt history and fewer calls.
- **The conversation cache** costs slightly more than it saves when half the findings need one round, and saves 9%
  when all need two and 28% when all need four. Output is 55 to 70% of the cost, and no cache touches that.
- **Accuracy is not shown to be better.** On the 16 findings of that run that DVWA's labels cover, Haiku was right
  on all 16. The sample is small and easy.
- **Evidence up front** (the whole function, the sanitiser search, the callers) adds about 650 tokens and pays for
  itself once it saves 6 to 20% of the rounds. Today 7 of the 46 findings inside a function show the whole function.
  How many rounds it really saves is unknown until a live run.

## Provider decision

**Bedrock Converse through boto3, behind `triage/bedrock.py`.** Converse supports everything
triage needs:

- `cachePoint` blocks in `system` (breakpoints after the system prompt and checklists, and after
  the repository summary);
- `toolConfig` with tool choice left on auto (the prompt asks for the submit tool; a forced tool
  choice is not used);
- the stop reasons `refusal`, `content_filtered` and `guardrail_intervened`;
- `cacheReadInputTokens` and `cacheWriteInputTokens` in `usage`.

It needs nothing beyond boto3, which `--review` already uses, and works with the access key and
secret key the owner has. The Anthropic Bedrock client (`AnthropicBedrockMantle`) would have added
a dependency for no capability triage uses.

Everything above `bedrock.py` speaks one Converse-shaped request. The Anthropic API transport
(`--ai-provider anthropic`) converts it, turning `cachePoint` markers into `cache_control` on the
previous block, and converts the response back. So swapping the provider means changing one module.

Credentials: only boto3's default chain is used (environment variables, `aws configure`, SSO,
roles). Nothing reads, logs, stores or prints them. `.opensast.toml` rejects any `[triage]` key
that looks like a credential. AccessDenied, missing credentials and model-id validation errors
become one line with the fix, with AWS key ids redacted from any echoed message.

Model ids are configuration (`model`; `model_fast` and `model_strong` with two passes). The default is
`us.anthropic.claude-sonnet-5-5`, or `claude-sonnet-5-5` with the Anthropic API. `--ai-dry-run` checks the ids
with `GetInferenceProfile` or `GetFoundationModel` when boto3 and credentials are present. They
have not been verified live.

## Other decisions

- **SARIF:** the annotation goes in `result.properties.opensast.triage` and the leads in
  `run.properties.opensast.aiOnlyLeads`. Never `suppressions`: GitHub's upload action can dismiss
  suppressed alerts, which would let the AI hide an engine finding.
- **Exit code:** `--fail-on` is computed exactly as before. The only findings it skips are ones the
  engine produced through a *proposed, unapproved* rule (`Finding.triage.found_via`). Without
  triage those findings would not exist at all, so the exit code is identical with and without
  `--triage-code`. The tests check this for `--triage` and `--triage-code`.
- **`--triage-show`** filters only the rendered report (a copy of the result); the exit code uses
  the full list, and the text report says how many were hidden.
- **Grouping:** findings with the same rule, file, normalised code and trace shape (line numbers
  removed) are triaged once, and the verdict is copied to every member with `group_size`. The
  prefilter never sends suppressed, baselined, secret, dependency or review findings.
- **Evidence check:** every quote must appear (whitespace and line numbers ignored) in the seed
  bundle or in a tool result *of that conversation*. An escalated run also gets the first run's
  tool results. Downgrades are applied in this order: contradicts_engine (a false positive whose
  only code evidence is a sanitiser the engine applied on this path for other sink kinds; checked
  first, and only when every quote is verified), unverified_evidence, no_evidence,
  comment_only_evidence, low_confidence. Evidence items citing a line the engine has a fact about
  carry an `engine` note in the annotation and the reports. Refusal, invalid output after one retry and a budget stop
  become model_refused, invalid_output and budget; none of these three is cached.
- **Cache key:** the bundle hash (code at each hop, trace, route), rule version, prompt version,
  both model ids, the escalation policy, min_confidence and max_tool_calls. Changing any of them
  re-triages. The cache is SQLite at `.opensast/triage-cache.sqlite` under the scanned folder
  (`.opensast/` is excluded from scans); `--triage-cache ''` turns it off.
- **Unmodelled calls:** the Python engine and the shared tree-sitter engine (Java, C#, PHP, JavaScript, Go, C) can record
  tainted calls that no pack models (`ScanOptions.record_unmodelled`, off by default). Code triage
  builds proposals from that engine record, not from the model's spelling of the callee, so an
  approved entry matches exactly what the engine saw.
- **Re-run attribution:** proposals are written to temporary pack files with a marker
  `[proposed <id>]` in the label. A new finding (not already in the scan) with a trace of two or
  more hops whose message carries the marker confirms that entry. The marker is stripped before the
  finding is reported.
- **Sinks and sources only** are re-run. Sanitiser proposals are recorded but never applied.
  `opensast packs approve` on a sanitiser scans with and without it, lists the findings it would
  hide and needs `--yes`.
- **Project-local pack:** `.opensast/packs/local.toml` uses one format for every language (fields
  `name`/`method` for Python, `types`/`methods`/`functions` for the tree-sitter engines). `scan()`
  translates it into per-language pack files on every scan.

## Phase gates and how they are checked

All in `tests/test_triage.py` (47 tests, mocked transport `bedrock.transport`; no network):

- **Phase 1:**
  - payload, cost estimate and model check in a dry run (`test_dry_run_sends_nothing_and_shows_payloads`);
  - no secret values in the dry-run payloads of `samples/vulnerable` and `samples/safe` (`test_dry_run_never_contains_secrets`);
  - annotations in text, Markdown, HTML, JSON and SARIF (`test_reports_show_the_annotation`);
  - credential keys refused in config (`test_rejects_credentials_and_unknown_keys`, `test_config_credentials_are_refused`);
  - a fatal AccessDenied gives one line (`test_fatal_provider_error_is_one_line`);
  - `--triage-only` (`test_triage_only_rereads_a_report`);
  - off by default (`test_off_by_default`).
- **Phase 2:**
  - the tool-call cap (`test_tool_calls_are_capped`);
  - escalation (`test_escalation_to_the_strong_model`, `test_high_severity_always_escalates`);
  - invalid JSON, retry then invalid_output (`test_invalid_json_retries_once_then_needs_human`, `test_invalid_then_valid`);
  - refusal (`test_refusal`) and budget exhaustion (`test_budget_exhaustion`);
  - throttling retried (`test_throttling_is_retried`);
  - path-jail fixtures `../`, absolute, drive-letter and UNC paths, excluded and secret files, and symlinks (`PathJail`; the symlink case skips on Windows accounts without the symlink privilege);
  - prompt injection in a comment becomes needs_human (`test_prompt_injection_in_a_comment_needs_human`);
  - an invented quote becomes needs_human (`test_invented_quote_needs_human`);
  - the exit code is identical with and without `--triage` for four `--fail-on` levels while the model says "false positive" for everything (`test_exit_code_is_identical_with_and_without_triage`).
- **Phase 3:**
  - a re-run on an unchanged repository makes zero model calls, asserted on the mock's request count, and the cache-read token counter is logged in the summary line (`test_rerun_on_unchanged_repo_makes_zero_calls`; the same for code triage in `test_rerun_with_cache_makes_zero_calls`);
  - failures are not cached and changed code misses the cache (`test_failures_are_not_cached`, `test_changed_code_misses_the_cache`);
  - the cache breakpoints in the request (`test_true_positive_annotation_and_request_shape`) and in the Anthropic conversion (`test_request_conversion_keeps_cache_breakpoints`).
- **Phase 4:**
  - the integration test copies the Python packs, removes `os.system` from the copy and scans a Flask sample that uses it. The model is mocked to answer "sink, cmd, argument 0". The test checks that the proposal is written to `proposed.toml`, that the re-run produces the finding with a full trace (source, then sink), that the entry is marked confirmed, and that the finding does not count for `--fail-on` (`test_proposed_sink_is_confirmed_by_the_engine`, `test_found_via_findings_do_not_change_the_exit_code`);
  - an unconfirmed proposal (the wrong argument, so no trace) ends up only in the AI-only leads (`test_unconfirmed_proposal_is_only_a_lead`);
  - the noise cap (`test_noise_cap_holds_a_noisy_sink`);
  - approve, reject and list (`test_approve_moves_the_entry_to_local_and_scans_load_it`, `test_reject_and_list`);
  - sanitiser approval lists the hidden findings and needs `--yes` (`test_sanitiser_approval_lists_hidden_findings_and_needs_yes`);
  - review leads (`test_review_lead_goes_to_the_leads_section`);
  - `--triage-diff` against a real git repository (`test_triage_diff_limits_code_triage_to_changed_files`).

Full suite: 382 tests, OK (2 skipped). The engine changes are opt-in (`record_unmodelled` and
loading `.opensast/packs/local.toml` when it exists). The default benchmark gate
(`scripts\bench.ps1`) passed against `bench/baseline.json` on 13 November 2026 with no score
change. Triage is not part of the benchmark, as the task requires.

## Dry run on the benchmark targets (13 November 2026)

`--triage --triage-code --ai-dry-run` was run on the 19 default benchmark targets: the OWASP
Benchmarks, the vulnerable web apps and the healthy projects.

- The benchmark gate run with those flags (`bench.run --gate --opensast-args=...`) passed with every
  score identical to the plain run. Every finding's fingerprint, rule and severity matched the plain
  reports on all 19 targets, before and after the fixes below.
- No run failed: no tracebacks, no triage errors, and nothing was written into the scanned folders.
- No secret value appeared in any payload. The targets have 608 secret findings in total, 489 of
  them in BenchmarkPython.
- Overhead against the plain gate, run alone: BenchmarkJava 159 s to 186 s, and within a few seconds
  on every other target.
- Estimated cost for a full live run, per target:
  - BenchmarkJava $12.83 and BenchmarkPython $12.79 (both above the default `budget_usd` of $10, so
    a live run would stop at the budget);
  - DVWA $3.53, PyGoat $4.80, JuiceShop $3.00;
  - the other web apps $0.50 to $1.90;
  - the healthy projects $0.20 to $3.80.

Fixed after the first pass:

- The tree-sitter recorder listed *modelled sources* (`HttpServletRequest.getHeader`, `getCookies`)
  as unmodelled, because sources are not applied in summary mode.
- Candidates from test files were selected: `challenge/tests.py`, `*.spec.ts`, and all nine cJSON
  candidates.
- Unmodelled calls filled every slot, so JuiceShop had no route candidates. Type 1 is now capped at
  60% of `max_candidates` when other candidate types exist; the rest of the slots go to routes,
  hotspots and libraries.

Still open: many type 1 candidates are plumbing that a model will dismiss, which costs calls but
proposes nothing. Examples are UI framework calls (`rxjs ... subscribe`, `NgZone.run`), cookie
setters, exception constructors and string helpers. A deny-list or an "obviously not security
relevant" pre-filter would cut code-triage cost. It needs care, so it is left for review with real
model answers.

## Cost assumptions (for the dry-run estimate)

Prices per million tokens (input, output), by model family, are estimates from first-party list
prices of December 2026: Haiku 5.5 0.1/0.5, Sonnet 5.5 2/10, Opus 5.6 4/20 USD. Cache reads cost 0.05
times the input price on Sonnet and Opus 5.5 and later, 0.1 times on Haiku, and cache writes 1.25
times. Bedrock pricing is set by AWS per Region; override it with
`[triage.prices] "<model id>" = [input, output]`.

The estimate assumes:

- one plus up to two tool calls per conversation;
- 850 output tokens per call, thinking included (measured on DVWA on 13 November);
- the system prompt, tool schemas and conversation so far read from the cache on every later call;
- with two passes, escalation of every high or critical group plus 30% of the others.

On `samples/vulnerable` (83 groups, 15 code candidates) the estimate is about $3.55.

## Open items

- **Phase 5, built on 14 November.** `feedback.py`, `opensast triage review` and
  `opensast triage stats` exist. `--review-gate` is gone (it let the AI change the exit code, which
  triage never does). `--activity-log` records every model and tool
  call (`opensast/activity.py`).
  - The blueprint review and its status are in `docs/AI_AGENT_PROGRESS.md`.
- **Live check.** No call has been made to Bedrock or the Anthropic API. To check:
  1. the default model ids exist in the account's Region (`--ai-dry-run` reports this);
  2. `cachePoint` in `system` is accepted for both models and `cacheReadInputTokens` comes back
     non-zero on the second call;
  3. the models call `submit_verdict` reliably with tool choice on auto;
  4. the refusal stop reasons are named as expected.
- `callers`, `callees` and `inspect_symbol` use the engine's call graph for Java, C#, PHP,
  JavaScript, Go, C and Python. For Ruby, Rust and the other pattern-only languages they fall back
  to a name search, labelled "name match only", which can list unrelated functions with the same
  name. Calls the engine cannot resolve (reflection, callbacks, dependency injection, an untyped
  receiver) are missing from the graph; `callers` then adds the name search.
- Stopped flows are not reported as findings (not even in the coverage tier): on BenchmarkJava all
  58 stopped flows in files labelled for their category are labelled safe. Revisit after a live run.
- Code-triage type 2 (libraries the packs do not cover) handles Python and JavaScript imports only.
  Type 1 covers every tree-sitter engine and Python (they all record unmodelled calls), but
  proposals are not written for C: its pack format is not translated yet, so a C answer
  becomes a lead.
- Python proposals for methods on unknown receivers (`method = "x"`) match that method name on
  any object. They are confirmed only by a trace, but a human should read them carefully before
  approving.
- The cost estimate is a heuristic. The metered cost in the summary line uses the token counts
  the provider returns and the price table above.
- The model sees the repository summary, which lists route paths and guard names. That is
  intended (it is what the agent needs), but it is more than `--ai-explain` sends.
