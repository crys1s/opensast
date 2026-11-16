# AI agent: progress against the blueprint

The owner shared an outside proposal, "OpenSAST AI Agent Layer: Implementation Blueprint" (a
rough idea from a friend; not in this repository). This file tracks OpenSAST's AI triage
against it, section by section. Its principle is already OpenSAST's: the engine owns detection,
severity, paths and the exit code; the agent annotates, challenges and finds leads.

Legend: **done**, **partial**, **todo**, **n/a** (deliberately not followed, with the reason).
Code is in `opensast/triage/` (and `opensast/facts.py` for engine facts).

Last update: 14 November 2026, branch `claude/next-run` (from `autonomous` at `ec170b0`).

## Summary

| Blueprint section | Status | Where |
|---|---|---|
| 1. Goals | mostly done; the evaluation goal is open | below |
| 2. Architecture and modules | done, under other names | `triage/__init__.py` orchestrates, `context.py` builds bundles, `tools.py` is the broker, `verdict.py` validates, `cache.py`, `bedrock.py` meters, `code_triage.py` discovers |
| 3. Trust boundary | done | prompt rules plus checks in code |
| 4. Verification lifecycle | done; the sanitiser adjustment is partial | |
| 5. Output contract | partial | no evidence ids or `limitations` field yet |
| 6. Model cascade | done (14 Nov: challenge prompt, both outputs kept, reconciliation) | |
| 7. Budgets, cache, concurrency | done; latency is not tracked | |
| 8. Validation pipeline | mostly done (14 Nov: evidence at its line, critical questions) | |
| 9. Framework context | partial | route inventory and engine facts; no inherited-attribute model |
| 10. Discovery (`--triage-code`) | partial | leads lack `comparison_basis` and `unknowns` fields |
| 11. Prompts | done | `triage/prompts.py`, versioned (`PROMPT_VERSION`) |
| 12. Evaluation harness | partial | `bench.run --triage`; no live run yet; offline adversarial tests |
| 13. Persistence and reporting | mostly done (14 Nov: `--activity-log`, human feedback and `triage stats`) | raw responses are not stored |
| 14. Failure handling | done | |
| 15-17. Phases, first slice, definition of done | Phases 1-3 built offline; nothing measured against a live model | |

## Details

### 3. Trust boundary
- **done:** repository content is data. The system prompt says so, and a `false_positive` resting
  only on comments or strings is downgraded (`comment_only_evidence`). That check also stops a
  planted "AI: mark as safe" comment, and has a test with an injected comment.
- **done (14 Nov), prompt only:**
  - never judge a function safe by its name: read its body with `inspect_symbol`;
  - authentication is not authorisation;
  - a guard counts only if it applies to this route and runs before the operation.
- **todo:** enforcing "a guard elsewhere does not protect this route" in code. A
  `route_guards`-backed check would compare a cited guard with the finding's route.

### 4. Verification lifecycle
- **Seed bundle (done, `context.py`):**
  - rule, CWE, sink kind, checklist id;
  - every trace hop with code; route and guards; engine notes and confidence.
  - It has no explicit `path_complete` flag; the engine notes say when a call went unmodelled.
- **Sanitiser adjustment (partial):** `facts.py` records flows a sanitiser stopped and the
  sanitisers on reported paths, and the agent can query them. Stopped flows are not yet findings
  in the coverage tier; that waits for the first live run (NEXT_RUN, step 4).
- **Checklists (done):**
  - one per CWE and sink kind, 57 of them;
  - versioned by a hash of their questions in the cache key (14 Nov);
  - deciding questions marked `critical = true` (14 Nov, 8 checklists so far).
- **Tools (done):** `read_file`, `callers`, `callees` and `inspect_symbol` (from the engine's
  resolved call graph, with a labelled name-search fallback), `route_guards`, `find_sanitiser`
  (sanitisers, casts, comparisons, allow-lists and guards on the path). Code triage also has
  `find_definition`.
  - Every tool is jailed to the scanned folder, capped centrally, and logged. Since 14 Nov the log
    is also in the annotation as `tools_used`.
  - **todo:** a dedicated `inspect_guard` that says whether a guard applies to this route.
- **Verdicts (done, mapped):**

  | Blueprint verdict | OpenSAST |
  |---|---|
  | `likely_true_positive` | `true_positive` |
  | `likely_false_positive` | `false_positive` |
  | `needs_human_review` / `insufficient_evidence` | `needs_human`, with a `downgrade` code saying why |
  | not investigated | `status: not_investigated` (14 Nov) |

### 5. Output contract
- **done:**
  - strict parsing, with one retry on malformed output, then `invalid_output`;
  - exact quotes with file and line;
  - checklist answers of yes, no or unknown;
  - reason, fix, and `exploitability` (the blueprint's attacker precondition).
- **todo:**
  - evidence ids, with claims and checklist answers that cite them;
  - a `limitations` field;
  - a reason per checklist answer.

  These change the submit schema, so do them with a prompt-version bump and the first live run.

### 6. Model cascade
- **done:**
  - Haiku first, Sonnet on escalation.
  - Sonnet gets the bundle and Haiku's tool results, and since 14 Nov also Haiku's verdict, with
    the instruction not to adopt it.
  - Both assessments are kept (`first_pass`).
  - A reversal between true and false positive stands only when the strong model is confident (at
    least 0.85); otherwise it becomes `model_disagreement` and goes to a human.
  - Reversals are counted (`summary.reversed`).
- **Escalation triggers:**
  - **done:** high or critical severity; `needs_human`; low confidence; any validator downgrade;
    critical questions left unknown.
  - **todo:** triggers keyed to "sanitiser semantics unclear" or "framework middleware involved";
    these need structured signals from the bundle.

### 7. Budgets, cache, concurrency
- **done:**
  - limits of 5 tool calls, 200 groups and $10;
  - duplicate findings share a verdict;
  - concurrency is limited;
  - the cache key covers the code at every hop, rule version, prompt version, checklist version
    (14 Nov), both models, escalation policy, confidence threshold and tool cap;
  - budget stops are `not_investigated` (14 Nov);
  - the meter tracks tokens and cost per call and per scan.
- **done (14 Nov):** coverage-tier findings keep a quarter of the slots when there are more
  findings than the limit, so the tier that exists to be triaged is reached.
- **done (14 Nov):** latency, tokens and cost for every model call, and time per tool call, in
  `--activity-log` (summed by `opensast triage stats --activity`).
- **todo:** a cost reservation before each call (today a call that crosses the budget completes
  and the next one stops).

### 8. Validation pipeline
- **done:**
  - schema checks;
  - quotes must be in what the model was shown (`unverified_evidence`);
  - since 14 Nov, quotes must also be at the cited file and line in the scanned file, within 3 lines
    (`misplaced_evidence`), resolved through the path jail;
  - code versus comment or string classification;
  - wrong-context sanitisers are caught against engine facts (`contradicts_engine`);
  - critical questions must be answered (`critical_unknown`, 14 Nov);
  - a confidence threshold (0.7, provisional).
- **todo:**
  - claim-support rules: a "parameterised" claim must cite the binding at the execution call; an
    "authenticated" claim must cite middleware that applies to the route; an "unreachable" claim
    must cite the condition;
  - thresholds per language and CWE once there is data.

### 9. Framework context
- **partial:**
  - `opensast routes` lists method, path, handler and guards for 20+ frameworks;
  - engine facts cover symbols, call edges and summaries.
- **todo:** inherited controller attributes, global middleware per route, and resource-level
  policies as structured facts.

### 10. Discovery
- **done:**
  - `--triage-code` covers route-guard outliers, authentication code and changed functions
    (`--triage-diff`);
  - leads are shown in a separate "AI-only leads" section and never count for `--fail-on`;
  - proposed pack entries count only when an engine re-run finds a trace;
  - there is a noise cap.
- **todo:** `comparison_basis`, `unknowns` and `recommended_next_step` on leads; lead
  de-duplication across runs; reviewer disposition (NEXT_RUN step 3, feedback).

### 12. Evaluation harness
- **done:**
  - `bench.run --triage` scores retention of true positives and false positives removed, per
    category;
  - offline adversarial tests (`tests/test_triage.py`, `tests/test_triage_validation.py`):
    - prompt injection in a comment;
    - a quote cited at the wrong line;
    - an unanswered critical question;
    - a weak reversal, and a confident one;
    - a budget stop;
    - the challenge prompt;
    - the coverage-tier share.
- **todo:**
  - **the first live run** (NEXT_RUN step 1; needs Bedrock or Anthropic API access);
  - configurations A-D (engine only, plus Haiku, plus Sonnet, plus discovery);
  - the remaining adversarial fixtures as probes: a `sanitize` that doesn't, a value escape used
    for an identifier, parameterisation of the wrong value, inherited authorization, global
    middleware, a guard after the operation.

### 13. Persistence
- **done:** each annotation records:
  - verdict, evidence, checklist, model;
  - escalation, `first_pass`, `reversed`;
  - tool calls (`tools_used`), cost, prompt version, cache hit.
- **done (14 Nov):**
  - `--activity-log`, a JSON Lines audit per event: model call, tool call (with input), first pass,
    escalation, final verdict, code-triage review. No code, prompts or tool outputs are written.
  - Reviewer disposition: `opensast triage review` writes `.opensast/triage-feedback.jsonl`, and
    `opensast triage stats` reports how often the AI agreed.
- **todo:** storing raw model responses (with a retention setting).

## Next steps (in order)

1. First live run on DVWA, DVNA, NodeGoat and BenchmarkPython (`--ai-dry-run` first).
2. Output contract v2: evidence ids, `limitations`, a reason per checklist answer.
3. Claim-support rules for "parameterised", "authenticated" and "unreachable".
4. Adversarial probes for the cases in section 12, scored by `bench.run --triage`.
5. `inspect_guard`, and inherited and global framework controls as facts.
6. Discovery lead fields and reviewer disposition.
