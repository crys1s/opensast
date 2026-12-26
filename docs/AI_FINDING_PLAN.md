# Plan: let the AI raise findings and find what the scan missed

Status: **proposal of 26 December 2026. Of step 2, the engine's list of actions is built (`opensast actions`); it missed
its target, so the AI part is not built, see "The list, measured".** The other change that is built, judging the whole
dangerous line, is described in [AI_TRIAGE_NOTES.md](AI_TRIAGE_NOTES.md).

## In short

1. **Raising:** let triage answer two more questions about each finding it already reads: who can trigger it, and what
   they gain. Show "look at this first" next to the finding. The severity and the exit code stay as they are.
2. **Missed flaws:** the engine lists every action of the application with the permission checks around it, and the AI
   answers one narrow question per group: which one differs from its neighbours, and is that deliberate?
3. **Keep what was learned:** when a person confirms a missed flaw, turn it into a rule or a pack entry, so that the next
   scan finds it without AI.

Do not send every LOW finding to the AI, and do not let it read the whole repository without a question.

## What we measured first

| Question | Result | Consequence |
|---|---|---|
| Are serious flaws hiding among the LOW findings? 79 projects, 4,101 findings | Of 3,580 LOW findings none belongs to a rule with a high impact; log lines, dependency pins and similar make up most. 171 MEDIUM findings could be HIGH or CRITICAL | The candidates for raising are the MEDIUM ones, which triage already reads |
| Does `--triage-code` look at the right place today? 16 projects with a published flaw | In about 8 a question falls inside the flawed function, but almost always about an unknown library call and not about the flaw | It asks the wrong kind of question for these flaws |
| Would a second look at flows the engine judged safe help? Same 16 | 9 such flows in all, none within 15 lines of a flaw | Not worth building now |
| Does the engine know the actions of these applications? Same 16 | 9 have no recognised route: plug-ins, libraries, command-line tools and own frameworks | The list of actions has to cover more than web routes |
| What do we miss most? ([RECALL.md](RECALL.md)) | A missing or incomplete permission check: 6 of 23, none found | This is where to start |

The second row was counted by hand from the nearest question; none of these questions was sent to a model.

## How others do it

Read in the source where it is public (marked *source*), otherwise in their documentation or paper.

| Tool | How it finds more | What we take from it |
|---|---|---|
| **Semgrep** | The open rules carry impact, likelihood and confidence as separate fields (*source*). The AI detection is not open: its blog says the engine lists the routes and the model judges them. Their own study says models do well when the check is in the same function or file, and fail when it is spread over files or sits in middleware | The engine must hand over the whole chain of checks. That is what our route list and call graph are for |
| **CodeQL** | A query lists untrusted data that reaches a library function nobody has described, for a person to review (*source*) | We have this: question type 1 of `--triage-code` |
| **IRIS** (research, on CodeQL) | The model labels library functions as source, sink or pass-through; CodeQL then searches the paths; the model filters them | We have this too: proposed pack entries, confirmed by an engine run |
| **GitHub Security Lab taskflows** | Three separate steps: describe the parts and their intended users, suggest likely problems, then audit each suggestion with a fresh context that is told the suggestion may be wrong (*source*). By their account about 14% of 1,003 suggestions survived the audit and 19 were reported | Suggesting and judging must be separate conversations. Expect most suggestions to be wrong |
| **Vulnhuntr** | One pass per file, then up to seven rounds per type of flaw in which the model asks for more functions (*source*) | Our tools do this with a real call graph. Reading whole files costs most |
| **OpenAnt** (research) | Cuts the program into functions with what they call, keeps those reachable from an entry point, then lets a second model try to refute each result | Use reachability to choose, and refute before showing |
| **Claude Code security review** | Reviews only the changed code, then removes types of low value with fixed patterns (*source*) and a second model call | `--triage-diff` is the cheap place to run any of this in CI |

Common to those that work: ordinary program analysis chooses and supplies, the model answers a narrow question, and
something other than the same conversation checks the answer.

## The proposal

### Step 1: raising (small)

- Two more fields in the triage answer: `reach` (anyone, any signed-in user, administrator, only locally, unknown) and
  `gain` (run code, read or change others' data, sign in as someone else, disturb the service, nothing notable). Each
  needs a quoted line, checked as today.
- A fixed table in our code, not the model, turns them into **look first / normal / can wait**. "Look first" needs a true
  positive that anyone or any signed-in user can trigger, with one of the first three gains.
- Reports sort by it and can filter on it. The severity stays earned by the rule's record.
- LOW findings are included only when the engine itself lowered a serious rule, for example because the file looks like
  test code: a few per project instead of dozens.
- Cost: no additional conversation, some more output per finding.

### Step 2: permission comparison (the largest gain)

1. **The engine lists the actions**: web routes as today, plus methods a framework calls (Jenkins `do...`, GraphQL
   resolvers, remote calls, actions of controllers), which record type each one reads or changes, and every check on the
   way: middleware, decorator, base class, the function itself, the service it calls.
2. **It groups** those that work on the same record type. A group without any difference is not sent.
3. **The AI gets one group at a time** as a table and may read the code with the existing tools. Question: which action
   lets someone do what its neighbours forbid, and does the code say that this is intended?
4. **A second conversation** gets only the claim and tries to refute it: a check elsewhere, public by design, or
   administrators only.
5. What survives is a **lead** (`SAST-AI-001`): shown apart, never counted by `--fail-on`, always for a person to confirm.

There is no taint trace that could confirm such a lead, which is why it needs the second conversation and a person.

#### The list, measured (26 December 2026)

Question: when an action lacks a permission check, does the list show it as different from its neighbours? Only published,
fixed flaws of the kind "one action lacks a check that others have" count; which ones was written down before the first run.

| Set | Flaws of this kind | Shown as different | Position among all differences |
|---|---|---|---|
| A, first version | 11 | 2 | 2nd and 4th |
| B, after improving it with set A | 14 | 3, or 4 with one doubtful case | 1st, 1st, 2nd (doubtful one: 4th) |

- **Target missed:** it was 3 of 10; set B gives 21 to 29%. Sets A and B are used up now.
- When it does show the flaw, it is near the top, so few questions would be needed. An application gave 0 to 106
  differences (median 14); most of them are probably intended. How many are real was not measured.
- Why the others were missed: routes registered in a way of the project's own; a check that exists but is the wrong one;
  reading left open where writing is checked (not compared, because it is usually meant); no neighbour to compare with.
- Routes that only this list reads (nested groups of Slim, gin paths without a slash) are kept from the scan's rules: on one
  real application they caused three wrong HIGH findings.
- After the measurement a wrong pattern was corrected (`can_edit(document)` counts as a check of that record). The hits
  stayed; there is no fresh number for it.

### Step 3: from lead to rule

- `opensast triage review` already records a person's verdict. For a confirmed lead, offer a draft: a pack entry for an
  unknown function, or "this check is required for this record type" for a permission.
- The engine runs again with the draft and shows what else it matches in the project (the same mistake elsewhere).
- As with every rule: a vulnerable and a safe example, a test, and the usual measurement before it becomes a default.

### Later, only if steps 1 and 2 prove themselves

- Better questions of type 1: one per library function instead of one per call, answers reused between projects.
- `--review-hunt` in two conversations, choosing functions that are reachable and handle outside data.

### Not proposed

- Letting the AI change a severity or the exit code: the result would differ from run to run.
- Sending all LOW findings, or all functions.
- Running the scanned project to prove a flaw: it is untrusted code and needs a sandbox we do not have.

## Order, cost and when to stop

| Step | Size | AI cost | Ships when |
|---|---|---|---|
| 1 Raising | small | a little more per finding | on fresh judged findings, at least 8 of 10 "look first" are real, and no real one is marked "can wait" |
| 2 Permission comparison | large; the engine's list of actions comes first and is useful without AI | about 4 to 5 cents per question, going by our estimate for triage (316 groups, $13.86); two questions for a suspicious group | on published flaws not used here, at least 3 of 10 are found, and at least half of the leads in ordinary projects are real |
| 3 Lead to rule | medium | none | a confirmed lead gives a rule that finds it again without AI |

Step 2 can be judged before any AI is paid for: build the list of actions, then check whether the group with the
published flaw shows the difference. If it does not, the AI would not see it either, and we stop there.

All new model checks need a working API account or plan limits; the direct API path is still untested.

## Sources

- Semgrep: [AI detection concepts](https://docs.semgrep.dev/semgrep-code/ai-powered-detection-concepts),
  [how it works](https://semgrep.dev/blog/2025/ai-powered-detection-with-semgrep),
  [where models fail at permission checks](https://semgrep.dev/blog/2025/can-llms-detect-idors-understanding-the-boundaries-of-ai-reasoning),
  [rules](https://github.com/semgrep/semgrep-rules)
- CodeQL: [untrusted data to external APIs](https://github.com/github/codeql/blob/main/java/ql/src/Security/CWE/CWE-020/UntrustedDataToExternalAPI.ql)
- IRIS: [paper](https://arxiv.org/abs/2405.17238), [code](https://github.com/iris-sast/iris)
- GitHub Security Lab: [taskflows](https://github.com/GitHubSecurityLab/seclab-taskflows),
  [article](https://github.blog/security/how-to-scan-for-vulnerabilities-with-github-security-labs-open-source-ai-powered-framework/)
- [Vulnhuntr](https://github.com/protectai/vulnhuntr), [OpenAnt paper](https://arxiv.org/html/2606.19149),
  [Claude Code security review](https://github.com/anthropics/claude-code-security-review)
