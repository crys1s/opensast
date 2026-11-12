# What a SAST analysis involves

Static Application Security Testing (SAST) means finding security bugs by reading source code
without running it. A SAST tool works like a compiler front-end that, instead of producing a
binary, produces a list of places where untrusted data can reach a dangerous operation, or
where the code uses an API in a way known to be insecure.

This guide walks through the stages in the order a scanner runs them. Each stage says what
it is, why it matters, and how `opensast` (the scanner in this repository) handles it, so you
can read the code alongside it.

```
 source files
     │
 1. discovery ───── which files, which language, what to skip
     │
 2. parsing ─────── text → tokens → AST (+ symbol / import resolution)
     │
 3. modelling ───── control flow, data flow, call graph
     │
 4. analysis ────── pattern rules  +  taint tracking (source → sink)
     │
 5. rules ───────── sources, sinks, sanitisers; CWE, severity, confidence
     │
 6. triage ──────── dedupe, suppress, baseline, rank, review false positives
     │
 7. reporting ───── text / JSON / SARIF → CI, PR comments, dashboards
```

---

## 1. Discovery and scoping

Before any analysis the tool decides **what to scan**:

- Walk the repository and map each file to a language by its extension.
- Skip what you do not own or that is not source: `node_modules`, `vendor`, virtual
  environments, build output, minified bundles, lock files. Scanning third-party code
  floods the report with findings nobody will fix; dependency risk is a job for SCA
  (software composition analysis) tools such as `pip-audit`, `npm audit` or Dependabot.
- Decide which non-code files still matter. Config, `.env`, YAML, Terraform and shell
  scripts often hold hard-coded credentials, so they get a secrets-only pass.

In OpenSAST this is `engine.discover()` with `DEFAULT_EXCLUDES`, and `--exclude GLOB` for
project-specific paths.

## 2. Parsing

Regular expressions over raw text cannot tell code from comments, strings, or a variable
named `eval_count`. So the first real step is parsing:

1. **Lexing** splits text into tokens (identifiers, literals, operators, comments).
2. **Parsing** builds an **Abstract Syntax Tree (AST)**: `cursor.execute("..." % uid)`
   becomes a `Call` node whose function is the attribute `execute` on `cursor`, with one
   argument that is a `BinOp(%)` of a string constant and the name `uid`.
3. **Name resolution** links names to what they refer to. After `import subprocess as sp`,
   a call to `sp.run` is really `subprocess.run`. Without this step every alias is a blind
   spot.

Production tools use a full parser per language (CodeQL extracts a database; Semgrep uses
tree-sitter). OpenSAST does this properly for Python using the standard `ast` module plus an
import-alias table (`collect_aliases`, `resolve`), and for Java, C#, PHP, JavaScript and TypeScript with tree-sitter;
all are lowered to one IL, so the same taint solver runs on each. For the other languages it uses a
**length-preserving lexer** (`analyzers/lexer.py`) that produces two views of the file with
identical offsets: one without comments, and one where string contents are also blanked
(except interpolations like `${x}` or `#{x}`). Rules then match against the right view, so
`"never call eval()"` inside a string is not reported. This sits between grep and a real
parser: much cheaper to write, but less precise.

## 3. Modelling the program: control flow and data flow

The AST shows the structure of the code but not the order it runs in or where values go.
Two models add that:

**Control flow graph (CFG).** Nodes are statements and edges are the possible next steps:
both arms of an `if`, the loop back-edge, the jump into an `except`. The analysis uses it
to know which facts hold at which point. For example, a variable reassigned to a constant
after the `if` is clean again.

**Data flow.** For every variable at every program point, data flow tracks which
definitions can reach it. It is computed by walking the CFG and *merging* facts where paths
join, repeating until nothing changes (a **fixpoint**). In security analysis the fact you
track is "is this value attacker-controlled?"

**Call graph and inter-procedural analysis.** Real bugs cross function and file boundaries:
the request is read in a view, passed to a helper, and the helper runs the query. The tool
needs to know which function a call goes to, and then it either:
- *inlines* or re-analyses the callee for each call (precise, but cost grows quickly), or
- computes a **function summary** once ("parameter 0 flows to the return value", "parameter
  1 reaches a SQL sink") and applies it at every call site (scales well; this is the
  standard approach).

OpenSAST's first Python engine (v1, `FunctionAnalysis`) is a small abstract interpreter. It walks
statements in order, analyses both branches of an `if` and merges them, walks loop bodies
twice to approximate the fixpoint, and keeps an environment `variable → Taint`. It builds
summaries for every project function (`PythonProject.summarise`), iterates them so that
helper → helper → sink chains are found, and resolves calls **through scope and imports**
(`resolve_callee`), not by bare function name. An early version matched callees by name
alone; on the Python standard library that produced dozens of false paths, because every
`open()` or `main()` looked like every other one. Getting call resolution right is one of
the hardest parts of a real SAST engine.

**The same analysis on a real CFG (engine v2).** Walking the syntax tree only approximates
control flow: a `return` inside an `if` still gets merged into the code after it, and a loop
is walked a fixed number of times. Engine v2, the default since 0.5, does it the textbook
way, in three steps you can read in the code:

1. *Lowering* (`opensast/ir/lower_python.py`). Each function becomes an **intermediate
   language**: nested expressions are split into single steps that store into temporaries
   (`run(a + b.c)` becomes `%1 = b.c`, `%2 = a + %1`, `%3 = call run(%2)`), grouped into
   **basic blocks** joined by an edge for every possible jump. `opensast il FILE.py` prints
   the result.
2. *Solving* (`python_taint_v2.py`). Every block has an in-state `variable → Taint`. A
   **worklist** takes a block, applies its instructions to the in-state (the **transfer
   function**), and **joins** the result into each successor: tainted if tainted on either
   path, sanitised only if sanitised on both. A successor whose state changed goes back on
   the worklist. When the worklist is empty, the states hold for every path.
3. *Reporting*. One last pass from the final states reports each sink hit once.

Unreachable code drops out of the graph, a loop simply iterates until its state stops
changing, and an `except` handler is joined from every point of its `try` body. Because the
IL is the same for any language, the Java frontend planned next can reuse the solver.

**The call graph (engine v2, `python_callgraph.py`).** To follow data across functions the
engine must know what each call runs. For `helper(x)` that is a lookup. For `obj.method(x)`
it depends on the class of `obj`, so v2 first infers, inside each function, which variables
hold an instance of a project class (`x = Foo()`, a parameter annotated `x: Foo`, `self`,
`self.db = Database()`), and looks the method up through the base classes. The result is a
graph of *function → functions it calls*. Summaries are then computed **bottom-up**: the
graph is split into **strongly connected components** (groups of functions that call each
other, found with Tarjan's algorithm), and each component is summarised after everything it
calls. Only a recursive component needs iterating.

A summary answers, per input: does it reach the return value, which sinks does it reach,
and which fields of `self` is it stored in? Inputs are the parameters and, for a method,
the fields of `self` it reads. That is what connects a constructor to a later method call:
`Repo(conn, table)` stores parameter `table` in field `table`; `all()` sends field `table`
to a SQL sink; so `Repo(conn, request.args["t"]).all()` is a finding, and `.count()`,
which never reads that field, is not. Tracking per field instead of tainting the whole
object is called **field sensitivity**.

**Constants and checks (engine v2).** The same worklist pass also tracks which variables
hold a known constant, and folds expressions over them (`7 * 42 - num` with `num = 86` is
208). When a block ends in a branch whose condition is a known constant, only the edge that
can be taken gets the block's state, so the other side is never analysed or reported. This
is **conditional constant propagation**, and it is how v2 sees that `if 7 * 42 - num > 200`
always takes its first branch.

Edges also carry what a check proves. For `if ".." in name: return`, the edge where the
condition is false gets a state in which `name` is sanitised for file paths. The `return`
matters: if both sides join again, the join (sanitised only if sanitised on every path)
undoes it, which is exactly right, because a check that does not stop the request protects
nothing. The same mechanism handles allow-lists (`x in ("a", "b")`), `x == "literal"`,
`x.isalnum()`, a host allow-list on `urlparse(u).netloc`, and a `startswith(base)` check on a
path that was `resolve()`d first. Without the `resolve()`, `base/../../etc/passwd` still
starts with `base`, so that check alone is not counted.

**Models.** None of this works without knowing what the libraries do: that `request.args`
is user input, that `cursor.execute` runs SQL, that `shlex.quote` makes a value safe for a
shell, that a string returned from a Flask view is HTML. Every SAST tool ships these as
data, not code (CodeQL's models-as-data, Semgrep's `pattern-sources` and `pattern-sinks`).
OpenSAST's are TOML packs in `opensast/packs/python/`, and a project can add its own with
`--models` ([MODELS.md](MODELS.md)). Most of the precision a tool has on a given codebase
comes from how well its models fit that codebase's frameworks.

**Containers.** A dictionary written with constant keys keeps one fact per key, so `d["a"]`
and `d["b"]` are tracked separately; a store under an unknown key, or an unknown mutation,
falls back to tainting the whole container. A list whose length is known (built from a
display and changed with `append`, `pop` and `insert`) is tracked per index.

## 4. Analysis techniques

### 4a. Pattern (syntactic) rules

Some bugs are visible without any data flow, because the API call is wrong whatever its
input is:

| Example | Why it is flagged |
|---|---|
| `hashlib.md5(...)`, `MessageDigest.getInstance("MD5")` | broken hash (CWE-328) |
| `DES.new(...)`, `Cipher.getInstance("AES/ECB/...")` | weak cipher/mode (CWE-327) |
| `requests.get(url, verify=False)`, `InsecureSkipVerify: true` | TLS checks off (CWE-295) |
| `yaml.load(x)` without `SafeLoader`, `new BinaryFormatter()` | code-executing deserialiser (CWE-502) |
| `app.run(debug=True)` | debug console exposed (CWE-489) |
| `gets(buf)`, `strcpy(dst, src)` | no bounds checking (CWE-120) |

These are cheap and precise when the rule matches on structure (AST node types, resolved
names, keyword arguments) rather than on text.

### 4b. Taint analysis (source → sink)

Most injection bugs follow one shape: **untrusted data reaches a dangerous operation without
being made safe first.** Taint analysis models exactly that:

- **Sources** are where attacker data enters: `request.args`, `req.query`, `$_GET`,
  `r.FormValue`, `@RequestParam` parameters, the parameters of a route handler, and
  optionally `sys.argv`, stdin and `input()`.
- **Sinks** are operations that are dangerous with attacker data: SQL execution (CWE-89),
  shell commands (CWE-78), `eval` (CWE-95), file paths (CWE-22), deserialisers (CWE-502),
  outbound URLs (SSRF, CWE-918), redirects (CWE-601), HTML output (XSS, CWE-79), template
  compilation (SSTI, CWE-1336).
- **Propagators** pass taint on: concatenation, f-strings, `.format()`, `os.path.join`,
  collection operations, and unknown function calls (handled conservatively).
- **Sanitisers** remove taint, ideally only for the sink category they protect.
  `shlex.quote` makes a value safe for a shell but not for SQL; `html.escape` makes it safe
  for HTML but not for a file path; `int()` makes it safe for everything.

The output is a **trace**, the path from source to sink, which is what a reviewer needs to
judge the finding:

```
db_helpers.py:7  CRITICAL SAST-SQLI-001 sql-injection (CWE-89)
  1. app.py:31   source: HTTP request data (request.args)
  2. app.py:32   assigned to 'query'
  3. app.py:34   assigned to 'query'
  4. app.py:35   passed as 'sql' to find_user()
  5. line 7      sink: .execute()
```

Two choices shape the results:

- **Sensitivity.** *Flow-sensitive* analysis respects statement order (reassigning a
  variable to a constant cleans it). *Path-sensitive* analysis also tracks which branch
  was taken (`if is_valid(x): sink(x)`). *Context-sensitive* analysis tells different call
  sites of the same function apart. Each one improves precision and costs time. OpenSAST is
  flow-sensitive and summary-based for Python, and partly path-sensitive: it skips branches
  whose condition is a constant and learns from common checks (below).
- **Threat model.** Deciding which inputs count as sources is a policy decision. For a web
  service, `sys.argv` is set by the operator, not an attacker, so treating it as a source
  floods a CLI-heavy codebase with "path traversal" reports for files the user asked to
  open. OpenSAST follows the CodeQL convention: remote sources are on by default, and local
  sources need `--local-sources` (they are always on for C/C++, where argv and stdin are
  the main attack surface).

### 4c. Secrets detection

Hard-coded credentials (CWE-798) are found two ways:
- **Provider signatures**: formats with a fixed prefix, such as AWS `AKIA…`, GitHub `ghp_…`,
  Stripe `sk_live_…`, Slack webhooks and PEM private-key headers. These are near-certain.
- **Keyword plus entropy**: an assignment whose *name* is a credential word (as a whole word:
  `DB_PASSWORD` and `dbPassword` count, `pwdmodule` and `tokenizer` do not) and whose value
  is a literal that is not a placeholder (`${VAR}`, `<your-key>`, `changeme`) and, for
  tokens, has high Shannon entropy.

Dedicated secret scanners such as TruffleHog and Gitleaks add three things on top of this.
OpenSAST implements all three (`opensast secrets`):

- **History, not just the working tree.** Deleting a committed key does not remove it: it
  stays in every clone and fork until history is rewritten. Scanners walk every commit
  (`git log -p --all`) and report the commit that introduced each secret. In practice the
  fix is always to **rotate** the credential; rewriting history is optional clean-up.
- **Keyword prefiltering.** With hundreds of detectors, running every regex on every line is
  slow. Each detector declares cheap keywords (`ghp_`, `akia`, `hooks.slack.com`), and its
  regex only runs on chunks that contain one. This is how a 5,600-commit history scans in
  seconds.
- **Verification.** A regex cannot tell a live key from a revoked one or a test fixture.
  Calling the provider's "who am I" endpoint can (GitHub `GET /user`, AWS STS
  `GetCallerIdentity`, Slack `auth.test`). Results are *verified*, *invalid* or *unknown*,
  and a verified secret goes to the top of the queue. Because this sends the secret to its
  provider, it should be opt-in.

Encoded secrets (base64 in Kubernetes manifests and CI variables, `\u` escapes in JSON) are
decoded before matching.

Reports must **mask the secret**. Otherwise the scanner leaks the credential into CI logs
and SARIF uploads.

### 4d. Other techniques you will meet

- **Type and constant propagation**, so the tool knows `x` is an `int` and safe.
- **Symbolic execution** and **SMT solving**, to prove a path is feasible or a bound holds
  (used by some C/C++ tools to find buffer overflows).
- **Semantic code queries**, as in CodeQL, where the code is a database and rules are
  queries over it.
- **Configuration and IaC analysis**, which overlaps with SAST (Dockerfiles, Terraform,
  Kubernetes manifests).

## 5. Rules: CWE, severity and confidence

Each rule carries:
- an **ID and name** (`SAST-SQLI-001 sql-injection`),
- a **CWE** for classification and reporting (CWE-89), and often an **OWASP Top 10** category,
- a default **severity**: how bad it is if real (critical, high, medium, low),
- a per-finding **confidence**: how likely it is to be real. A direct
  `request.args → execute` flow is high; a flow that passes through an unknown library call
  is medium; "this SQL is built with string formatting" with no proven source is a separate,
  lower-severity rule (`SAST-SQLI-002`),
- **remediation** text that says what the developer should do instead.

Keeping severity and confidence separate lets a team gate CI on "high severity and high
confidence" while still listing the rest for review. The full catalogue is in
`opensast/rules.py`, or run `opensast rules`.

### CWE and OWASP Top 10: two different maps

**CWE** (Common Weakness Enumeration) is a fine-grained catalogue of about 900 weakness
types: CWE-89 is SQL injection, CWE-643 is XPath injection, CWE-916 is a password hash with
too little work factor. A rule usually has one primary CWE and can have related ones. Path
traversal is CWE-22, and a user-controlled file name is CWE-73; one OpenSAST rule reports both.

**OWASP Top 10** is a short awareness list of risk *categories*. Each 2021 category is
defined as a set of CWEs: A03 Injection contains CWE-89, CWE-78, CWE-79 and about 30 more.
A finding's OWASP category is therefore derived from its CWE. Some weaknesses, such as
memory-safety bugs in C (CWE-787, CWE-416) and resource exhaustion (CWE-400), are in no
Top 10 category; OpenSAST reports them with a CWE only.

Vendors publish which CWEs they detect per language, for example Mend's SAST CWE list.
That list is a useful checklist, but "covers CWE-89" only says a rule exists. It says
nothing about how many real SQL injections the rule finds. OpenSAST keeps one sample per
language under `samples/cwe/` and a test that fails if any listed CWE stops being reported
there (`opensast cwe` shows the matrix). Treat that as a floor, not as a measure of recall.

Some OWASP categories cannot be checked well by reading application code alone:
- **A06 Vulnerable and Outdated Components** needs dependency analysis (SCA): parse the
  manifests and lock files and match versions against an advisory database such as OSV.
- **A08 Software and Data Integrity Failures** is mostly about the build: `curl | sh` in a
  Dockerfile, unpinned CI actions, `<script src>` without Subresource Integrity.
- **A05 Security Misconfiguration** lives in `web.config`, `application.properties`,
  Kubernetes manifests and `AndroidManifest.xml` as much as in code.

So a SAST tool that claims OWASP coverage usually also reads those files; OpenSAST's
`config_analyzer.py` and `deps.py` do this.

## 6. Triage and false positives

Every SAST tool reports things that are not real bugs. Precision decides whether developers
trust the tool or turn it off, so triage is part of the analysis, not an afterthought.

**Why false positives happen:**
| Cause | Example |
|---|---|
| Validation the tool cannot see | `if ext in ("jpg", "png"):` before the sink. DVWA's "impossible" upload level is flagged for this reason. |
| Over-approximate merging | a variable tainted on one branch is treated as tainted after the `if`. |
| Unknown library calls | `obj = db.get(user_id)` returns a database row, not the raw ID, but the tool cannot know that. |
| Wrong threat model | `sys.argv` in an admin CLI. |
| Name-based resolution | two unrelated functions called `run`. |

**False negatives** are the other side: missing sources (`$_SESSION`), flows through
frameworks the tool does not model, reflection and dynamic dispatch, and sanitisers that do
not fit the context (escaping a value and then putting it in an unquoted SQL number). A
tool that reports nothing has not proven the code safe.

**What triage looks like in practice:**
1. **De-duplicate.** One bug should be one finding. OpenSAST keeps the most confident finding
   per (rule, file, line) and drops the pattern finding when a taint finding explains the
   same line.
2. **Rank** by severity, then confidence, then reachability.
3. **Review the trace.** Is the source really attacker-controlled? Is there a guard the tool
   missed? Is the sink really reached?
4. **Record the decision** in a form the tool reads back:
   - inline suppression with a reason: `# nosec`, or for one rule only
     `// sast-ignore SAST-SQLI-002 -- n is an int`,
   - a **baseline**: snapshot today's findings (`--write-baseline`) so CI fails only on
     *new* issues. This is how teams adopt SAST on an existing codebase without stopping
     all work. Findings are matched by a **fingerprint** built from the rule, the file and
     the normalised source line, so moving code does not resurface old issues.
5. **Feed it back into the rules.** A sanitiser the team relies on should go into the rule
   pack once, not be suppressed a hundred times.

## 7. Reporting and CI integration

**Formats.**
- *Text* for developers at a terminal.
- *JSON* for scripts and dashboards.
- *SARIF 2.1.0*, the OASIS standard that GitHub code scanning, Azure DevOps, GitLab,
  SonarQube and the VS Code SARIF viewer all read. A good SARIF file carries rule metadata
  (CWE tags, `security-severity` for GitHub's severity column), `codeFlows` (the taint trace,
  shown step by step in the UI), `partialFingerprints` (so the platform tracks an alert
  across commits) and suppressions. OpenSAST's SARIF is validated against the official schema
  in the test suite.

**Where SAST runs:**
| Stage | Goal | Typical setting |
|---|---|---|
| IDE / pre-commit | fastest feedback | changed files only, high-confidence rules |
| Pull request | stop new issues | diff-aware or baseline, fail on high/critical, annotate the PR |
| Main branch / nightly | full picture | every rule, upload to the security dashboard |
| Release gate | policy | no unresolved critical findings older than N days |

**Rules of thumb for rollout:**
- Start in report-only mode, tune the rules, then turn on the gate.
- Gate on *new* findings (baseline or diff), never on the whole backlog.
- Use exit codes: OpenSAST exits `1` when a finding at or above `--fail-on` remains, `2` on
  errors, and `0` otherwise.
- Keep scan time low enough for PRs. Cache, scan incrementally, or move deep analysis to
  nightly jobs.
- Treat SAST as one layer. Pair it with SCA (vulnerable dependencies), secrets scanning
  across git history, DAST (testing the running app), and code review.

A ready-to-use GitHub Actions workflow is in `.github/workflows/sast.yml`. It runs the
scan, fails the build on high-severity findings, and uploads SARIF so findings appear as PR
annotations and in the repository's Security tab.

---

## How OpenSAST measures up (honest limits)

| Area | OpenSAST | Production tools (CodeQL, Semgrep Pro, Checkmarx, ...) |
|---|---|---|
| Python | IL and CFG, call graph with local types, bottom-up summaries, constant propagation | same idea, plus whole-program type inference and far more framework models |
| Java | tree-sitter parse to the same IL; declared and inferred types; models keyed by type and supertype; summaries through interfaces and overloads | the same, plus generics, lambdas, reflection and field flow between methods |
| C# | the Java engine with namespaces, properties, block scoping and ASP.NET entry points | Roslyn-exact types, LINQ and async flow |
| PHP | superglobals, functions and classes by name, PHP's checks, quoting context for escapers | HTML-context XSS, flows through `include`d files, framework routing |
| JavaScript / TypeScript | modules as types, project modules across files, TypeScript annotations, callbacks lowered in place, `<any>` sinks, NoSQL query objects | full type inference (TypeScript's checker), call graphs for callbacks passed between functions, HTML-context XSS |
| Other languages | regex rules over a string-aware lexer, flow through simple assignments, reset per function | full parsers, real data-flow graphs |
| Path sensitivity | Python and the tree-sitter languages: constant branches and common checks (`".." in x`, allow-lists, containment after `resolve()`); none elsewhere | partial |
| Framework models | Flask, Django, FastAPI, Express, Koa, the DOM, Angular, Spring, ASP.NET, Rails, gin/echo basics | thousands of modelled APIs |
| Aliasing, containers, fields | Python: per field, per constant key, per index of known-length lists; Java: per key and index for lists and maps, no fields across methods; elsewhere whole container | field- and element-sensitive |

It is meant to be readable and hackable, and to teach how these tools work. Treat its
results as leads to review, not a verdict.
