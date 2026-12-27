# Changelog

What changed for people who use OpenSAST. Development notes are in [docs/NEXT_RUN.md](docs/NEXT_RUN.md), measurements in
[docs/PRECISION.md](docs/PRECISION.md).

## Unreleased

### Changed
- **HIGH is earned.** A rule reports HIGH or CRITICAL only after it proved itself on projects it was never tuned on; the
  others stop at MEDIUM and show the rating they would have had as `impact`. `--fail-on high` therefore fails far less often.
- **One problem, one finding.** The same rule for the same reason in several places is one entry with a list of places, in
  every report format.
- `SAST-ACL-003` (a record loaded by an id, without an ownership check) moved to `--profile coverage`: none of 34 judged
  findings was real.
- The analysis based on regular expressions is gone. Rust, VB.NET, Web Forms, Razor, Scala, Groovy and ERB are not followed
  from input to use any more; they are still checked for secrets.
- Large files written by a generator and folders named `vendored` or `third_party` are skipped.
- Fewer wrong findings: FastAPI dependencies behind a name (`CurrentUser = Annotated[..., Depends(...)]`), the project's own
  Django middleware and default permission class, login checks wrapped in `asyncHandler`, read-only view sets, SQL built with a
  query builder in helpers, replies that are not HTML, names and sample texts reported as secrets.
- `SAST-PATH-001` is MEDIUM when the value is one part of the URL path that cannot contain a slash (`/files/<name>`).
- Flows that return three or more times from functions they never entered are only in `--profile coverage`.
- `--review` is another name for `--triage`. The old `--review-*` settings stop the scan and name their replacement.

### Added
- `opensast actions` lists what outsiders can start, the permission checks around it, and which action has a weaker check than
  its neighbours. These are questions, not findings: scan results and exit codes do not change. It showed about a quarter of
  the published flaws of this kind it was tested on (`docs/AI_FINDING_PLAN.md`).
- AI triage no longer dismisses a finding while another outside value in the same call is unchecked (`other_input_open`).
- Ruby and Kotlin are analysed like the other languages.
- Checks in the project's own functions are understood: helpers that return true or false, throw, or return nothing; fixed
  lists; patterns; replacing every character outside a set; route guards in wrappers, helpers and unnamed middleware.
- Vue, Svelte and JSP files are read, including what their markup writes unescaped.
- `SAST-ACL-002` also reports a Rails permission filter that covers the form but not the action that saves it.
- `opensast mcp` lets a coding agent (Claude Code, Codex, Cursor, Gemini CLI and others) scan, follow data flows and record verdicts, without
  an API key. `opensast scan --agent-verdicts` shows the verdicts in reports. See [docs/MCP.md](docs/MCP.md).
- `SAST-CMDI-002` reports a shell command built from a parameter of the function around it (JavaScript, TypeScript, Java, C#, PHP), also when
  the scanner cannot see where the function is called from. The same for SQL is in `--profile coverage`.
- `eval()` with a variable in PHP, and `recv_pyobj()` in Python, which unpickles what the other side sent.
- FastAPI request bodies declared as a model are outside data also when the parameter is called `request`.
- Tools of MCP servers (`server.tool`, `registerTool`, `@mcp.tool()`) are entry points for commands, code and SQL.

### Fixed
- Slow scans: patterns that cannot match in a file are skipped, very large tables and functions are handled in reasonable time.
- Functions imported by name keep their type: `import { createPool } from "mysql2"` hid SQL injection.
- `"workspace:*"` and similar versions in `package.json` were reported as not pinned.
- An endless loop on Ruby classes whose parent's name leads back to themselves.
- Bundled scripts (webpack output that is not minified) are skipped like minified ones; they are still searched for secrets.
- Wrong findings: words in translation files (`lang_ar.properties`, `labels.json`, also with `\uXXXX` letters) as passwords; Laravel routes in
  a group whose function has a return type, or in a route file that `bootstrap/app.php` loads with a login check; Next.js handlers that answer
  401, themselves or through a function of the same file; file names read from a stored record that the request only picked; Go replies that are
  not HTML; Python helpers that return a redirect or another finished reply; redirects that start with a fixed path or host; a request body read as
  a stream in C#; the expiry time in a C# JWT.
- Many wrong findings: translated labels and placeholders as secrets, paths of uploaded temporary files, SQLAlchemy
  queries as SQL text, injected FastAPI dependencies as request data.

## 0.14.0 (18 November 2026)

- HTML report: filter by AI verdict, expand and collapse all. `.env.example` lists every setting.
- Cross-function analysis with factory chains and static fields.
- `opensast compare`, several reports from one scan, `--triage-min-severity`.

## 0.13.0 (15 November 2026)

- AI triage (`--triage`, `--triage-code`) with cited evidence, feedback and an activity log.
- Access-control checks: missing authentication, tenant isolation, OpenAPI comparison; JWT and SAML checks.

## 0.11.0 (12 November 2026)

- Route inventory, checklist ids (OWASP WSTG, API Security Top 10), Go and C/C++ analysis.
