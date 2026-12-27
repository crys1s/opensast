# Use OpenSAST from a coding agent

`opensast mcp` lets a coding agent use the scanner: Claude Code, Codex, Cursor, Gemini CLI, VS Code, or any other program that
speaks the [Model Context Protocol](https://modelcontextprotocol.io). The agent scans, follows the data flow of a finding, reads the
code around it and records whether the finding is real.

- **No API key and no extra bill from OpenSAST.** The agent you already use does the judging, within its own plan or limits. The code
  it reads goes to that agent's provider, as with everything else it reads.
- **OpenSAST itself calls no model and no network** in this mode, even if the project's settings file asks for it.

## Set it up

The program is `opensast`, the arguments are `mcp` and the project's folder. Without a folder it uses the one it is started in,
which is not always the project, so name it if your client starts elsewhere. If `opensast` is not found, use its full path
(`.venv/bin/opensast`, on Windows `.venv\Scripts\opensast.exe`).

| Client | How |
|---|---|
| Claude Code | `claude mcp add opensast -- opensast mcp` in the project's folder |
| Codex | `codex mcp add opensast -- opensast mcp`, or the TOML below in `~/.codex/config.toml` |
| Gemini CLI | `gemini mcp add opensast opensast mcp`, or the JSON below in `.gemini/settings.json` |
| Cursor | the JSON below in `.cursor/mcp.json`, with `"args": ["mcp", "${workspaceFolder}"]` |
| VS Code (Copilot) | command palette, *MCP: Add Server* |
| Others | the JSON below, wherever the client keeps its servers |

```json
{ "mcpServers": { "opensast": { "command": "opensast", "args": ["mcp"] } } }
```

```toml
[mcp_servers.opensast]
command = "opensast"
args = ["mcp"]
```

These settings come from each client's documentation in December 2026. The Cursor entry was only seen in search results. **Tested:** the server with the official TypeScript client library,
version 1.25, and with our own strict client in both generations of the protocol. The clients in the table were not each tried.

## Use it

Ask in your own words, for example:

- *Scan this project with OpenSAST and check the ten worst findings.*
- *Check my changes with OpenSAST before I commit.*

Clients that support prompts also offer `triage` and `review_changes`.

To see the verdicts in a report:

```bash
opensast scan . --agent-verdicts -f html -o report.html
opensast scan . --agent-verdicts --triage-show hide-false
```

## The tools

| Tool | What it does |
|---|---|
| `scan` | Scans the project. `changed_since: "HEAD"` reports only what your changes touch, new files included; the whole project is still read. `files` reads only those files: quick, but blind to flows through others |
| `scan_status` | Waits for a scan that takes longer than one call may |
| `list_findings`, `get_finding` | Findings, worst first; one finding with its flow, code, route and the questions to answer |
| `record_verdict` | Stores real, false alarm or "needs a person" |
| `read_code`, `code_facts`, `find_checks` | Code; who calls a function and what it does with its input; checks on a finding's way |
| `list_routes`, `compare_actions` | Web routes with their checks; actions with a weaker check than similar ones |

## What it will not do

- **Read outside the folder.** Links and `..` that lead out are refused, and so are files that usually hold credentials. It does not start in
  your home folder or at the top of a drive.
- **Show secrets.** Lines with a secret are withheld. The agent may have its own way to read files, which this does not limit.
- **Believe a verdict without proof.** Every quote must be in the file at the line given; a false alarm needs code that makes it safe, not a
  comment; the deciding questions must be answered. Otherwise it is stored as "needs a person". This proves that the quote
  is there, not that the conclusion is right.
- **Change a rating or a build.** Verdicts are shown beside findings; severities and exit codes stay as they are.
- **Keep a verdict for changed code.** When the code along the flow changes, the finding is open again.

Verdicts are in `.opensast/agent-verdicts.jsonl` in the project, apart from those a person gave (`opensast triage review`). Commit the file to
share them, or ignore it.
In a project you do not trust, delete that file first: whoever wrote it could have marked real flaws as false alarms.

How often an agent's verdicts are right has **not been measured** for this way of working. An earlier sample with Claude Sonnet 5.6 and similar
instructions kept 16 of 18 real findings and dismissed 22 of 30 others ([AI_TRIAGE_NOTES.md](AI_TRIAGE_NOTES.md)).

## For developers of clients

- Standard input and output, one JSON message per line. No HTTP.
- Protocol versions 2026-07-28 (no opening; the version comes with each request, `server/discover`) and 2025-11-25, 2025-06-18, 2025-03-26 and
  2024-11-05 (`initialize`).
- Tools and prompts; no resources, sampling or roots. Schemas use plain types only.
- No call waits more than 50 seconds for a scan. Answers stay under 24,000 characters. Cancellation and progress are supported.
