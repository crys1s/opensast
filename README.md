# OpenSAST

OpenSAST reads your source code and reports security bugs: SQL injection, cross-site scripting, hard-coded
passwords, missing login checks and more. For each one it shows the line, the path the untrusted data took to get
there, and how to fix it.

It runs on your own machine. No account, no server, and your code stays where it is unless you turn on the AI features.

## Quick start

You need Python 3.9 or newer.

```bash
git clone https://github.com/crys1s/opensast.git
cd opensast
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install .

opensast scan path/to/your/project
```

For a report you can open in a browser and share:

```bash
opensast scan path/to/your/project -f html -o report.html
```

## What it checks

- **Code**, by following untrusted data across functions and files: Python, JavaScript, TypeScript, Java, Kotlin, C#,
  PHP, Go, Ruby, C and C++.
- **Access control:** lists your web app's routes and points out those without a login or role check.
- **Secrets:** passwords, tokens and private keys, also in the git history (`opensast secrets . --git`).
- **Dependencies** with known vulnerabilities, from a built-in list or the full OSV.dev database (`--osv`).
- **Configuration:** Dockerfiles, CI workflows, Kubernetes files and more.

The 141 rules are mapped to CWE and the OWASP Top 10 (2021 and 2025).

## Everyday commands

| I want to | Command |
|---|---|
| Skip folders | `opensast scan . -e "tests/**" -e "vendor/**"` |
| See the worst first | nothing: reports are sorted by severity, then by impact |
| Accept today's findings and see only new ones | `opensast scan . --write-baseline base.json`, later `opensast scan . --baseline base.json` |
| Silence one line | add the comment `sast-ignore RULE-ID` to that line |
| Feed a code-scanning view | `opensast scan . -f sarif -o opensast.sarif` |
| List the web routes and their guards | `opensast routes .` |
| See which action lacks a permission check its neighbours have | `opensast actions .` |
| Let a coding agent scan and judge the findings | `opensast mcp`, see [docs/MCP.md](docs/MCP.md) |
| See every option | `opensast scan --help` |

**Severity and impact:** a rule may report HIGH or CRITICAL only once it has been right often enough on code it had never
seen. So far that is one rule of 141, so most serious findings read `MEDIUM`, with `impact critical` or `impact high`
beside them. Read those first.

**In a pipeline:** the exit code is 0 when nothing HIGH or CRITICAL is found, 1 when something is, and 2 when the
scan could not run. With the default (`--fail-on high`) a build therefore fails only on a proven rule or a credential
confirmed live with `--verify`. **SQL injection or a leaked key alone does not fail it**; `--fail-on medium` does, with many false alarms.

**With AI (optional):** `--triage` has a Claude model check each finding against the code and say whether it is real.
It sends code to Amazon Bedrock or the Anthropic API and costs money; `--ai-dry-run` shows what would be sent and an
estimate, and sends nothing. [How to set it up](documentation.md#ai-triage-optional).

## How it compares

With two commercial products, from their public documentation in December 2026. This compares what they offer; we
have not run them against each other.

| | OpenSAST | Checkmarx One | Veracode Static Analysis |
|---|---|---|---|
| Price | free, AGPL-3.0 | by quote | commercial |
| Where it runs | your machine or pipeline | vendor's cloud, or self-hosted | vendor's cloud; the app is packaged and uploaded |
| What it reads | source code | source code | mostly compiled code, so source is not always needed |
| Languages | 10, listed above | [more](https://docs.checkmarx.com/en/34965-324495-sast-scanner---supported-languages-and-frameworks.html), such as Swift, Scala, Rust, Apex, COBOL | [more](https://docs.veracode.com/r/r_supported_table), such as Swift, Scala, Dart, Apex, COBOL |
| Dependencies | included | included in [most packages](https://checkmarx.com/pricing/) | separate licence |
| Secrets and configuration | included | included or an add-on, by package | not compared |
| AI | optional: judges findings, suggests fixes; you pay the model provider | add-ons for triage and fixes | [Veracode Fix](https://docs.veracode.com/r/About_Veracode_Fix) writes patches |
| Dashboards, user roles, vendor support | no | yes | yes |

**Pros of OpenSAST**
- Free, installs in minutes and works offline.
- Open: you can read why a rule fired, and add your own sources, sinks and sanitisers ([docs/MODELS.md](docs/MODELS.md)).
- Code, secrets, dependencies, configuration and routes in one command and one report.

**Cons of OpenSAST**
- **Many findings still need a human.** HIGH is reserved for rules that proved themselves, so it is rare: in our last test on 21
  projects it had never seen, 8 of the 9 were right. Most MEDIUM findings were not worth acting on
  ([docs/PRECISION.md](docs/PRECISION.md)).
- **It misses a lot.** Of 23 published flaws in well-known projects, a normal scan found 1
  ([docs/RECALL.md](docs/RECALL.md)). Do not use a clean report as proof. What comes next: [docs/ROADMAP.md](docs/ROADMAP.md).
- Fewer languages and frameworks. Rust, Scala, Swift, VB.NET and Razor are not analysed; Vue, Svelte and JSP pages only in part.
- No central dashboard, user management, compliance reports, support contract or editor plugin.
- A young project with one main developer.

**Choose OpenSAST** for a free check on your own machine, for learning, or as a second opinion. **Choose an enterprise
product** when you need many languages, central reporting for many teams, audit evidence or a vendor to call.

An empty report means "nothing found", not "secure".

## More

- [documentation.md](documentation.md): everything, in full: options, settings, engines, accuracy, limits
- [Troubleshooting](documentation.md#troubleshooting), [CI/CD](documentation.md#cicd-integration), [Docker](documentation.md#docker)
- [docs/SAST_GUIDE.md](docs/SAST_GUIDE.md): how this kind of scanner works, for beginners
- [docs/LOCAL_RUN.md](docs/LOCAL_RUN.md): Windows setup and benchmarks

## Licence

AGPL-3.0 or later ([LICENSE](LICENSE)). Third-party material is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
