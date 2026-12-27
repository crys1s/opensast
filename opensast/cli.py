"""Command-line interface.

    opensast scan PATH        SAST rules + secrets on a file or directory
    opensast secrets TARGET   secrets only: a directory, or with --git a repository's full history
    opensast rules            list SAST rules (with CWE and OWASP category)
    opensast detectors        list secret detectors
    opensast owasp            OWASP Top 10 (2021) categories and the rules in each
    opensast cwe              CWE coverage per language against the Mend SAST CWE list
    opensast il FILE.py       print the intermediate language and control-flow graph of a Python file
    opensast packs            list the model packs (sources, sinks, sanitisers) the Python engine loads
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__, activity, progress, rules
from .engine import ScanOptions, compare_engines, parse_engines, scan, scan_git_history
from .models import Confidence, Severity
from .reporters import RENDERERS
from .secrets import VERIFICATION_STATES, detectors as secret_detectors

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _common(s: argparse.ArgumentParser, fail_default: str = "high", confidence_default: str = "low"):
    out = s.add_argument_group("report")
    out.add_argument("-f", "--format", choices=sorted(RENDERERS), action="append",
                     help="text (terminal, the default), html (a page to open or share), markdown (pull requests, "
                          "wikis), json, or sarif (GitHub code scanning, IDEs). Repeat with -o for several reports "
                          "from one scan: -f json -o r.json -f html -o r.html")
    out.add_argument("-o", "--output", action="append",
                     help="write the report to this file instead of stdout; repeatable, the n-th -o takes the n-th "
                          "-f, and an -o without its own -f takes the format from its extension (.json, .html, "
                          ".md, .sarif; otherwise text)")
    out.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    out.add_argument("--show-suppressed", action="store_true", help="include findings suppressed inline")
    flt = s.add_argument_group("which findings to report")
    flt.add_argument("--min-severity", default="low", type=str.upper, choices=[x.name for x in Severity],
                     help="hide findings below this severity (default: low)")
    flt.add_argument("--min-confidence", default=confidence_default, type=str.upper,
                     choices=[x.name for x in Confidence],
                     help=f"hide findings below this confidence (default: {confidence_default})")
    flt.add_argument("--owasp", metavar="CODES", help="only report these OWASP Top 10 categories: A01,A03 (2021) "
                     "or 2025:A01,2025:A10 (2025)")
    flt.add_argument("--cwe", metavar="IDS", help="only report findings mapped to these CWEs, e.g. 79,89,CWE-22")
    flt.add_argument("--checklist", metavar="IDS", help="only report findings for these pentest checklist items: wstg, "
                     "api2023, WSTG-ATHZ-04, API1 (see opensast checklist)")
    fs = s.add_argument_group("which files to scan")
    fs.add_argument("-e", "--exclude", action="append", default=[], metavar="GLOB",
                    help="exclude files or directories matching GLOB (repeatable)")
    fs.add_argument("--no-default-excludes", action="store_true", help="also scan node_modules, venv, build, ...")
    fs.add_argument("--include-minified", action="store_true",
                    help="analyse minified or bundled JavaScript too (skipped by default; still checked for secrets)")
    fs.add_argument("--no-routes", action="store_true",
                    help="skip the route inventory and its access-control checks (SAST-ACL-*, SAST-RATE-001)")
    ci = s.add_argument_group("CI and baselines")
    ci.add_argument("--fail-on", default=fail_default, type=str.upper, choices=[x.name for x in Severity] + ["NEVER"],
                    help=f"exit with code 1 if a finding at or above this severity remains (default: {fail_default})")
    ci.add_argument("--baseline", help="JSON report from an earlier scan; its findings are not reported again")
    ci.add_argument("--write-baseline", metavar="FILE", help="write the current findings as a baseline and exit 0")
    lg = s.add_argument_group("progress and logging (on stderr; the report is unchanged)")
    lg.add_argument("--progress", choices=list(progress.MODES), default="auto",
                    help="bar: one live status line (phase, done/total, time left, current file); log: timestamped "
                         "lines every few seconds, for CI; off: nothing; auto (default): bar when stderr is a "
                         "terminal, otherwise off")
    lg.add_argument("--log-file", metavar="FILE",
                    help="append a timestamped log of the scan to FILE: phases and their times, progress every "
                         "10 s, slow files, every skipped or failed file")
    lg.add_argument("--activity-log", metavar="FILE",
                    help="append an audit log of the scan and the AI agent to FILE as JSON Lines: phases, file "
                         "errors, every model call (tokens, cost, time), every tool the agent ran (input, output "
                         "size), and each verdict with its downgrade, escalation and evidence lines. No code, "
                         "prompts or tool outputs are written")
    s._report_group = out
    s.add_argument("--config", metavar="FILE",
                   help="settings file (default: .opensast.toml in the current directory, if there is one); "
                        "command-line options override it")


def _secret_options(s: argparse.ArgumentParser, flag: str = "--verify"):
    g = s.add_argument_group("secret detection")
    g.add_argument(flag, dest="verify", action="store_true",
                   help="check found credentials against the provider's API (sends each secret to its own "
                        "provider; off by default)")
    g.add_argument("--results", default=None, metavar="STATES",
                   help="comma list of verification states to report: " + ", ".join(VERIFICATION_STATES))
    g.add_argument("--only-verified", action="store_true", help="shorthand for --verify --results verified")
    g.add_argument("--include-detectors", default="", metavar="NAMES", help="comma list of detectors to run")
    g.add_argument("--exclude-detectors", default="", metavar="NAMES", help="comma list of detectors to skip")
    g.add_argument("--detectors-config", metavar="FILE", help="JSON file with custom detectors")


SCAN_EXAMPLES = """\
examples:
  opensast scan .                                  scan the current directory, text report
  opensast scan src -f sarif -o opensast.sarif     SARIF for GitHub code scanning or an IDE
  opensast scan . -f html -o report.html           a report to open in a browser or attach to a ticket
  opensast scan . -f json -o r.json -f html -o r.html   both reports from one scan
  opensast scan . -f markdown -o report.md         a report for a pull-request comment or a wiki
  opensast scan . --min-severity high --fail-on critical
  opensast scan . --owasp A03 --cwe 89,79          only injection, SQLi and XSS findings
  opensast scan . -e "tests/**" -e "vendor/**"     skip paths
  opensast scan . --local-sources                  CLI tools and jobs: argv, stdin, files are untrusted
  opensast scan . --engine python=v1 --compare     what the old Python engine reports differently
  opensast scan . --models my-packs/               add your framework's or project's sources and sinks
  opensast scan . --baseline old.json              only findings that are new since old.json
  opensast scan . --triage                         an LLM agent (Amazon Bedrock) checks each finding
  opensast scan . --triage --review-hunt --ai-provider anthropic --ai-dry-run

settings file: put options you always use in .opensast.toml (or pass --config FILE); the
command line overrides it. Keys are the long option names:

  [scan]
  exclude = ["tests/**", "vendor/**"]
  min-severity = "medium"
  engine = ["python=v2"]
  local-sources = false
  models = ["opensast-packs/"]

see also: opensast engines, opensast rules, opensast packs, opensast owasp, opensast cwe, opensast checklist,
opensast routes
"""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="opensast", description="Static application security testing scanner.")
    p.add_argument("--version", action="version", version=f"opensast {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a file or directory with SAST rules and secret detectors",
                       description="Scan a file or directory: taint tracking, pattern rules, config and "
                                   "dependency checks, and secret detection.",
                       epilog=SCAN_EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    _common(s)
    an = s.add_argument_group("analysis: engines, threat model, models")
    an.add_argument("--engine", action="append", default=[], metavar="LANG=ENGINE",
                    help="pick the engine for a language (repeatable, or comma-separated): python=v2 (default) "
                         "or python=v1 (the 0.4 engine, kept for one release); every other language has "
                         "one engine. `opensast engines` lists them")
    an.add_argument("--compare", action="store_true",
                    help="with --engine: scan with the default and the selected engine and print only the "
                         "findings that differ; exits 1 if there are any")
    an.add_argument("--local-sources", action="store_true",
                    help="threat model: also treat command-line arguments, stdin, files, the environment and "
                         "command output as untrusted (always on for C/C++)")
    an.add_argument("--profile", choices=("default", "coverage"), default="default",
                    help="coverage: also report what a broader pass finds (local and CodeQL sources, coverage "
                         "packs and rules) at low confidence, tagged tier=coverage; meant to be used with --triage")
    an.add_argument("--models", action="append", default=[], metavar="PATH",
                    help="extra model pack (sources, sinks, sanitisers): a .toml file or a folder (repeatable); "
                         "packs of every language can be mixed; see docs/MODELS.md and `opensast packs`")
    an.add_argument("--no-builtin-models", action="store_true",
                    help="load only the packs given with --models (to test a pack on its own)")
    an.add_argument("--no-codeql-models", action="store_true",
                    help="leave out the packs generated from GitHub CodeQL's models (opensast/packs/codeql)")
    an.add_argument("--codeql-sources", action="store_true",
                    help="also load the CodeQL packs' sources (off by default: a source affects every sink)")
    ru = s.add_argument_group("rules and checks")
    ru.add_argument("--rule", action="append", default=[], metavar="ID", help="only run these rules (see `opensast rules`)")
    ru.add_argument("--disable", action="append", default=[], metavar="ID", help="disable a rule (repeatable)")
    ru.add_argument("--no-secrets", action="store_true", help="skip hard-coded secret detection")
    ru.add_argument("--osv", action="store_true",
                    help="also look up every pinned dependency in the OSV.dev vulnerability database (sends "
                         "package names and versions to api.osv.dev)")
    ai = s.add_argument_group(
        "AI helper (optional; sends small code snippets to a model)",
        "Explains findings and suggests fixes (--ai-explain) and summarises the report (--ai-summary) with a "
        "model on Amazon Bedrock or the Anthropic API. Each explanation sends the finding and about 17 lines "
        "around it; the summary sends the findings list, no code. Secrets are never sent.")
    ai.add_argument("--ai-explain", action="store_true", help="explain each finding and suggest a fix")
    ai.add_argument("--ai-summary", action="store_true", help="write a short summary at the top of the report")
    ai.add_argument("--ai-provider", choices=["bedrock", "anthropic"], default="bedrock",
                    help="bedrock (default: your AWS credentials, needs boto3) or anthropic (ANTHROPIC_API_KEY)")
    ai.add_argument("--ai-model", metavar="ID",
                    help="model or inference profile id (default: us.anthropic.claude-sonnet-5-5 on Bedrock)")
    ai.add_argument("--ai-region", metavar="REGION", help="AWS Region for Bedrock (default: your AWS config)")
    ai.add_argument("--ai-aws-profile", metavar="NAME", help="AWS profile for Bedrock")
    ai.add_argument("--ai-max-findings", type=int, default=15, metavar="N",
                    help="explain at most N findings, most severe first (default 15)")
    ai.add_argument("--ai-min-severity", choices=[x.name for x in Severity], default="LOW",
                    help="only explain findings of at least this severity (default LOW)")
    ai.add_argument("--ai-context-lines", type=int, default=8, metavar="N",
                    help="lines of code sent on each side of a finding (default 8)")
    ai.add_argument("--ai-max-tokens", type=int, default=400_000, metavar="N",
                    help="stop after N tokens in and out in total (default 400,000)")
    ai.add_argument("--ai-cache", metavar="FILE", help="reuse answers kept in FILE while the code is unchanged")
    ai.add_argument("--ai-dry-run", action="store_true",
                    help="print exactly what would be sent, without calling a model")
    rv = s.add_argument_group(
        "AI hunt (optional; sends the files the agent reads to a model)",
        "--review-hunt: an agent reads the files with the most findings and reports what the scanner missed, as "
        "unverified SAST-AI-001 findings. It uses the settings, model and budget of --triage.")
    rv.add_argument("--review", action="store_true", help="the same as --triage")
    rv.add_argument("--review-hunt", action="store_true",
                    help="after --triage, let the agent look for vulnerabilities the scanner missed; implies --triage")
    rv.add_argument("--review-hunt-files", type=int, default=8, metavar="N",
                    help="with --review-hunt: how many files the agent reads (default 8)")
    for flag in RETIRED_FLAGS:                       # still parsed, to say what replaced them
        if flag in ("--review-dry-run", "--review-gate"):
            rv.add_argument(flag, action="store_true", help=argparse.SUPPRESS)
        else:
            rv.add_argument(flag, help=argparse.SUPPRESS)
    tr = s.add_argument_group(
        "AI triage (optional, off by default; sends traces and the code the agent reads to a model)",
        "--triage: a bounded agent checks each finding and adds a verdict (true positive, false positive, needs "
        "human) with cited evidence and a fix. --triage-code: looks where the engine was silent and proposes "
        "model-pack entries, which count only once the engine confirms them with a trace and a human approves "
        "them (opensast packs approve). Annotations only: findings, severities and the exit code never change. "
        "Uses --ai-provider, --ai-region, --ai-aws-profile and --ai-dry-run; settings in [triage] of .opensast.toml.")
    tr.add_argument("--triage", action="store_true", help="triage the engine's findings with an LLM agent")
    tr.add_argument("--triage-code", action="store_true",
                    help="also look for what the engine missed (unmodelled calls, libraries, quiet routes, auth logic)")
    tr.add_argument("--triage-model", "--triage-model-fast", dest="triage_model_fast", metavar="ID",
                    help="the model (default us.anthropic.claude-sonnet-5-5; claude-sonnet-5-5 with anthropic). With "
                         "--triage-escalate: the first pass's model (default Claude Haiku 5.5)")
    tr.add_argument("--triage-model-strong", metavar="ID",
                    help="with --triage-escalate: the model that takes over (default Claude Sonnet 5.5)")
    tr.add_argument("--triage-escalate", metavar="WHEN",
                    help="two passes: a cheap model answers first and the strong model takes over when it is unsure, on "
                         "high severity (high), or always; a comma list (default never: one pass)")
    tr.add_argument("--triage-min-confidence", type=float, metavar="X",
                    help="verdicts below this confidence become needs human (default 0.7)")
    tr.add_argument("--triage-max-tool-calls", type=int, metavar="N", help="tool calls per finding (default 5)")
    tr.add_argument("--triage-max-findings", type=int, metavar="N",
                    help="finding groups triaged, most severe first (default 200)")
    tr.add_argument("--triage-min-severity", choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="only send findings at or above this severity to the model (default MEDIUM: "
                         "critical, high and medium; INFO sends all); the rest stay in the report without a verdict")
    tr.add_argument("--triage-budget-usd", type=float, metavar="USD",
                    help="stop calling models at this metered cost (default 10)")
    tr.add_argument("--triage-cache", metavar="FILE",
                    help="verdict cache (default .opensast/triage-cache.sqlite in the scanned folder; '' turns it off)")
    tr.add_argument("--agent-verdicts", action="store_true", help="show what a connected coding agent decided (opensast mcp), where the "
                                                                  "code is still the same; no model is called")
    tr.add_argument("--triage-only", metavar="REPORT.json", help="triage an existing JSON report without rescanning")
    tr.add_argument("--save-facts", action="store_true",
                    help="with -f json -o REPORT.json, also write the engine's facts (call graph, summaries, "
                         "sanitised flows) to REPORT.json.facts.json for a later --triage-only")
    tr.add_argument("--triage-show", choices=["all", "true", "needs-human", "hide-false"],
                    help="which triaged findings the report shows (display only: --fail-on still counts every finding)")
    tr.add_argument("--triage-diff", metavar="BASE_REF",
                    help="code triage only on files changed since this git ref (PR mode); implies --triage-code")
    s._report_group.add_argument("--no-trace", action="store_true", help="do not print data-flow traces in text output")
    _secret_options(s, "--verify-secrets")

    p._subs = {"scan": s}
    g = sub.add_parser("secrets", help="find secrets in a directory or in a git repository's history")
    p._subs["secrets"] = g
    g.add_argument("target", nargs="?", default=".", help="directory, git repository path, or git URL")
    g.add_argument("--git", action="store_true",
                   help="scan every commit on every branch (finds secrets that were later deleted)")
    g.add_argument("--branch", help="with --git: only this branch/ref")
    g.add_argument("--since-commit", metavar="SHA", help="with --git: only commits after SHA")
    g.add_argument("--max-depth", type=int, metavar="N", help="with --git: at most N commits")
    # secrets mode favours signal: placeholder-looking values and samples in docs/tests are hidden
    _common(g, fail_default="high", confidence_default="medium")
    _secret_options(g)

    sub.add_parser("engines", help="which engine analyses each language, the default, and how to switch")
    r = sub.add_parser("rules", help="list SAST rules")
    r.add_argument("--owasp", metavar="CODES", help="only rules in these OWASP categories")
    r.add_argument("--cwe", metavar="IDS", help="only rules mapped to these CWEs")
    r.add_argument("--checklist", metavar="IDS", help="only rules for these checklist items (wstg, api2023, WSTG-ATHZ-04)")
    sub.add_parser("detectors", help="list secret detectors")
    o = sub.add_parser("owasp", help="OWASP Top 10 coverage (2021, or --year 2025)")
    o.add_argument("-f", "--format", choices=["text", "json"], default="text")
    o.add_argument("--year", type=int, choices=[2021, 2025], default=2021)
    i = sub.add_parser("il", help="print the IL and control-flow graph of a Python file (what the Python engine analyses)")
    i.add_argument("file")
    i.add_argument("--function", metavar="NAME", help="only this function (use Class.method for methods)")
    pk = sub.add_parser("packs", help="list the model packs an engine loads, and review AI-proposed entries",
                        description="opensast packs [list]: the packs an engine loads. opensast packs proposals: the "
                                    "entries AI code triage proposed (.opensast/packs/proposed.toml). opensast packs "
                                    "approve ID: move one into .opensast/packs/local.toml, which every scan loads. "
                                    "opensast packs reject ID: mark it rejected.")
    pk.add_argument("action", nargs="?", choices=["list", "proposals", "approve", "reject"], default="list")
    pk.add_argument("entry", nargs="?", metavar="ID", help="with approve or reject: the proposal id")
    pk.add_argument("--root", default=".", metavar="DIR", help="the project folder holding .opensast/ (default: .)")
    pk.add_argument("--yes", action="store_true",
                    help="with approve: confirm a sanitiser after reading the findings it would hide")
    pk.add_argument("--models", action="append", default=[], metavar="PATH", help="also load these packs")
    pk.add_argument("--language", choices=["python", "java", "csharp", "php", "javascript", "go", "c"], default="python",
                    help="which engine's packs (java, csharp, php: the tree-sitter engines)")
    pk.add_argument("-v", "--verbose", action="store_true", help="list every source, sink and sanitiser")
    tg = sub.add_parser("triage", help="AI triage statistics and human feedback on its verdicts",
                        description="opensast triage stats REPORT.json [--activity LOG]: what triage did (verdicts, "
                                    "downgrades, escalations, reversals, tools, cost) and, where humans gave "
                                    "feedback, how often the AI agreed. opensast triage review REPORT.json "
                                    "FINDING_ID true_positive|false_positive: record a human's decision in "
                                    ".opensast/triage-feedback.jsonl.")
    tg.add_argument("action", choices=["stats", "review"])
    tg.add_argument("report", help="a JSON report written with --triage")
    tg.add_argument("finding", nargs="?", metavar="FINDING_ID", help="with review: the triage finding id (f-xxxxxx)")
    tg.add_argument("disposition", nargs="?", choices=["true_positive", "false_positive"],
                    help="with review: what the human decided")
    tg.add_argument("--note", default="", help="with review: why")
    tg.add_argument("--reviewer", default="", help="with review: who decided")
    tg.add_argument("--activity", metavar="LOG", help="with stats: an --activity-log file, for calls, tokens, time")
    tg.add_argument("--root", default=".", metavar="DIR", help="the project folder holding .opensast/ (default: .)")
    tg.add_argument("-f", "--format", choices=["text", "json"], default="text")
    ck = sub.add_parser("checklist", help="which rules cover each OWASP WSTG test and API Top 10 2023 risk")
    ck.add_argument("--family", choices=["all", "wstg", "api2023"], default="all")
    ck.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    ck.add_argument("--all", action="store_true", help="also list items no rule covers")
    rt = sub.add_parser("routes", help="list the HTTP routes of an application with the guards that protect them",
                        description="Route inventory: method, path, handler and the authentication or authorisation "
                                    "guards that apply, for Flask, FastAPI, Django/DRF, Express, NestJS, Next.js, Spring, "
                                    "JAX-RS, servlets, ASP.NET Core, Laravel, Symfony, Slim, Rails and Go routers.")
    rt.add_argument("path", nargs="?", default=".")
    rt.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text")
    rt.add_argument("-o", "--output", help="write to this file instead of stdout")
    rt.add_argument("--unguarded", action="store_true", help="only routes with no guard and not marked public")
    rt.add_argument("-e", "--exclude", action="append", default=[], metavar="GLOB", help="exclude files matching GLOB")
    rt.add_argument("--openapi", metavar="SPEC", help="compare with an OpenAPI 3 / Swagger 2 file (JSON or YAML): list "
                                                      "routes the spec does not document and operations no route serves")
    mc = sub.add_parser("mcp", help="let a coding agent use the scanner: a Model Context Protocol server",
                        description="A Model Context Protocol server on standard input and output, started by the agent's program "
                                    "(Claude Code, Codex, Cursor, Gemini CLI, VS Code and others; see docs/MCP.md). The agent can scan "
                                    "the folder, follow data flows and record verdicts. Calls no model and no network.")
    mc.add_argument("path", nargs="?", default=".", help="the project; the agent sees nothing outside it (default: the current folder)")
    ac = sub.add_parser("actions", help="list what outsiders can start, the permission checks around it, and what differs",
                        description="Everything someone outside can start (web routes, methods a framework calls, public methods "
                                    "of classes that check permissions), with the checks found around each, grouped with its "
                                    "neighbours. Shows actions with a weaker check than their neighbours: questions for a "
                                    "person, not findings. Uses no AI.")
    ac.add_argument("path", nargs="?", default=".")
    ac.add_argument("-f", "--format", choices=["text", "markdown", "json"], default="text")
    ac.add_argument("-o", "--output", help="write to this file instead of stdout")
    ac.add_argument("--all", action="store_true", help="every group and action, not only what differs")
    ac.add_argument("--max", type=int, default=30, metavar="N", help="show the N strongest differences (default: 30, 0 = all)")
    ac.add_argument("-e", "--exclude", action="append", default=[], metavar="GLOB", help="exclude files matching GLOB")
    cp = sub.add_parser("compare", help="compare a JSON or HTML report with Semgrep's: what OpenSAST missed, and "
                                        "confirmed true positives Semgrep missed",
                        description="opensast compare REPORT --semgrep SEMGREP.json: lists the Semgrep findings "
                                    "OpenSAST did not report, and the OpenSAST findings that AI triage (or a human, "
                                    "with opensast triage review) confirmed as true positives and Semgrep did not "
                                    "report. Reads semgrep --json or --sarif output. Findings match on file, nearby "
                                    "line and a compatible CWE. It also writes the HTML report with a section of the "
                                    "Semgrep findings OpenSAST missed (--html-out) and the delta as Markdown "
                                    "(--delta-md).")
    cp.add_argument("report", help="an OpenSAST report: opensast scan -f json or -f html (with --triage for verdicts)")
    cp.add_argument("--semgrep", required=True, metavar="FILE", help="Semgrep output: semgrep scan --json or --sarif")
    cp.add_argument("--tolerance", type=int, default=2, metavar="N",
                    help="lines apart two findings may be and still match (default 2)")
    cp.add_argument("--any-cwe", action="store_true", help="match on location alone, ignoring CWEs")
    cp.add_argument("--semgrep-min-severity", choices=["INFO", "WARNING", "ERROR"], default="INFO",
                    help="leave out Semgrep findings below this severity (default: keep all)")
    cp.add_argument("--root", metavar="DIR", help="the project folder holding .opensast/triage-feedback.jsonl "
                                                  "(default: the report's scanned folder)")
    cp.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    cp.add_argument("-o", "--output", help="write to this file instead of stdout")
    cp.add_argument("--html-out", metavar="FILE.html",
                    help="where to write the HTML report with the Semgrep section (default: REPORT.semgrep.html "
                         "beside the report; an HTML report's own path updates it in place)")
    cp.add_argument("--delta-md", "--improvements", dest="delta_md", metavar="FILE.md",
                    help="where to write the delta as Markdown for engine work; with --triage-gaps or "
                         "--triage-delta, the agent's work list (default: delta.md beside the report)")
    cp.add_argument("--no-files", action="store_true", help="only print the comparison; write no HTML or Markdown")
    cp.add_argument("--limit", type=int, default=50, metavar="N",
                    help="with text: show at most N rows per list (default 50; 0 for all)")
    gp = cp.add_argument_group(
        "AI gap triage (optional; sends the code around each Semgrep-only finding and what the agent reads)",
        "--triage-gaps: the triage agent checks each Semgrep-only finding against the code. True positives say why "
        "OpenSAST missed them; a missed sink the engine can identify is proposed as a pack entry and confirmed only "
        "by an engine re-run with a full trace. The result is a Markdown work list (--delta-md). Uses the "
        "[triage] settings of .opensast.toml.")
    gp.add_argument("--triage-gaps", action="store_true", help="review the Semgrep-only findings with the AI agent")
    gp.add_argument("--triage-delta", action="store_true",
                    help="triage both sides of the delta: --triage-gaps for the Semgrep-only findings, and AI "
                         "triage of the OpenSAST-only findings that have no verdict yet, so the confirmed true "
                         "positives Semgrep missed are known. One --triage-budget-usd covers both")
    gp.add_argument("--gap-min-severity", choices=["INFO", "WARNING", "ERROR"],
                    help="only review Semgrep-only findings at or above this Semgrep severity (default ERROR; "
                         "INFO reviews all)")
    gp.add_argument("--triage-min-severity", choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="with --triage-delta: only triage OpenSAST-only findings at or above this severity "
                         "(default MEDIUM)")
    gp.add_argument("--gap-max", type=int, default=50, metavar="N",
                    help="review at most N Semgrep-only findings, most severe first (default 50)")
    gp.add_argument("--config", metavar="FILE", help="settings file (default: ./.opensast.toml)")
    gp.add_argument("--ai-provider", choices=["bedrock", "anthropic"], default=None)
    gp.add_argument("--ai-region", metavar="REGION")
    gp.add_argument("--ai-aws-profile", metavar="NAME")
    gp.add_argument("--ai-dry-run", action="store_true", help="print what would be sent, without calling a model")
    gp.add_argument("--triage-model", "--triage-model-fast", dest="triage_model_fast", metavar="ID")
    gp.add_argument("--triage-model-strong", metavar="ID")
    gp.add_argument("--triage-escalate", metavar="WHEN", help="two passes: unsure, high, always (default never: one pass)")
    gp.add_argument("--triage-min-confidence", type=float, metavar="X")
    gp.add_argument("--triage-max-tool-calls", type=int, metavar="N")
    gp.add_argument("--triage-budget-usd", type=float, metavar="USD", help="stop at this metered cost (default 10)")
    gp.add_argument("--triage-cache", metavar="FILE")
    gp.add_argument("--activity-log", metavar="FILE", help="append an audit log of the agent (JSON Lines)")
    c = sub.add_parser("cwe", help="CWE coverage per language against the Mend SAST CWE list")
    c.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    c.add_argument("--language", help="show one language's covered and missing CWEs")
    return p


def _compare_semgrep(args) -> int:
    from . import compare as cmp
    from .triage import feedback as fb
    html_in = cmp.is_html(args.report)
    try:
        report = cmp.load_opensast(args.report)
        root = report.get("target") or ""
        base = root if os.path.isdir(root) else os.path.dirname(root)
        semgrep = cmp.load_semgrep(args.semgrep, base)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if report.get("from_markup"):
        print("note: this HTML report predates the embedded data, so its findings were read from the page: "
              "matching uses each finding's line alone, without its data flow", file=sys.stderr)
    feedback = fb.load_feedback(args.root or base or ".")

    def delta() -> dict:
        return cmp.compare(report, semgrep, tolerance=max(0, args.tolerance), any_cwe=args.any_cwe,
                           feedback=feedback, min_semgrep=args.semgrep_min_severity)

    d = delta()
    if args.triage_gaps or args.triage_delta:
        code, dry, d = _triage_delta(args, report, d, base, delta)
        if code != EXIT_OK or dry:
            return code
    if not args.no_files:
        try:
            _compare_files(args, report, d, html_in)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if args.format == "json":
        text = json.dumps(d, indent=2) + "\n"
    elif args.format == "markdown":
        text = cmp.render_markdown(d)
    else:
        text = cmp.render_text(d, max(0, args.limit))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _compare_files(args, report: dict, d: dict, html_in: bool) -> None:
    """compare: delta.md, and the HTML report with the Semgrep section."""
    from . import compare as cmp
    from .reporters import html as html_report
    from .triage import gaps
    here = os.path.dirname(os.path.abspath(args.report))
    md_path = args.delta_md or os.path.join(here, "delta.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(gaps.render_markdown(d["gap_triage"], d) if d.get("gap_triage") else cmp.render_markdown(d))
    print(f"wrote {md_path}", file=sys.stderr)
    html_path = args.html_out or os.path.splitext(os.path.abspath(args.report))[0] + ".semgrep.html"
    rel_md = os.path.relpath(md_path, os.path.dirname(os.path.abspath(html_path)))
    if report.get("from_markup"):
        # an older page without its data: keep it and add the comparison as a section
        with open(args.report, encoding="utf-8") as fh:
            page = cmp.add_to_html(fh.read(), cmp.render_html_section(d, os.path.basename(args.semgrep), rel_md))
    else:
        # the page from the report's data, with the Semgrep tabs; re-running it replaces them
        page = html_report.render(cmp.result_from_report(report), compare=d,
                                  semgrep_name=os.path.basename(args.semgrep), delta_md=rel_md)
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    print(f"wrote {html_path}", file=sys.stderr)


def _triage_delta(args, report: dict, d: dict, base: str, delta):
    """compare --triage-gaps / --triage-delta: (exit code, dry run?, the delta, recomputed after new verdicts)."""
    import copy
    from . import activity
    from . import triage as triage_mod
    from .engine import ScanOptions
    from .triage import bedrock, config as tconfig, gaps
    from .triage import report as triage_report
    try:
        o = tconfig.from_config(tconfig.read_config(args.config))
        tconfig.apply_cli(o, args)
        if not os.path.isdir(base):
            raise ValueError(f"the scanned folder {base} no longer exists; gap triage needs the code")
        if not o.dry_run:
            bedrock.check_setup(o.provider, "--triage-gaps")
        scan_opts = ScanOptions()
        result = triage_report.load(args.report, scan_opts, data=report)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR, False, d
    if args.activity_log:
        try:
            activity.open_log(args.activity_log)
        except OSError as exc:
            print(f"error: --activity-log: {exc}", file=sys.stderr)
            return EXIT_ERROR, False, d
    spent = 0.0
    try:
        if args.triage_delta:
            # the OpenSAST side: findings only OpenSAST reported that neither the AI nor a human has judged
            todo = {(r["rule"], r["file"], r["line"]) for r in d["unconfirmed_opensast_only"]
                    if r["verdict"] == "not_triaged"}
            side = copy.copy(result)
            side.findings = [f for f in result.findings if (f.rule.id, f.file, f.line) in todo]
            o1 = copy.copy(o)
            o1.findings, o1.code = True, False
            if side.findings:
                s1 = triage_mod.run(side, o1, scan_opts)
                print(s1.line(), file=sys.stderr)
                for e in s1.errors[:5]:
                    print(f"triage: {e}", file=sys.stderr)
                if s1.dry_run is None:
                    got = {(f.rule.id, f.file, f.line): f.triage for f in side.findings if f.triage}
                    for f in report["findings"]:
                        t = got.get((f.get("rule_id"), f.get("file"), f.get("line")))
                        if t:
                            f["triage"] = t
                    spent = float((s1.meter or {}).get("cost_usd") or 0.0)
                    d = delta()
                    d["opensast_triage"] = s1.to_dict()
            else:
                print("triage: every OpenSAST-only finding already has a verdict", file=sys.stderr)
        og = copy.copy(o)
        og.budget_usd = max(0.0, o.budget_usd - spent)
        rep = gaps.run(result, og, d["semgrep_only"], max(0, args.gap_max), scan_opts)
    finally:
        activity.close()
    if rep.dry_run is not None:
        for item in rep.dry_run:
            print(f"\n--- would send for {item['gap_id']} ({item['rule']} at {item['location']}) ---\n{item['request']}",
                  file=sys.stderr)
        below = f"; {rep.below_severity} below {rep.min_severity} left out" if rep.below_severity else ""
        print(f"\ngap triage (dry run): would review {len(rep.dry_run)} of {rep.candidates} Semgrep-only finding(s)"
              f"{below}; nothing was sent or written", file=sys.stderr)
        return EXIT_OK, True, d
    d["gap_triage"] = rep.to_dict()
    print(rep.line(), file=sys.stderr)
    for e in rep.errors[:5]:
        print(f"gap triage: {e}", file=sys.stderr)
    return EXIT_OK, False, d


def _print_routes(args) -> int:
    import csv
    import io
    from . import routes
    from .engine import ScanOptions, discover, read_text
    if not os.path.exists(args.path):
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return EXIT_ERROR
    root = os.path.abspath(args.path)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    src, cfg = {}, {}
    files = discover(root, ScanOptions(excludes=args.exclude))
    for full in files:
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        text = read_text(full)
        if text is not None and routes.wanted(rel, text):
            (cfg if not rel.lower().endswith(routes.ROUTE_EXTS) else src)[rel] = text
    inv = routes.build(src, cfg, routes.app_roots(os.path.relpath(f, base).replace(os.sep, "/") for f in files))
    rows = [r for r in inv.routes if not args.unguarded or (not r.guards and not r.public)]
    if getattr(args, "openapi", None):
        return _routes_vs_openapi(args, rows)
    if args.format == "json":
        text = json.dumps({"routes": [r.to_dict() for r in rows], "global_guards": inv.global_guards,
                           "rate_limiter": inv.limiter or None}, indent=2)
    elif args.format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["method", "path", "file", "line", "framework", "handler", "guards", "public"])
        for r in rows:
            w.writerow([r.method, r.path, r.file, r.line, r.framework, r.handler, "; ".join(r.guards), r.public])
        text = buf.getvalue()
    else:
        out = []
        for r in rows:
            guard = "; ".join(r.guards) if r.guards else (f"public: {r.public}" if r.public else "NO GUARD")
            out.append(f"{r.method:<7} {r.path:<45} {guard:<40} {r.file}:{r.line}  {r.framework} {r.handler}")
        n_open = sum(1 for r in inv.routes if not r.guards and not r.public)
        out.append(f"\n{len(inv.routes)} routes, {n_open} with no guard"
                   + (f"; global: {'; '.join(inv.global_guards.values())}" if inv.global_guards else "")
                   + (f"; rate limiter: {inv.limiter}" if inv.limiter else "; no rate limiter found"))
        text = "\n".join(out)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(text + ("" if text.endswith("\n") else "\n"))
    else:
        print(text)
    return EXIT_OK


def _print_actions(args) -> int:
    from . import actions
    if not os.path.exists(args.path):
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return EXIT_ERROR
    found, errors = actions.collect(os.path.abspath(args.path), args.exclude)
    for e in errors[:10]:
        print(f"warning: {e.get('file', '?')}: {e.get('error', '')}", file=sys.stderr)
    text = json.dumps(found.to_dict(), indent=2) if args.format == "json" else \
        actions.render(found, markdown=args.format == "markdown", everything=args.all, limit=max(0, args.max))
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(text + ("" if text.endswith("\n") else "\n"))
    else:
        print(text)
    return EXIT_OK


def _routes_vs_openapi(args, rows) -> int:
    import csv
    import io
    from .routes import openapi
    try:
        spec = openapi.load(args.openapi)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {args.openapi}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    d = openapi.diff(rows, spec)
    und, miss = d["undocumented"], d["missing"]
    if args.format == "json":
        text = json.dumps({"openapi": args.openapi, "base_path": openapi.base_path(spec),
                           "operations": len(openapi.operations(spec)), "routes": len(rows),
                           "undocumented": [r.to_dict() for r in und],
                           "missing": [{"method": m, "path": p} for m, p in miss]}, indent=2)
    elif args.format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["kind", "method", "path", "file", "line", "guards"])
        for r in und:
            w.writerow(["undocumented", r.method, r.path, r.file, r.line, "; ".join(r.guards)])
        for m, p in miss:
            w.writerow(["missing", m, p, "", "", ""])
        text = buf.getvalue()
    else:
        out = [f"In the code, not in {os.path.basename(args.openapi)} ({len(und)}): undocumented endpoints"]
        for r in und:
            guard = "; ".join(r.guards) if r.guards else (f"public: {r.public}" if r.public else "NO GUARD")
            out.append(f"  {r.method:<7} {r.path:<45} {guard:<30} {r.file}:{r.line}")
        out.append(f"\nIn {os.path.basename(args.openapi)}, not in the code ({len(miss)}): removed, renamed or not parsed")
        out += [f"  {m:<7} {p}" for m, p in miss]
        out.append(f"\n{len(rows)} routes in the code, {len(openapi.operations(spec))} operations in the spec")
        text = "\n".join(out)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(text + ("" if text.endswith("\n") else "\n"))
    else:
        print(text)
    return EXIT_OK


def _detectors(args):
    extra = secret_detectors.load_custom(args.detectors_config) if args.detectors_config else []
    inc = [x.strip() for x in args.include_detectors.split(",") if x.strip()]
    exc = [x.strip() for x in args.exclude_detectors.split(",") if x.strip()]
    if not (extra or inc or exc):
        return None
    return secret_detectors.select(inc or None, exc or None, extra)


def _results(args):
    if args.only_verified:
        args.verify = True
        return {"verified"}
    if not args.results:
        return None
    states = {x.strip().lower() for x in args.results.split(",") if x.strip()}
    if "unverified" in states:                       # TruffleHog's name for "not verified"
        states |= {"invalid", "unknown", "not_checked"}
    bad = states - set(VERIFICATION_STATES) - {"unverified"}
    if bad:
        raise ValueError(f"unknown --results value(s): {', '.join(sorted(bad))}")
    return states


def _owasp_codes(value):
    """'A01,A03' (2021 categories), '2025:A01' or 'A01:2025' (2025 categories)."""
    if not value:
        return None
    codes = set()
    for raw in (x.strip().upper() for x in value.split(",") if x.strip()):
        parts = raw.split(":")
        year = "2025" if "2025" in parts else ""
        code = next((p for p in parts if p and p not in ("2021", "2025")), "")
        code = code if code.startswith("A") else (f"A{int(code):02d}" if code.isdigit() else code)
        if code not in rules.OWASP_TOP10:
            raise ValueError(f"unknown OWASP category: {raw} (use A01..A10, or 2025:A01..2025:A10)")
        codes.add(f"2025:{code}" if year else code)
    return codes


def _checklist_ids(value):
    if not value:
        return None
    return {x.strip() for x in value.split(",") if x.strip()}


def _print_checklist(args) -> int:
    from . import checklists
    rows = [r for r in checklists.table(rules.RULES.values())
            if args.family in ("all", r["family"]) and (args.all or r["rules"])]
    if args.format == "json":
        print(json.dumps(rows, indent=2))
        return EXIT_OK
    if args.format == "markdown":
        print("| Checklist item | Title | OpenSAST rules |\n|---|---|---|")
        for r in rows:
            print(f"| {r['id']} | {r['title']} | {', '.join(r['rules']) or '-'} |")
        return EXIT_OK
    for r in rows:
        print(f"{r['id']:<13} {r['title']:<62} {', '.join(r['rules']) or '-'}")
    covered = sum(1 for r in checklists.table(rules.RULES.values()) if r["rules"])
    print(f"\n{covered} of {len(checklists.WSTG_TITLES) + len(checklists.API_TITLES)} checklist items have at least one rule. "
          "Items a static scanner cannot test (TLS server setup, request smuggling, business flows) are not listed; "
          "see docs/CHECKLIST_COVERAGE.md.")
    return EXIT_OK


def _cwe_ids(value):
    if not value:
        return None
    return {int(x.strip().upper().replace("CWE-", "")) for x in value.split(",") if x.strip()}


def _print_cwe(args) -> int:
    from . import coverage
    if args.format == "markdown":
        sys.stdout.write(coverage.render_markdown())
        return EXIT_OK
    rep = coverage.report()
    if args.format == "json":
        print(json.dumps(rep, indent=2))
        return EXIT_OK
    if args.language:
        col = rep["columns"].get(args.language.lower())
        if col is None:
            print(f"error: unknown language; choose from {', '.join(coverage.COLUMNS)}", file=sys.stderr)
            return EXIT_ERROR
        names = {int(r["cwe"][4:]): r for r in rep["rows"]}
        for cwe in col["required"]:
            row = names[cwe]
            state = "covered" if cwe in col["covered"] else "MISSING"
            print(f"CWE-{cwe:<5} {state:<8} {row['name']:<62} {', '.join(row['rules'])}")
        print(f"\n{len(col['covered'])}/{len(col['required'])} Mend CWEs covered for {args.language}; "
              f"{len(col['extra'])} further CWEs detected.")
        return EXIT_OK
    print(f"{'language':<12} {'covered':>7} / {'Mend':<4}  missing")
    for name, col in rep["columns"].items():
        print(f"{name:<12} {len(col['covered']):>7} / {len(col['required']):<4}  "
              f"{', '.join(f'CWE-{x}' for x in col['missing']) or '-'}")
    print(f"\n{len(rep['rows'])} CWEs on the Mend list. Details: opensast cwe --language java, or -f markdown.")
    return EXIT_OK


def _print_il(args) -> int:
    import ast
    from .ir.lower_python import lower_module
    try:
        with open(args.file, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=args.file)
    except (OSError, SyntaxError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    functions = lower_module(tree)
    if args.function:
        functions = [f for f in functions if f.name == args.function or f.name.endswith("." + args.function)]
        if not functions:
            print(f"error: no function named {args.function} in {args.file}", file=sys.stderr)
            return EXIT_ERROR
    print("\n\n".join(f.dump() for f in functions))
    return EXIT_OK


def _print_java_packs(args) -> int:
    from .packs import ModelError, java_model, js_model, php_model
    try:
        if args.language == "php":
            model = php_model.load(args.models)
        elif args.language == "javascript":
            model = js_model.load(args.models)
        else:
            model = java_model.load(args.models, language=args.language)
    except ModelError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    sinks = [s for ss in model.sinks.values() for s in ss]
    count = {}
    for s in {id(s): s for s in sinks}.values():
        count[s.pack] = count.get(s.pack, 0) + 1
    for label in model.packs:
        name = label.split(" (")[0]
        print(f"{label:<34} {count.get(name, 0):>4} sink rule(s)")
    print(f"\n{len(model.packs)} pack(s): {len(model.sinks)} sink methods, {len(model.sources)} source methods, "
          f"{len(model.param_sources)} source annotations, {len(model.sanitizers)} sanitisers, "
          f"{len(model.propagators)} propagators, {sum(map(len, model.value_checks.values()))} value checks, "
          f"{len(model.name_sinks)} name sinks")
    if args.verbose:
        for (t, m), ss in sorted(model.sinks.items()):
            for s in ss:
                print(f"  sink      {s.category:<10} {t}.{m}  args={s.args}  [{s.pack}]")
        for (t, m), label in sorted(model.sources.items()):
            print(f"  source    {t}.{m}  ({label})")
        for (t, m), cats in sorted(model.sanitizers.items()):
            print(f"  sanitiser {','.join(sorted(cats)).replace('*', 'all'):<10} {t}.{m}")
    return EXIT_OK


def _print_packs(args) -> int:
    from . import packs
    if getattr(args, "language", "python") != "python":
        return _print_java_packs(args)
    try:
        model = packs.load(args.models)
    except packs.ModelError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    files = packs.pack_files([packs.PACK_DIR]) + packs.pack_files(args.models)
    count = {}
    for s in model.SINKS:
        count[s.pack] = count.get(s.pack, 0) + 1
    for label in model.packs:
        name = label.split(" (")[0]
        print(f"{label:<34} {count.get(name, 0):>4} sink(s)")
    print(f"\n{len(files)} pack(s): {len(model.SINKS)} sinks, {len(model.STORE_SINKS)} store sinks, "
          f"{len(model.SANITIZERS) + len(model.SANITIZE_ALL)} sanitisers, {len(model.REQUEST_ATTRS)} request attributes")
    if args.verbose:
        for s in model.SINKS:
            print(f"  sink      {s.category:<10} {s.name:<44} [{s.pack}]")
        for s in model.STORE_SINKS:
            print(f"  store     {s.category:<10} {s.target + '[...]':<44} [{s.pack}]")
        for n, cats in sorted(model.SANITIZERS.items()):
            print(f"  sanitiser {','.join(sorted(cats)):<10} {n}")
        for n in sorted(model.SANITIZE_ALL):
            print(f"  sanitiser {'all':<10} {n}")
    return EXIT_OK


def _print_compare(diff: dict) -> int:
    label = ", ".join(f"{k}={v}" for k, v in diff["engines"].items())
    for title, items in ((f"only with the default engine (not reported by {label})", diff["only_default"]),
                         (f"only with {label}", diff["only_selected"])):
        print(f"{title}: {len(items)}")
        for f in items:
            print(f"  {f.file}:{f.line}  {f.rule.id} {f.rule.name} ({f.rule.cwe_id}, {f.confidence.name.lower()})")
            if f.snippet:
                print(f"      > {f.snippet}")
    print(f"same in both: {diff['common']}")
    for name, res in (("default", diff["default"]), (label, diff["selected"])):
        errs = [e for e in res.errors if e.get("kind") == "error"]
        if errs:
            print(f"{name}: {len(errs)} analysis error(s), first: {errs[0]['file']}: {errs[0]['error']}")
    return EXIT_FINDINGS if diff["only_default"] or diff["only_selected"] else EXIT_OK


def _print_engines() -> int:
    from importlib import util
    from .engine import ENGINES, NO_ENGINE, TREE_SITTER_LANGS
    grammars = {"java": ["tree_sitter_java"], "csharp": ["tree_sitter_c_sharp"], "php": ["tree_sitter_php"],
                "javascript": ["tree_sitter_javascript", "tree_sitter_typescript"], "go": ["tree_sitter_go"],
                "c": ["tree_sitter_c", "tree_sitter_cpp"], "ruby": ["tree_sitter_ruby"], "kotlin": ["tree_sitter_kotlin"]}
    print(f"{'language':<11} {'engines (default first)':<24} {'files':<36} status")
    print(f"{'python':<11} {', '.join(ENGINES['python']):<24} {'.py':<36} built in (ast)")
    for lang in TREE_SITTER_LANGS:
        ok = util.find_spec("tree_sitter") is not None and all(util.find_spec(g) is not None for g in grammars[lang])
        exts = TREE_SITTER_LANGS[lang]
        shown = " ".join(exts) if len(" ".join(exts)) <= 36 else " ".join(exts[:6]) + " ..."
        print(f"{lang:<11} {', '.join(ENGINES[lang]):<24} {shown:<36} "
              f"{'tree-sitter grammar installed' if ok else 'grammar MISSING: pip install --force-reinstall opensast'}")
    print()
    print("not analysed (secrets are still checked): " + ", ".join(sorted(set(NO_ENGINE.values()), key=str.lower)))
    print()
    print("switch with --engine LANG=ENGINE, e.g. opensast scan . --engine python=v1")
    print("or in .opensast.toml:  [scan]  engine = [\"python=v1\"]")
    print("pattern rules (weak crypto, cookie flags, ...) run beside every engine")
    return EXIT_OK


EXT_FORMAT = {".json": "json", ".html": "html", ".htm": "html", ".md": "markdown", ".markdown": "markdown",
              ".sarif": "sarif", ".txt": "text"}


def _resolve_outputs(args) -> None:
    """-f and -o are repeatable: pair them in order into ``args.outputs`` [(format, path)], an -o
    without its own -f taking the format from its extension. ``args.format`` and ``args.output``
    stay the first pair, for the code that reads them."""
    fmts, paths = list(args.format or []), list(args.output or [])
    for f in fmts:
        if f not in RENDERERS:
            raise ValueError(f"unknown format {f!r}; one of {', '.join(sorted(RENDERERS))}")
    if not paths:
        if len(fmts) > 1:
            raise ValueError("several -f need an -o each: -f json -o report.json -f html -o report.html")
        args.format, args.output, args.outputs = (fmts[0] if fmts else "text"), None, []
        return
    if len(fmts) > len(paths):
        raise ValueError(f"{len(fmts)} -f but {len(paths)} -o: give each format its own -o")
    outputs = []
    for i, path in enumerate(paths):
        fmt = fmts[i] if i < len(fmts) else EXT_FORMAT.get(os.path.splitext(path)[1].lower(), "text")
        outputs.append((fmt, path))
    seen = [os.path.abspath(p) for _, p in outputs]
    if len(set(seen)) != len(seen):
        raise ValueError("two reports would be written to the same file")
    args.outputs = outputs
    args.format, args.output = outputs[0]


def _apply_config(parser, args, argv) -> None:
    """Defaults from a settings file (``--config`` or ./.opensast.toml) for the options the
    command line did not set. Keys are long option names, per command: ``[scan]``, ``[secrets]``."""
    path = getattr(args, "config", None)
    if path is None:
        if not os.path.isfile(".opensast.toml"):
            return
        path = ".opensast.toml"
    from .packs import toml_lite
    try:
        data, _reader = toml_lite.load_file(path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: {exc}")
    section = data.get(args.command, {})
    if not isinstance(section, dict):
        raise ValueError(f"{path}: [{args.command}] must be a table")
    sub = parser._subs[args.command]
    actions = {a.option_strings[-1].lstrip("-"): a for a in sub._actions if a.option_strings}
    defaults = vars(sub.parse_args([]))
    for key, value in section.items():
        a = actions.get(key)
        if a is None or key in ("config", "help"):
            known = ", ".join(sorted(k for k in actions if k not in ("help", "config")))
            raise ValueError(f"{path}: [{args.command}] unknown option {key!r}; known: {known}")
        current = getattr(args, a.dest)
        if current != defaults.get(a.dest):
            continue                                   # set on the command line: it wins
        if isinstance(a, argparse._StoreTrueAction):
            if not isinstance(value, bool):
                raise ValueError(f"{path}: {key} must be true or false")
        elif isinstance(a, argparse._AppendAction):
            value = value if isinstance(value, list) else [value]
            value = [str(v) for v in value]
        else:
            value = str(value)
            if a.type is not None:
                value = a.type(value)
            if a.choices is not None and value not in a.choices:
                raise ValueError(f"{path}: {key} must be one of {', '.join(map(str, a.choices))}")
        setattr(args, a.dest, value)


def _utf8_output() -> None:
    """Write UTF-8 when output goes to a file or pipe. A Windows console already takes Unicode,
    but redirected output defaults to the ANSI code page (cp1252), which cannot encode the
    report's check marks and arrows: ``opensast cwe -f markdown > docs/CWE_COVERAGE.md`` failed
    with UnicodeEncodeError. A console, and any stream already UTF-8, is left as it is."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc == "utf8" or not hasattr(stream, "reconfigure"):
            continue
        try:
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8")
            else:
                stream.reconfigure(errors="replace")   # a legacy console: no crash on a stray character
        except (ValueError, OSError):
            pass


def main(argv=None) -> int:
    _utf8_output()
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command in ("scan", "secrets"):
        try:
            _apply_config(parser, args, argv)
            _resolve_outputs(args)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if args.command == "engines":
        return _print_engines()
    if args.command == "rules":
        try:
            owasp, cwes = _owasp_codes(args.owasp), _cwe_ids(args.cwe)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        from . import record
        for r in sorted(rules.RULES.values(), key=lambda r: r.id):
            if owasp and not rules.owasp_matches(r, owasp) or cwes and not set(r.all_cwes) & cwes:
                continue
            if args.checklist:
                from . import checklists
                if not checklists.matches(r.checklist, _checklist_ids(args.checklist)):
                    continue
            cwe = ",".join(str(c) for c in r.all_cwes)
            print(f"{r.id:<17} {record.rated(r).name:<8} impact {r.severity.name:<8} CWE-{cwe:<12} {rules.owasp_code(r) or '-':<4} {r.name:<38} {r.description}")
        return EXIT_OK
    if args.command == "owasp":
        from . import coverage
        table = coverage.owasp_table(args.year)
        if args.format == "json":
            print(json.dumps(table, indent=2))
            return EXIT_OK
        for row in table:
            print(f"{row['title']}")
            print(f"    {len(row['rules'])} rules: {', '.join(row['rules'])}")
            print(f"    CWEs: {', '.join(f'CWE-{c}' for c in row['cwes'])}")
        return EXIT_OK
    if args.command == "cwe":
        return _print_cwe(args)
    if args.command == "detectors":
        cat = secret_detectors.catalogue()
        for row in cat:
            print(f"{row['name']:<34} {row['rule']:<16} verify: {row['verifiable']:<4} keywords: {row['keywords']}")
        print(f"\n{len(cat)} detectors, {sum(r['verifiable'] == 'yes' for r in cat)} with live verification")
        return EXIT_OK
    if args.command == "il":
        return _print_il(args)
    if args.command == "packs":
        if args.action != "list":
            return _packs_action(args)
        return _print_packs(args)
    if args.command == "triage":
        return _triage_command(args)
    if args.command == "mcp":
        return _mcp(args)
    if args.command == "actions":
        return _print_actions(args)
    if args.command == "routes":
        return _print_routes(args)
    if args.command == "checklist":
        return _print_checklist(args)
    if args.command == "compare":
        return _compare_semgrep(args)
    if args.command not in ("scan", "secrets"):
        _parser().print_help()
        return EXIT_ERROR

    target = args.path if args.command == "scan" else args.target
    git_mode = args.command == "secrets" and args.git
    if not git_mode and not os.path.exists(target):
        print(f"error: {target} does not exist", file=sys.stderr)
        return EXIT_ERROR

    try:
        reporter = progress.make(args.progress, args.log_file)
    except OSError as exc:
        print(f"error: --log-file: {exc}", file=sys.stderr)
        return EXIT_ERROR
    progress.install(reporter)
    activity_path = getattr(args, "activity_log", None)
    if activity_path:
        try:
            activity.open_log(activity_path)
        except OSError as exc:
            progress.uninstall("stopped")
            print(f"error: --activity-log: {exc}", file=sys.stderr)
            return EXIT_ERROR
    t_start = time.monotonic()
    activity.event("scan.start", command=args.command, target=target, argv=list(argv or sys.argv[1:]))
    failed = False
    try:
        opts = _scan_options(args)
        if args.command == "scan":
            if opts.profile == "coverage" and not args.triage and not args.triage_only:
                print("warning: --profile coverage without --triage: the coverage-tier findings "
                      "(tier=coverage, low confidence) are unfiltered", file=sys.stderr)
            if args.compare:
                if not opts.engines:
                    raise ValueError("--compare needs --engine, e.g. --engine python=v1")
                return _print_compare(compare_engines(target, opts, opts.engines))
            _review_setup(args)                              # fail before scanning on a bad setup
            ai_opts = _ai_setup(args)
            triage_opts = _triage_setup(args, argv)
            if triage_opts is not None or getattr(args, "save_facts", False):
                opts.record_facts = True
            if triage_opts is not None:
                opts.record_unmodelled = triage_opts.code
            if args.triage_only:
                from .triage import report as triage_report
                result = triage_report.load(args.triage_only, opts)
            else:
                result = scan(target, opts)
            if ai_opts is not None and not args.write_baseline:
                reporter.phase("AI helper (--ai-explain, --ai-summary)")
                _run_ai(result, ai_opts)
            if args.agent_verdicts and not args.write_baseline:
                from .mcp import verdicts
                result.triage = verdicts.apply(result)
                print(result.triage.line(), file=sys.stderr)
            if triage_opts is not None and not args.write_baseline:
                reporter.phase("AI triage: selecting what to send")
                _run_triage(result, triage_opts, opts, args.review_hunt_files if args.review_hunt else 0)
        elif git_mode:
            result = scan_git_history(target, opts, args.branch, args.since_commit, args.max_depth)
        else:
            opts.secrets_only = True
            result = scan(target, opts)
        for err in (result.errors or [])[:200]:
            activity.event("file.error", file=err.get("file"), kind=err.get("kind"), error=err.get("error"))
        sev: dict = {}
        for f in result.findings:
            sev[f.severity.name.lower()] = sev.get(f.severity.name.lower(), 0) + 1
        activity.event("scan.end", files_scanned=result.files_scanned, findings=len(result.findings),
                       by_severity=sev, errors=len(result.errors or []),
                       triaged=sum(1 for f in result.findings if getattr(f, "triage", None)),
                       seconds=round(time.monotonic() - t_start, 2))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:   # packs.ModelError is a ValueError
        failed = True
        activity.event("scan.failed", error=str(exc))
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BaseException as exc:
        failed = True
        activity.event("scan.failed", error=type(exc).__name__)
        raise
    finally:
        progress.uninstall("stopped" if failed else "finished")
        activity.close()
    if git_mode and result.errors and not result.findings and result.files_scanned == 0:
        print(f"error: {result.errors[0]['error']}", file=sys.stderr)
        return EXIT_ERROR

    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as fh:
            fh.write(RENDERERS["json"](result))
        print(f"baseline with {len(result.findings)} finding(s) written to {args.write_baseline}", file=sys.stderr)
        return EXIT_OK

    shown = _triage_view(result, getattr(args, "triage_show", None))
    show_trace = not getattr(args, "no_trace", False)
    if getattr(args, "outputs", None) is None:
        _resolve_outputs(args)
    outputs = args.outputs
    if outputs:
        for fmt, path in outputs:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(RENDERERS[fmt](shown, color=args.color == "always", show_trace=show_trace))
            print(f"{len(result.findings)} finding(s); {fmt} report written to {path}", file=sys.stderr)
            if fmt == "json" and getattr(result, "facts", None) and not getattr(args, "triage_only", None):
                from . import facts as facts_mod
                facts_mod.save(result.facts, result.root, path + facts_mod.SUFFIX)
    else:
        fmt = args.format
        use_color = args.color == "always" or (args.color == "auto" and sys.stdout.isatty())
        sys.stdout.write(RENDERERS[fmt](shown, color=use_color, show_trace=show_trace))

    if args.fail_on != "NEVER":
        threshold = Severity[args.fail_on]
        from .triage import counts_for_fail_on
        if any(f.severity >= threshold and not f.suppressed and counts_for_fail_on(f)
               for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def _mcp(args) -> int:
    """Serve one folder. Its own .opensast.toml applies, as it does for ``opensast scan`` started there."""
    from .mcp import server
    root = os.path.realpath(args.path)

    def options() -> ScanOptions:
        parser = _parser()
        settings = os.path.join(root, ".opensast.toml")
        a = parser.parse_args(["scan", root] + (["--config", settings] if os.path.isfile(settings) else []))
        if a.config:
            _apply_config(parser, a, [])
        if a.baseline:
            a.baseline = os.path.join(root, a.baseline)
        a.models = [os.path.join(root, m) for m in a.models]
        return _scan_options(a)

    return server.build(root, options).run()


def _scan_options(args) -> ScanOptions:
    """The scan the arguments (and the settings file, already applied to them) ask for; also used by ``opensast mcp``."""
    opts = ScanOptions(
        excludes=args.exclude,
        include_default_excludes=not args.no_default_excludes,
        min_severity=Severity[args.min_severity],
        min_confidence=Confidence[args.min_confidence],
        baseline=args.baseline,
        show_suppressed=args.show_suppressed,
        secret_results=_results(args),
        detectors=_detectors(args),
        verify_secrets=args.verify,
        owasp=_owasp_codes(args.owasp),
        cwes=_cwe_ids(args.cwe),
        checklist=_checklist_ids(getattr(args, "checklist", None)),
    )
    if args.command == "scan":
        opts.enabled_rules = set(args.rule) or None
        opts.disabled_rules = set(args.disable)
        opts.scan_secrets = not args.no_secrets
        opts.local_sources = args.local_sources
        opts.osv = args.osv
        opts.engines = parse_engines(args.engine)
        opts.models = args.models
        opts.builtin_models = not args.no_builtin_models
        opts.codeql_models = not getattr(args, "no_codeql_models", False)
        opts.codeql_sources = getattr(args, "codeql_sources", False)
        opts.include_minified = getattr(args, "include_minified", False)
        opts.routes = not getattr(args, "no_routes", False)
        opts.profile = getattr(args, "profile", "default")
    return opts


def _triage_setup(args, argv):
    """TriageOptions when --triage, --triage-code, --triage-diff, --triage-only or [triage] enabled is on."""
    if args.command != "scan":
        return None
    from .triage import config as tconfig
    o = tconfig.from_config(tconfig.read_config(getattr(args, "config", None)))
    argv = sys.argv[1:] if argv is None else argv
    if not any(a == "--ai-provider" or a.startswith("--ai-provider=") for a in argv) and args.ai_provider == "bedrock":
        args = argparse.Namespace(**{**vars(args), "ai_provider": None})   # the default: let [triage] provider win
    if getattr(args, "triage_diff", None):
        args.triage_code = True
    tconfig.apply_cli(o, args)
    if not o.enabled:
        return None
    if args.triage_only and o.code:
        raise ValueError("--triage-only re-triages a report's findings; --triage-code needs a scan (drop --triage-only)")
    if not o.dry_run:
        from .triage import bedrock
        bedrock.check_setup(o.provider, "--triage")
    return o


def _run_triage(result, o, scan_opts, hunt_files=0):
    from . import triage
    from .triage.bedrock import Client
    client = None if o.dry_run else Client(o)                 # one client, so one budget covers the hunt too
    summary = triage.run(result, o, scan_opts, client=client)
    result.triage = summary
    print(summary.line(), file=sys.stderr)
    if summary.dry_run is not None:
        d = summary.dry_run
        print("\n--- system prompt (cached prefix) ---\n" + d["system"], file=sys.stderr)
        print("\n--- repository summary (cached) ---\n" + d["repo_summary"], file=sys.stderr)
        for item in d["payloads"]:
            print(f"\n--- would send for {item['finding_id']} ({item['rule']} at {item['location']}, "
                  f"{item['group_size']} finding(s)) ---\n{item['request']}", file=sys.stderr)
        if d.get("code") is not None:
            print(f"\n--- code triage: {d['code']['candidates']} candidate(s) ---", file=sys.stderr)
            for c in d["code"]["list"]:
                print(f"  [type {c['type']}] {c['title']}  {c['file']}:{c['line']}", file=sys.stderr)
        est = d["estimate"]
        print(f"\n--- cost estimate: about ${est.get('total_usd', 0):.2f} ---", file=sys.stderr)
        if est.get("assumptions"):
            print(est["assumptions"], file=sys.stderr)
        for line in d["model_check"]:
            print(f"model check: {line}", file=sys.stderr)
    for e in summary.errors[:5]:
        print(f"triage: {e}", file=sys.stderr)
    if hunt_files:
        _run_hunt(result, o, client, hunt_files)


def _triage_view(result, show):
    """--triage-show filters what the report displays; the exit code still counts every finding."""
    if not show or show == "all" or getattr(result, "triage", None) is None:
        return result
    from dataclasses import replace
    keep = {"true": ("true_positive",), "needs-human": ("needs_human",),
            "hide-false": ("true_positive", "needs_human", None)}[show]
    shown = [f for f in result.findings if (f.triage or {}).get("verdict") in keep]
    view = replace(result, findings=shown)
    view.triage_hidden = len(result.findings) - len(shown)
    return view


def _packs_action(args) -> int:
    from .triage import proposals
    root = os.path.abspath(args.root)
    if args.action == "proposals":
        entries = proposals.load(proposals.paths(root)[0])
        if not entries:
            print("no proposals (AI code triage writes them to .opensast/packs/proposed.toml)")
            return EXIT_OK
        for e in entries:
            target = e.kind or ",".join(e.safe_for) or e.label or ""
            print(f"{e.id:<28} {e.status:<12} {e.section:<9} {e.language:<10} {e.call}  {target}"
                  + (f"  arg {e.arg}" if e.section == "sinks" else "")
                  + (f"  confirmed by {len(e.confirmed_findings)} finding(s)" if e.confirmed_findings else ""))
            if e.evidence:
                print(f"{'':<28} evidence: {e.evidence[:160]}")
            if e.note:
                print(f"{'':<28} {e.note}")
        print("\nopensast packs approve ID   moves an entry into .opensast/packs/local.toml (loaded by every scan)")
        print("opensast packs reject ID    marks it rejected")
        return EXIT_OK
    if not args.entry:
        print(f"error: opensast packs {args.action} needs a proposal id (see opensast packs proposals)", file=sys.stderr)
        return EXIT_ERROR
    try:
        if args.action == "reject":
            e = proposals.reject(root, args.entry)
            print(f"rejected {e.id}")
            return EXIT_OK
        entries = {e.id: e for e in proposals.load(proposals.paths(root)[0])}
        e = entries.get(args.entry)
        if e is not None and e.section == "sanitisers" and not args.yes:
            hidden = proposals.would_hide(root, e)
            print(f"{e.id} is a sanitiser: approving it hides {len(hidden)} finding(s):")
            for f in hidden:
                print(f"  {f.file}:{f.line}  {f.rule.id} {f.rule.name}")
            print("not approved: re-run with --yes to approve it")
            return EXIT_FINDINGS
        e = proposals.approve(root, args.entry)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"approved {e.id}: written to {proposals.paths(root)[1]}; every scan of {root} now loads it")
    return EXIT_OK


def _triage_command(args) -> int:
    from .triage import feedback
    try:
        if args.action == "review":
            if not args.finding or not args.disposition:
                raise ValueError("review needs FINDING_ID and true_positive|false_positive")
            e = feedback.record(args.report, args.finding, args.disposition, args.root, args.note, args.reviewer)
            print(f"recorded {e['disposition']} for {e['finding_id']} ({e['rule']} {e['file']}:{e['line']}); "
                  f"the AI said {e['ai_verdict']}")
            return EXIT_OK
        s = feedback.stats(args.report, args.root, args.activity)
        print(json.dumps(s, indent=1) if args.format == "json" else feedback.render(s))
        return EXIT_OK
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


RETIRED_FLAGS = {
    "--review-provider": "--ai-provider", "--review-model": "--triage-model", "--review-region": "--ai-region",
    "--review-aws-profile": "--ai-aws-profile", "--review-max-findings": "--triage-max-findings",
    "--review-min-severity": "--triage-min-severity", "--review-max-calls": "--triage-budget-usd",
    "--review-max-tokens": "--triage-budget-usd", "--review-workers": "concurrency in [triage] of .opensast.toml",
    "--review-cache": "--triage-cache", "--review-dry-run": "--ai-dry-run",
    "--review-gate": "opensast triage review to record a human's decision (AI verdicts never change the exit code)"}


def _review_setup(args):
    """``--review`` and ``--review-hunt`` run on ``--triage``; a flag of the old review agent says what replaced it."""
    for flag, use in RETIRED_FLAGS.items():
        if getattr(args, flag[2:].replace("-", "_"), None):
            raise ValueError(f"{flag} is gone: --review now runs --triage. Use {use}")
    if getattr(args, "review", False) or getattr(args, "review_hunt", False):
        if not args.triage:
            print(f"note: {'--review' if args.review else '--review-hunt'} runs --triage, with its limits "
                  "(--triage-max-findings, --triage-budget-usd)", file=sys.stderr)
        args.triage = True


def _ai_setup(args):
    if not (getattr(args, "ai_explain", False) or getattr(args, "ai_summary", False)):
        return None
    from .ai import AIOptions
    o = AIOptions(explain=args.ai_explain, summary=args.ai_summary, provider=args.ai_provider, model=args.ai_model,
                  region=args.ai_region, aws_profile=args.ai_aws_profile, max_findings=args.ai_max_findings,
                  context_lines=args.ai_context_lines, min_severity=Severity[args.ai_min_severity],
                  max_tokens=args.ai_max_tokens, cache=args.ai_cache, dry_run=args.ai_dry_run)
    if not o.dry_run:
        from .triage import bedrock
        bedrock.check_setup(o.provider, "--ai-explain" if o.explain else "--ai-summary")
    return o


def _run_ai(result, o):
    from .ai import run_ai
    rep = run_ai(result, o)
    result.ai = rep
    print(rep.line(), file=sys.stderr)
    for item in rep.dry_run or []:
        print(f"\n--- would send for {item['finding']} ---\n{item['request']}", file=sys.stderr)
    for e in rep.errors[:5]:
        print(f"ai: {e}", file=sys.stderr)


def _run_hunt(result, o, client, files):
    from .review import hunt
    summary = hunt(result, o, client, files)
    result.review = summary
    print(summary.line(), file=sys.stderr)
    for path in (summary.dry_run or {}).get("hunt", []):
        print(f"  would hunt in {path}", file=sys.stderr)
    for e in summary.errors[:5]:
        print(f"hunt: {e}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
