"""Command-line interface.

    opensast scan PATH        SAST rules + secrets on a file or directory
    opensast secrets TARGET   secrets only: a directory, or with --git a repository's full history
    opensast rules            list SAST rules (with CWE and OWASP category)
    opensast detectors        list secret detectors
    opensast owasp            OWASP Top 10 (2021) categories and the rules in each
    opensast cwe              CWE coverage per language against the Mend SAST CWE list
    opensast il FILE.py       print the intermediate language and control-flow graph of a Python file
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__, rules
from .engine import ScanOptions, compare_engines, parse_engines, scan, scan_git_history
from .models import Confidence, Severity
from .reporters import RENDERERS
from .secrets import VERIFICATION_STATES, detectors as secret_detectors

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _common(s: argparse.ArgumentParser, fail_default: str = "high", confidence_default: str = "low"):
    s.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    s.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    s.add_argument("--min-severity", default="low", type=str.upper, choices=[x.name for x in Severity],
                   help="hide findings below this severity (default: low)")
    s.add_argument("--min-confidence", default=confidence_default, type=str.upper,
                   choices=[x.name for x in Confidence],
                   help=f"hide findings below this confidence (default: {confidence_default})")
    s.add_argument("--fail-on", default=fail_default, type=str.upper, choices=[x.name for x in Severity] + ["NEVER"],
                   help=f"exit with code 1 if a finding at or above this severity remains (default: {fail_default})")
    s.add_argument("-e", "--exclude", action="append", default=[], metavar="GLOB",
                   help="exclude files or directories matching GLOB (repeatable)")
    s.add_argument("--no-default-excludes", action="store_true", help="also scan node_modules, venv, build, ...")
    s.add_argument("--baseline", help="JSON report from an earlier scan; its findings are not reported again")
    s.add_argument("--write-baseline", metavar="FILE", help="write the current findings as a baseline and exit 0")
    s.add_argument("--show-suppressed", action="store_true", help="include findings suppressed inline")
    s.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    s.add_argument("--owasp", metavar="CODES", help="only report these OWASP Top 10 categories, e.g. A01,A03")
    s.add_argument("--cwe", metavar="IDS", help="only report findings mapped to these CWEs, e.g. 79,89,CWE-22")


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


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="opensast", description="Static application security testing scanner.")
    p.add_argument("--version", action="version", version=f"opensast {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a file or directory with SAST rules and secret detectors")
    s.add_argument("path", nargs="?", default=".")
    _common(s)
    s.add_argument("--rule", action="append", default=[], metavar="ID", help="only run these rules")
    s.add_argument("--disable", action="append", default=[], metavar="ID", help="disable a rule")
    s.add_argument("--no-secrets", action="store_true", help="skip hard-coded secret detection")
    s.add_argument("--local-sources", action="store_true",
                   help="threat model: also treat command-line args, stdin and input() as untrusted "
                        "(always on for C/C++)")
    s.add_argument("--no-trace", action="store_true", help="do not print data-flow traces in text output")
    s.add_argument("--osv", action="store_true",
                   help="also look up every pinned dependency in the OSV.dev vulnerability database (sends package "
                        "names and versions to api.osv.dev)")
    s.add_argument("--engine", action="append", default=[], metavar="LANG=VERSION",
                   help="use another analysis engine for a language, e.g. python=v2 (the IL and "
                        "control-flow-graph taint solver); the default is v1")
    s.add_argument("--compare", action="store_true",
                   help="with --engine: scan with the default and the selected engine and print only the "
                        "findings that differ; exits 1 if there are any")
    _secret_options(s, "--verify-secrets")

    g = sub.add_parser("secrets", help="find secrets in a directory or in a git repository's history")
    g.add_argument("target", nargs="?", default=".", help="directory, git repository path, or git URL")
    g.add_argument("--git", action="store_true",
                   help="scan every commit on every branch (finds secrets that were later deleted)")
    g.add_argument("--branch", help="with --git: only this branch/ref")
    g.add_argument("--since-commit", metavar="SHA", help="with --git: only commits after SHA")
    g.add_argument("--max-depth", type=int, metavar="N", help="with --git: at most N commits")
    # secrets mode favours signal: placeholder-looking values and samples in docs/tests are hidden
    _common(g, fail_default="high", confidence_default="medium")
    _secret_options(g)

    r = sub.add_parser("rules", help="list SAST rules")
    r.add_argument("--owasp", metavar="CODES", help="only rules in these OWASP categories")
    r.add_argument("--cwe", metavar="IDS", help="only rules mapped to these CWEs")
    sub.add_parser("detectors", help="list secret detectors")
    o = sub.add_parser("owasp", help="OWASP Top 10 (2021) coverage")
    o.add_argument("-f", "--format", choices=["text", "json"], default="text")
    i = sub.add_parser("il", help="print the IL and control-flow graph of a Python file (what engine v2 analyses)")
    i.add_argument("file")
    i.add_argument("--function", metavar="NAME", help="only this function (use Class.method for methods)")
    c = sub.add_parser("cwe", help="CWE coverage per language against the Mend SAST CWE list")
    c.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    c.add_argument("--language", help="show one language's covered and missing CWEs")
    return p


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
    if not value:
        return None
    codes = {x.strip().upper().split(":")[0] for x in value.split(",") if x.strip()}
    codes = {c if c.startswith("A") else f"A{int(c):02d}" for c in codes}
    bad = codes - set(rules.OWASP_TOP10)
    if bad:
        raise ValueError(f"unknown OWASP category: {', '.join(sorted(bad))} (use A01..A10)")
    return codes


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


def _print_compare(diff: dict) -> int:
    label = ", ".join(f"{k}={v}" for k, v in diff["engines"].items())
    for title, items in ((f"only with the default engine (lost by {label})", diff["only_default"]),
                         (f"only with {label} (new)", diff["only_selected"])):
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


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "rules":
        try:
            owasp, cwes = _owasp_codes(args.owasp), _cwe_ids(args.cwe)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        for r in sorted(rules.RULES.values(), key=lambda r: r.id):
            if owasp and rules.owasp_code(r) not in owasp or cwes and not set(r.all_cwes) & cwes:
                continue
            cwe = ",".join(str(c) for c in r.all_cwes)
            print(f"{r.id:<17} {r.severity.name:<8} CWE-{cwe:<12} {rules.owasp_code(r) or '-':<4} {r.name:<38} {r.description}")
        return EXIT_OK
    if args.command == "owasp":
        from . import coverage
        table = coverage.owasp_table()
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
    if args.command not in ("scan", "secrets"):
        _parser().print_help()
        return EXIT_ERROR

    target = args.path if args.command == "scan" else args.target
    git_mode = args.command == "secrets" and args.git
    if not git_mode and not os.path.exists(target):
        print(f"error: {target} does not exist", file=sys.stderr)
        return EXIT_ERROR

    try:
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
        )
        if args.command == "scan":
            opts.enabled_rules = set(args.rule) or None
            opts.disabled_rules = set(args.disable)
            opts.scan_secrets = not args.no_secrets
            opts.local_sources = args.local_sources
            opts.osv = args.osv
            opts.engines = parse_engines(args.engine)
            if args.compare:
                if not opts.engines:
                    raise ValueError("--compare needs --engine, e.g. --engine python=v2")
                return _print_compare(compare_engines(target, opts, opts.engines))
            result = scan(target, opts)
        elif git_mode:
            result = scan_git_history(target, opts, args.branch, args.since_commit, args.max_depth)
        else:
            opts.secrets_only = True
            result = scan(target, opts)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if git_mode and result.errors and not result.findings and result.files_scanned == 0:
        print(f"error: {result.errors[0]['error']}", file=sys.stderr)
        return EXIT_ERROR

    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as fh:
            fh.write(RENDERERS["json"](result))
        print(f"baseline with {len(result.findings)} finding(s) written to {args.write_baseline}", file=sys.stderr)
        return EXIT_OK

    use_color = args.color == "always" or (args.color == "auto" and not args.output and sys.stdout.isatty())
    report = RENDERERS[args.format](result, color=use_color, show_trace=not getattr(args, "no_trace", False))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"{len(result.findings)} finding(s); report written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    if args.fail_on != "NEVER":
        threshold = Severity[args.fail_on]
        if any(f.severity >= threshold and not f.suppressed for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
