"""``--triage-only REPORT.json``: rebuild a ScanResult from a JSON report so its findings can be
triaged again without rescanning. Fingerprints are recomputed from the code on disk (the report's
target folder), and the route inventory is rebuilt because the tools and the summary use it."""
from __future__ import annotations

import json
import os
from typing import Dict, List

from .. import rules
from ..models import Confidence, Finding, Severity, TraceStep, source_lines


def load(path: str, opts, data: dict = None) -> "object":
    from .. import routes as routes_mod
    from ..engine import ScanResult, _assign_identity, discover, language_of, read_text
    if data is None:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    if not isinstance(data, dict) or "findings" not in data or "target" not in data:
        raise ValueError(f"{path}: not an OpenSAST JSON report (opensast scan -f json)")
    root = data["target"]
    if not os.path.exists(root):
        raise ValueError(f"{path}: the scanned folder {root} no longer exists; --triage-only needs the code")
    base = root if os.path.isdir(root) else os.path.dirname(root)
    findings: List[Finding] = []
    skipped = 0
    for d in data["findings"]:
        try:
            rule = rules.get(d["rule_id"])
        except KeyError:
            skipped += 1
            continue
        f = Finding(rule, d["file"], int(d["line"]), int(d.get("column", 1)), d.get("message", ""),
                    d.get("snippet", ""), Severity[d.get("severity", rule.severity.name)],
                    Confidence[d.get("confidence", "MEDIUM")], end_line=d.get("end_line"),
                    trace=[TraceStep(s["file"], int(s["line"]), int(s.get("column", 1)), s.get("message", ""))
                           for s in d.get("trace", [])],
                    suppressed=bool(d.get("suppressed", False)), extra=dict(d.get("secret", {}), **({"tier": d["tier"]} if d.get("tier") else {})),
                    impact=Severity[d["impact"]] if d.get("impact") else None,
                    review=d.get("review"), ai=d.get("ai"))
        prev = d.get("triage") or {}
        if prev.get("found_via"):
            f.triage = {"found_via": prev["found_via"]}
        findings.append(f)
    sources: Dict[str, List[str]] = {}
    for rel in {f.file for f in findings}:
        text = read_text(os.path.join(base, rel))
        if text is not None:
            sources[rel] = source_lines(text)
    _assign_identity(findings, sources)
    files = discover(root, opts)
    route_src: Dict[str, str] = {}
    route_cfg: Dict[str, str] = {}
    for full in files:
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        text = read_text(full)
        if text is not None and routes_mod.wanted(rel, text):
            (route_cfg if language_of(full) == "config" else route_src)[rel] = text
    inventory = None
    if route_src:
        try:
            inventory = routes_mod.build(route_src, route_cfg,
                                         routes_mod.app_roots(os.path.relpath(f, base).replace(os.sep, "/") for f in files))
        except Exception:                                      # noqa: BLE001
            inventory = None
    result = ScanResult(os.path.abspath(root), findings, len(files), {}, list(data.get("errors", [])), 0.0)
    result.routes = inventory
    from .. import facts as facts_mod
    try:
        result.facts, note = facts_mod.load(path + facts_mod.SUFFIX, root)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result.facts, note = None, f"engine facts not loaded: {exc}"
    if note:
        result.errors.append({"file": path + facts_mod.SUFFIX, "error": note, "kind": "warning"})
    if skipped:
        result.errors.append({"file": path, "error": f"{skipped} finding(s) with an unknown rule id were left out",
                              "kind": "warning"})
    return result
