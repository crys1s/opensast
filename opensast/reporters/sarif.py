"""SARIF 2.1.0 output, accepted by most CI/CD platforms, code-scanning dashboards and IDEs."""
from __future__ import annotations

import json
import uuid

from .. import __version__, record, rules
from ..grouping import cause

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _location(file, line, column, message=None):
    loc = {"physicalLocation": {
        "artifactLocation": {"uri": file, "uriBaseId": "%SRCROOT%"},
        "region": {"startLine": max(1, line), "startColumn": max(1, column)},
    }}
    if message:
        loc["message"] = {"text": message}
    return loc


def _notification(e: dict) -> dict:
    """One SARIF toolExecutionNotification per scan problem.

    kind "error" = an analyzer failed (findings may be missing), "skipped" = a file could not
    be read or parsed and was left out, anything else = a warning (e.g. a manifest or OSV problem).
    """
    kind = e.get("kind", "warning")
    n = {
        "level": "error" if kind == "error" else "warning",
        "message": {"text": f"{e['file']}: {e['error']}"},
        "descriptor": {"id": {"error": "opensast/analyzer-error", "skipped": "opensast/file-skipped"}
                       .get(kind, "opensast/warning")},
    }
    if e.get("file") and not e["file"].startswith("<") and "://" not in e["file"]:
        n["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": e["file"], "uriBaseId": "%SRCROOT%"}}}]
    return n


def render(result, **_) -> str:
    used = sorted({f.rule.id for f in result.findings})
    rule_index = {rid: i for i, rid in enumerate(used)}
    sarif_rules = []
    for rid in used:
        r = rules.get(rid)
        sarif_rules.append({
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.description},
            "fullDescription": {"text": f"{r.description} ({r.cwe_id})"},
            "help": {"text": r.remediation, "markdown": f"**{r.cwe_id}**: {r.description}\n\n**Fix:** {r.remediation}"},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{r.cwe}.html",
            "defaultConfiguration": {"level": record.rated(r).sarif_level()},
            "properties": {
                "tags": ["security", r.category] + [f"external/cwe/cwe-{c}" for c in r.all_cwes]
                        + ([f"external/owasp/owasp-{rules.owasp_code(r).lower()}", r.owasp] if r.owasp else [])
                        + ([f"external/owasp/owasp-2025-{rules.owasp_code(r, 2025).lower()}", r.owasp2025]
                           if r.owasp2025 else [])
                        + list(r.checklist),
                # code scanning shows this one, not the finding's own severity, so it has to be the earned rating
                "security-severity": record.rated(r).security_score(),
                "precision": "high" if r.id.endswith("-001") else "medium",
            },
            "relationships": [{
                "target": {"id": f"CWE-{c}", "toolComponent": {"name": "CWE"}},
                "kinds": ["superset"],
            } for c in r.all_cwes],
        })

    results = []
    for f in result.findings:
        res = {
            "ruleId": f.rule.id,
            "ruleIndex": rule_index[f.rule.id],
            "level": f.severity.sarif_level(),
            "message": {"text": f.message},
            "locations": [_location(f.file, f.line, f.column)],
            # the same id on every place of one problem; each place stays a result, so that a new one raises an alert
            "correlationGuid": str(uuid.uuid5(uuid.NAMESPACE_OID, cause(f))),
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint(),
                                    "opensastLegacy/v1": f.legacy_fingerprint()},
            "properties": {"severity": f.severity.name, "impact": f.potential.name, "confidence": f.confidence.name,
                           "cwe": f.rule.cwe_id, **{k: v for k, v in f.extra.items() if k != "email"}},
        }
        if f.review:
            res["properties"]["review"] = f.review
        if f.ai:
            res["properties"]["ai"] = f.ai
        if getattr(f, "triage", None):
            # an annotation only: never a SARIF suppression, which upload actions may auto-dismiss
            res["properties"]["opensast"] = {"triage": f.triage}
        if f.suppressed:
            res["suppressions"] = [{"kind": "inSource"}]
        if len(f.trace) > 1:
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": _location(s.file, s.line, s.column, s.message)} for s in f.trace
            ]}]}]
        results.append(res)

    cwes = sorted({c for r in used for c in rules.get(r).all_cwes})
    run_props = {k: v for k, v in (
        ("review", result.review.to_dict() if getattr(result, "review", None) is not None else None),
        ("aiSummary", getattr(result, "ai_summary", None))) if v}
    if getattr(result, "triage", None) is not None or getattr(result, "triage_leads", None):
        run_props["opensast"] = {k: v for k, v in (
            ("triage", result.triage.to_dict() if getattr(result, "triage", None) is not None else None),
            ("aiOnlyLeads", getattr(result, "triage_leads", None) or None)) if v}
    doc = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "OpenSAST",
                "version": __version__,
                "informationUri": "https://cwe.mitre.org/",
                "rules": sarif_rules,
            }},
            "taxonomies": [{
                "name": "CWE",
                "organization": "MITRE",
                "taxa": [{"id": f"CWE-{c}"} for c in cwes],
            }],
            "originalUriBaseIds": {"%SRCROOT%": {"uri": (result.root if "://" in result.root
                                                            else "file://" + result.root).rstrip("/") + "/"}},
            "results": results,
            **({"properties": run_props} if run_props else {}),
            "invocations": [{
                # an analyzer crash means some code was not analysed: say so instead of a clean run
                "executionSuccessful": not any(e.get("kind") == "error" for e in result.errors),
                "toolExecutionNotifications": [_notification(e) for e in result.errors],
            }],
        }],
    }
    return json.dumps(doc, indent=2)
