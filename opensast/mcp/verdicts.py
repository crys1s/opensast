"""What a connected agent decided about findings: ``.opensast/agent-verdicts.jsonl``.

One line per decision, the latest for a finding wins. A verdict is about the code it was given for: ``code`` is a hash of
the trace and the code around each step, and when that changes the verdict no longer applies. Kept apart from
``triage-feedback.jsonl``, which holds what people decided. A verdict never changes a severity or an exit code.
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Dict, Optional

from ..triage import TriageSummary, context
from ..triage.tools import TriageWorkspace

FILE = os.path.join(".opensast", "agent-verdicts.jsonl")
_ANNOTATION = ("verdict", "confidence", "reason", "fix", "evidence", "checklist", "exploitability", "downgrade", "open_inputs")


def load(root: str) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    try:
        with open(os.path.join(root, FILE), encoding="utf-8") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict) and isinstance(e.get("fingerprint"), str) and isinstance(e.get("verdict"), str):
                    out[e["fingerprint"]] = e
    except OSError:
        pass
    return out


def save(root: str, f, code: str, verdict: dict, agent: str) -> dict:
    e = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "fingerprint": f.fingerprint(),
         "code": code, "rule": f.rule.id, "file": f.file, "line": f.line, "agent": agent[:100],
         **{k: verdict[k] for k in _ANNOTATION if verdict.get(k) not in (None, "", [], {})}}
    path = os.path.join(root, FILE)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    return e


def apply(result) -> Optional[TriageSummary]:
    """Put the stored verdicts on the findings of a scan, as AI triage would (``opensast scan --agent-verdicts``)."""
    known = load(result.root if os.path.isdir(result.root) else os.path.dirname(result.root) or ".")
    s = TriageSummary(provider="connected agent")
    agents = set()
    ws = TriageWorkspace(result.root, [(f.file, f.line) for f in result.findings if f.extra.get("detector")])
    routes = context.RouteIndex(getattr(result, "routes", None))
    for f in result.findings:
        e = known.get(f.fingerprint())
        if e is None or f.triage:
            continue
        bundle = context.seed_bundle(f, ws, routes)
        if context.bundle_hash(bundle) != e.get("code"):
            s.not_sent += 1
            continue
        f.triage = {"schema_version": 1, "confidence": 0.0, "reason": "", "evidence": [], "checklist": {}, "fix": "",
                    "exploitability": "", **{k: e[k] for k in _ANNOTATION if k in e}, "model": e.get("agent") or "agent",
                    "finding_id": bundle["finding_id"], "group_size": 1, "status": "investigated", "cost_usd": 0.0, "tool_calls": 0}
        agents.add(f.triage["model"])
        s.groups += 1
        s.findings += 1
        if e["verdict"] in ("true_positive", "false_positive", "needs_human"):
            setattr(s, e["verdict"], getattr(s, e["verdict"]) + 1)
    s.model_fast = ", ".join(sorted(agents)) or "none"
    if s.not_sent:
        s.errors.append(f"{s.not_sent} stored verdict(s) not used: the code changed since")
    return s
