"""The seed bundle for one finding group: what the engine knows, as data.

The rule, CWE and sink kind; the trace hops with the code at each hop (a few lines of padding,
secret lines withheld by the workspace); the engine's notes; and the HTTP route and guards when
the trace starts or ends inside a route handler. Nothing else is sent up front: the agent asks
for more through the tools.
"""
from __future__ import annotations

import hashlib
import re
from typing import List, Optional

from .. import rules
from ..models import Confidence, Finding
from . import prompts

SCHEMA_VERSION = 1
PADDING = 3
MAX_CODE_CHARS = 1800
SINK_KIND = {rule_id: kind for kind, rule_id in rules.TAINT_RULE_FOR.items()}
_VAR = re.compile(r"(?:assigned to|passed as|stored into|appended to|added to|into)\s+'?([\w.$\[\]]+)'?")
_SINK = re.compile(r"^sink:\s*(.+?)\s*$")
_FLOWS = re.compile(r"flows into (.+?) without")
_LINENO = re.compile(r"^\s*\d+\s{2}", re.M)


def sink_kind(rule) -> str:
    return SINK_KIND.get(rule.id, rule.category)


def finding_id(f: Finding) -> str:
    return "f-" + f.fingerprint()[:6]


class RouteIndex:
    """Which route handler a file and line belong to (from the engine's route inventory)."""

    def __init__(self, inventory):
        self.inv = inventory
        self.spans = []
        for r in (inventory.routes if inventory is not None else []):
            if r.body is not None and r.body_file:
                self.spans.append((r.body_file, r.body_line, r.body_line + r.body.count("\n"), r))

    def at(self, file: str, line: int):
        best = None
        for f, a, b, r in self.spans:
            if f == file and a <= line <= b and (best is None or b - a < best[1] - best[0]):
                best = (a, b, r)
        return best[2] if best else None

    def describe(self, r) -> dict:
        guards = list(r.guards)
        out = {"method": r.method, "path": r.path, "guards": guards, "framework": r.framework,
               "handler": r.handler, "file": r.file, "line": r.line}
        if r.public:
            out["public"] = r.public
        return out


def hops(f: Finding) -> List[dict]:
    """Trace steps with a role; the finding's own location is the sink hop."""
    steps = list(f.trace)
    out = []
    for i, s in enumerate(steps):
        role = "source" if i == 0 and s.message.startswith("source") and len(steps) > 1 else "step"
        out.append({"role": role, "file": s.file, "line": s.line, "message": s.message})
    if out and (out[-1]["file"], out[-1]["line"]) == (f.file, f.line):
        out[-1]["role"] = "sink"
    else:
        out.append({"role": "sink", "file": f.file, "line": f.line, "message": f"sink: {f.message}"})
    return out


def _code(ws, file: str, line: int, pad: int) -> str:
    text = ws.read_file(file, max(1, line - pad), line + pad)
    if text.startswith("error:"):
        return text
    text = text.split("\n", 1)[1] if "\n" in text else ""
    text = re.sub(r"\n\(file has \d+ lines; read more with start=\d+\)$", "", text)
    return text[:MAX_CODE_CHARS]


def seed_bundle(f: Finding, ws, routes: Optional[RouteIndex], group_size: int = 1, pad: int = PADDING) -> dict:
    trace = []
    for n, h in enumerate(hops(f)):
        hop = {"hop": n, "role": h["role"], "file": h["file"], "lines": [max(1, h["line"] - pad), h["line"] + pad],
               "line": h["line"], "note": h["message"], "code": _code(ws, h["file"], h["line"], pad)}
        m = _VAR.search(h["message"])
        if m and h["role"] != "sink":
            hop["var"] = m.group(1)
        if h["role"] == "sink":
            s = _SINK.match(h["message"]) or _FLOWS.search(f.message)
            if s:
                hop["call"] = s.group(1)
        trace.append(hop)
    notes = [f"engine message: {f.message}"]
    if len(f.trace) > 1:
        notes.append("no sanitiser on the path according to the model packs")
        if f.confidence < Confidence.HIGH:
            notes.append("the value passed through a call no pack models, so the engine lowered its confidence")
    else:
        notes.append("pattern match: there is no data-flow trace; check whether an attacker controls the value")
    notes.append(f"engine confidence: {f.confidence.name.lower()}")
    if f.scope:
        notes.append(f"enclosing function: {f.scope}")
    via = (f.triage or {}).get("found_via")
    if via:
        notes.append(f"found via proposed rule {via} (not yet approved by a human)")
    bundle = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": finding_id(f),
        "group_size": group_size,
        "rule": {"id": f.rule.id, "name": f.rule.name, "cwe": f.rule.cwe_id, "severity": f.potential.name.lower(),
                 "sink_kind": sink_kind(f.rule), "checklist": prompts.checklist_for(f.rule)},
        "location": {"file": f.file, "line": f.line},
        "trace": trace,
        "engine_notes": notes,
    }
    route = None
    if routes is not None:
        for h in (trace[0], trace[-1]):
            r = routes.at(h["file"], h["line"])
            if r is not None:
                route = routes.describe(r)
                break
        if route is None and f.extra.get("route"):
            method, _, path = f.extra["route"].partition(" ")
            route = {"method": method, "path": path, "guards": []}
    if route is not None:
        bundle["route"] = route
    return bundle


def bundle_text(bundle: dict) -> str:
    """Everything quotable in a bundle, for the evidence check."""
    parts = [h.get("code", "") for h in bundle["trace"]] + [h.get("note", "") for h in bundle["trace"]]
    parts += bundle.get("engine_notes", [])
    return "\n".join(parts)


def bundle_hash(bundle: dict) -> str:
    """What the verdict depends on: the code at the hops, the trace and the route (not the ids)."""
    import json
    stable = {k: v for k, v in bundle.items() if k not in ("finding_id", "group_size")}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode("utf-8")).hexdigest()


def rule_version(rule) -> str:
    raw = f"{rule.id}|{rule.name}|{rule.cwe}|{rule.cwes}|{int(rule.severity)}|{rule.description}|{rule.remediation}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def strip_line_numbers(text: str) -> str:
    return _LINENO.sub("", text)


def seed_message(bundle: dict, max_tool_calls: int, prior: str = "") -> str:
    import json
    text = ("Finding group to triage (seed bundle from the engine):\n" + json.dumps(bundle, indent=1) +
            f"\n\nYou may make at most {max_tool_calls} tool call(s) in total. Answer checklist "
            f"{bundle['rule']['checklist']}. Then call submit_verdict.")
    if prior:
        text += "\n\n" + prior
    return text
