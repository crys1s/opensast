"""Triage Phase 5: human feedback on AI verdicts, and statistics (``opensast triage review|stats``).

* ``opensast triage review REPORT.json FINDING_ID true_positive|false_positive [--note TEXT]``
  records what a human decided about one finding in ``.opensast/triage-feedback.jsonl`` (under
  ``--root``). The finding id is the triage annotation's ``finding_id`` (``f-`` and six hex
  digits), shown in every report. Feedback is keyed by the finding's fingerprint, so it survives
  line moves, and the latest entry for a finding wins.
* ``opensast triage stats REPORT.json [--activity LOG] [--root DIR]`` summarises what triage did:
  verdicts, downgrades by reason, escalations and reversals, findings not investigated, per rule;
  tool use and cost; and, where a human gave feedback, how often the AI agreed (the start of the
  accuracy measurement the blueprint asks for). With ``--activity`` (an ``--activity-log`` file) it
  adds model calls, tokens and time.

Feedback never changes a finding or the exit code; it is a record for measurement.
"""
from __future__ import annotations

import collections
import datetime
import json
import os
from typing import Dict, List, Optional

DISPOSITIONS = ("true_positive", "false_positive")
FEEDBACK_FILE = os.path.join(".opensast", "triage-feedback.jsonl")


def _findings(report: str) -> List[dict]:
    with open(report, encoding="utf-8") as fh:
        return json.load(fh).get("findings", [])


def feedback_path(root: str) -> str:
    return os.path.join(root, FEEDBACK_FILE)


def load_feedback(root: str) -> Dict[str, dict]:
    """fingerprint -> the latest feedback entry."""
    path = feedback_path(root)
    out: Dict[str, dict] = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("fingerprint"):
                out[e["fingerprint"]] = e
    return out


def record(report: str, finding_id: str, disposition: str, root: str = ".", note: str = "",
           reviewer: str = "") -> dict:
    """Append one human disposition; raises ValueError for an unknown id or disposition."""
    if disposition not in DISPOSITIONS:
        raise ValueError(f"disposition must be one of {', '.join(DISPOSITIONS)}")
    match = [f for f in _findings(report) if (f.get("triage") or {}).get("finding_id") == finding_id]
    if not match:
        raise ValueError(f"no triaged finding {finding_id} in {report}")
    f = match[0]
    t = f["triage"]
    entry = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
             "fingerprint": f.get("fingerprint"), "finding_id": finding_id, "rule": f.get("rule_id"),
             "file": f.get("file"), "line": f.get("line"), "disposition": disposition,
             "ai_verdict": t.get("verdict"), "ai_downgrade": t.get("downgrade"), "ai_model": t.get("model"),
             "prompt_version": t.get("prompt_version"), "note": note[:500], "reviewer": reviewer[:100]}
    path = feedback_path(root)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


def stats(report: str, root: str = ".", activity_log: Optional[str] = None) -> dict:
    fs = _findings(report)
    tri = [f for f in fs if f.get("triage")]
    reps = [f for f in tri if not f["triage"].get("group_rep")]       # one per group: what the model saw
    c = collections.Counter
    out: dict = {"findings": len(fs), "triaged_findings": len(tri), "groups": len(reps)}
    out["verdicts"] = dict(c(f["triage"]["verdict"] for f in reps))
    out["downgrades"] = dict(c(f["triage"]["downgrade"] for f in reps if f["triage"].get("downgrade")))
    out["not_investigated"] = sum(1 for f in reps if f["triage"].get("status") == "not_investigated")
    out["escalated"] = sum(1 for f in reps if f["triage"].get("escalated"))
    out["reversed"] = sum(1 for f in reps if f["triage"].get("reversed"))
    out["cache_hits"] = sum(1 for f in reps if f["triage"].get("cache_hit"))
    out["cost_usd"] = round(sum(f["triage"].get("cost_usd", 0.0) for f in reps), 4)
    out["tool_calls"] = sum(f["triage"].get("tool_calls", 0) for f in reps)
    out["tools"] = dict(c(u.get("tool") for f in reps for u in f["triage"].get("tools_used", [])))
    per_rule = collections.defaultdict(c)
    for f in reps:
        per_rule[f.get("rule_id")][f["triage"]["verdict"]] += 1
    out["per_rule"] = {r: dict(v) for r, v in sorted(per_rule.items())}
    fb = load_feedback(root)
    agree = c()
    for f in tri:
        e = fb.get(f.get("fingerprint"))
        if not e:
            continue
        ai = f["triage"]["verdict"]
        if ai == "needs_human":
            agree["ai_deferred"] += 1
        elif ai == e["disposition"]:
            agree["agreed"] += 1
        else:
            agree["disagreed"] += 1
            agree[f"ai_{ai}_human_{e['disposition']}"] += 1
    if agree:
        decided = agree["agreed"] + agree["disagreed"]
        out["feedback"] = dict(agree, reviewed=sum(agree[k] for k in ("agreed", "disagreed", "ai_deferred")),
                               agreement=round(agree["agreed"] / decided, 3) if decided else None)
    if activity_log:
        calls = c()
        tokens = c()
        seconds = 0.0
        with open(activity_log, encoding="utf-8") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("event") == "model.call":
                    calls[e.get("model")] += 1
                    tokens["input"] += e.get("input_tokens", 0)
                    tokens["output"] += e.get("output_tokens", 0)
                    tokens["cache_read"] += e.get("cache_read", 0)
                    seconds += e.get("seconds", 0.0)
        out["activity"] = {"model_calls": dict(calls), "tokens": dict(tokens), "model_seconds": round(seconds, 1)}
    return out


def render(s: dict) -> str:
    lines = [f"{s['findings']} finding(s), {s['triaged_findings']} triaged in {s['groups']} group(s)"]
    v = s["verdicts"]
    lines.append("verdicts: " + ", ".join(f"{k} {n}" for k, n in sorted(v.items())) if v else "verdicts: none")
    if s["downgrades"]:
        lines.append("downgraded to needs_human: " + ", ".join(f"{k} {n}" for k, n in
                                                               sorted(s["downgrades"].items(), key=lambda kv: -kv[1])))
    lines.append(f"escalated {s['escalated']}, reversed {s['reversed']}, not investigated {s['not_investigated']}, "
                 f"cache hits {s['cache_hits']}")
    lines.append(f"tool calls {s['tool_calls']}" + (": " + ", ".join(f"{k} {n}" for k, n in
                                                                  sorted(s["tools"].items(), key=lambda kv: -kv[1]))
                                                     if s["tools"] else "") + f"; cost ${s['cost_usd']:.4f}")
    if s.get("feedback"):
        fb = s["feedback"]
        agr = "n/a" if fb["agreement"] is None else f"{fb['agreement']:.0%}"
        lines.append(f"human feedback on {fb['reviewed']} finding(s): AI agreed {fb.get('agreed', 0)}, disagreed "
                     f"{fb.get('disagreed', 0)}, deferred {fb.get('ai_deferred', 0)} (agreement {agr})")
    if s.get("activity"):
        a = s["activity"]
        lines.append(f"model calls {sum(a['model_calls'].values())} ({', '.join(f'{m} {n}' for m, n in a['model_calls'].items())}); "
                     f"tokens in {a['tokens'].get('input', 0):,}, out {a['tokens'].get('output', 0):,}, cache read "
                     f"{a['tokens'].get('cache_read', 0):,}; {a['model_seconds']} s waiting on models")
    if s["per_rule"]:
        lines.append("per rule:")
        for r, cnt in s["per_rule"].items():
            lines.append(f"  {r:22} " + ", ".join(f"{k} {n}" for k, n in sorted(cnt.items())))
    return "\n".join(lines)
