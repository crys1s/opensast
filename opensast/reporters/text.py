"""Human-readable console report."""
from __future__ import annotations

from .. import record, rules
from ..models import Severity
from ..grouping import entries
from .common import RATING_NOTE, also_at, capped

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m", Severity.INFO: "\033[37m",
}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"


VERIFY_LABEL = {"verified": "VERIFIED (live)", "invalid": "rejected by provider",
                "unknown": "verification inconclusive", "not_checked": "not verified (use --verify)"}


def _secret_line(x: dict) -> str:
    state = x["verification"]
    label = "no live check for this type" if state == "not_checked" and x.get("verifiable") == "no" \
        else VERIFY_LABEL.get(state, state)
    parts = [f"detector: {x['detector']}", f"value: {x['masked']}", label]
    if x.get("verification_detail") and x.get("verifiable") != "no":
        parts[-1] += f" [{x['verification_detail']}]"
    if x.get("commit"):
        parts.append(f"commit {x['commit'][:10]} by {x['author']} on {x['date'][:10]}")
    return " | ".join(parts)


REVIEW_LABEL = {"true_positive": "likely real", "false_positive": "likely false positive", "uncertain": "uncertain",
                "agent_reported": "reported by the agent"}


def _review_lines(r: dict, c) -> list:
    head = f"           review: {REVIEW_LABEL.get(r['verdict'], r['verdict'])} ({r.get('confidence', '?')} confidence)"
    if r.get("cached"):
        head += " [cached]"
    color = {"true_positive": "\033[1;31m", "false_positive": "\033[32m"}.get(r["verdict"], "\033[33m")
    out = [c(color, head)]
    if r.get("reasoning") and r["verdict"] != "agent_reported":
        out.append(f"             {r['reasoning'][:400]}")
    if r.get("attack"):
        out.append(f"             attack: {r['attack'][:300]}")
    if r.get("fix"):
        out.append(f"             suggested fix: {r['fix'][:400]}")
    return out


def _triage_lines(t: dict, c) -> list:
    from .common import found_via_note, triage_head
    out = []
    if t.get("found_via"):
        out.append(c("\033[35m", f"           {found_via_note(t)}"))
    if not t.get("verdict"):
        return out
    color = {"true_positive": "\033[1;31m", "false_positive": "\033[32m"}.get(t["verdict"], "\033[33m")
    out.append(c(color, f"           {triage_head(t)}"))
    if t.get("reason"):
        out.append(f"             {t['reason'][:500]}")
    for e in t.get("evidence", [])[:4]:
        out.append(c(DIM, f"             evidence {e.get('file', '')}:{e.get('line', '')}: {e.get('quote', '')[:160]}"))
        if e.get("engine"):
            out.append(c(DIM, f"               engine: {e['engine'][:200]}"))
    if t.get("fix"):
        out.append(f"             suggested fix: {t['fix'][:400]}")
    return out


def _lead_lines(result, c) -> list:
    from .common import LEADS_NOTE, LEADS_TITLE
    leads = getattr(result, "triage_leads", None) or []
    if not leads:
        return []
    out = ["", c(BOLD, f"{LEADS_TITLE} ({len(leads)})"), c(DIM, LEADS_NOTE)]
    for ld in leads:
        loc = ld["location"]
        out.append(f"  [{ld['kind']}] {ld['title']}  {loc['file']}:{loc['lines'][0]}  ({ld['lead_id']}, needs human)")
        if ld.get("reason"):
            out.append(f"           {ld['reason'][:400]}")
        for e in ld.get("evidence", [])[:3]:
            out.append(c(DIM, f"           evidence {e.get('file', '')}:{e.get('line', '')}: {e.get('quote', '')[:160]}"))
        if ld.get("suggested_rule"):
            out.append(f"           proposed rule: {ld['suggested_rule']} (opensast packs proposals)")
    return out


def render(result, color: bool = False, show_trace: bool = True, **_) -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    out = []
    ai_sum = getattr(result, "ai_summary", None)
    if ai_sum and ai_sum.get("text"):
        out += [c(BOLD, "Summary (AI-written; check it against the findings below)"), ai_sum["text"].strip(), ""]
    current = None
    # Group by file; files with the most severe findings first.
    worst = {}
    shown, places = entries(sorted(result.findings, key=lambda f: (f.file, f.line, f.rule.id)))
    for f in shown:
        worst[f.file] = max(worst.get(f.file, 0), int(f.severity) * 8 + int(f.potential))
    ordered = sorted(shown, key=lambda f: (-worst[f.file], f.file, f.line, f.rule.id))
    for f in ordered:
        if f.file != current:
            current = f.file
            out.append("")
            out.append(c(BOLD, f.file))
        sev = c(COLORS[f.severity], f" {f.severity.name:<8}")
        tag = " [suppressed]" if f.suppressed else ""
        owasp = rules.owasp_code(f.rule)
        if f.rule.owasp2025:
            owasp = (owasp + ":2021, " if owasp else "") + rules.owasp_code(f.rule, 2025) + ":2025"
        out.append(f"  {f.line:>5}:{f.column:<3} {sev} {f.rule.id} {f.rule.name} "
                   f"({f.rule.cwe_id}{', OWASP ' + owasp if owasp else ''}, confidence {f.confidence.name.lower()}){tag}")
        if record.why(f):
            out.append(c(DIM, f"           {record.why(f)}"))
        out.append(f"           {f.message}")
        if f.snippet:
            out.append(c(DIM, f"           > {f.snippet[:160]}"))
        if len(places[id(f)]) > 1:
            out.append(f"           {len(places[id(f)])} places with the same cause. Also at:")
            out.extend(f"             {line}" for line in also_at(f, places[id(f)], 8))
        if show_trace and len(f.trace) > 1:
            out.append(c(DIM, "           data flow:"))
            for i, s in enumerate(f.trace, 1):
                loc = f"{s.file}:{s.line}" if s.file != f.file else f"line {s.line}"
                out.append(c(DIM, f"             {i}. {loc}  {s.message}"))
        if f.extra.get("detector"):
            out.append(c(DIM, "           " + _secret_line(f.extra)))
        if f.review:
            out.extend(_review_lines(f.review, c))
        if getattr(f, "triage", None):
            out.extend(_triage_lines(f.triage, c))
        if f.ai:
            out.append(c("\033[36m", f"           AI: {f.ai['explanation'][:600]}"))
            if f.ai.get("fix"):
                fix = f.ai["fix"].strip().replace("\n", "\n                ")
                out.append(f"             suggested fix: {fix[:1200]}")
        out.append(c(DIM, f"           fix: {f.rule.remediation}"))
    out.extend(_lead_lines(result, c))

    s = result.summary()
    sev = ", ".join(f"{k.lower()}: {v}" for k, v in s["by_severity"].items() if v)
    langs = ", ".join(f"{k} {v}" for k, v in sorted(s["files_by_language"].items()))
    out.append("")
    problems = f" in {s['causes']} entries" if s["causes"] < s["findings"] else ""
    out.append(c(BOLD, f"{s['findings']} finding(s){problems}") + (f" ({sev})" if sev else ""))
    if capped(result.findings):
        out.append(c(DIM, RATING_NOTE))
    unit = "chunk(s)" if any(k == "git commits" for k in s["files_by_language"]) else "file(s)"
    out.append(f"{s['files_scanned']} {unit} scanned [{langs}] in {s['duration_seconds']}s"
               + (f"; {s['suppressed_inline']} suppressed inline" if s["suppressed_inline"] else "")
               + (f"; {s['suppressed_by_baseline']} in baseline" if s["suppressed_by_baseline"] else ""))
    if s.get("by_owasp"):
        out.append("OWASP Top 10: " + ", ".join(f"{k} {v}" for k, v in s["by_owasp"].items()))
    if s.get("by_owasp_2025"):
        out.append("OWASP Top 10:2025: " + ", ".join(f"{k} {v}" for k, v in s["by_owasp_2025"].items()))
    if getattr(result, "review", None) is not None:
        out.append(result.review.line())
    if getattr(result, "ai", None) is not None:
        out.append(result.ai.line())
    if getattr(result, "triage", None) is not None:
        out.append(result.triage.line())
    hidden = getattr(result, "triage_hidden", 0)
    if hidden:
        out.append(f"{hidden} finding(s) hidden by --triage-show (still counted by --fail-on)")
    for e in result.errors:
        out.append(f"{'error' if e.get('kind') == 'error' else 'warning'}: {e['file']}: {e['error']}")
    return "\n".join(out).lstrip("\n") + "\n"
