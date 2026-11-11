"""Human-readable console report."""
from __future__ import annotations

from .. import rules
from ..models import Severity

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


def render(result, color: bool = False, show_trace: bool = True, **_) -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    out = []
    current = None
    # Group by file; files with the most severe findings first.
    worst = {}
    for f in result.findings:
        worst[f.file] = max(worst.get(f.file, 0), int(f.severity))
    ordered = sorted(result.findings, key=lambda f: (-worst[f.file], f.file, f.line, f.rule.id))
    for f in ordered:
        if f.file != current:
            current = f.file
            out.append("")
            out.append(c(BOLD, f.file))
        sev = c(COLORS[f.severity], f" {f.severity.name:<8}")
        tag = " [suppressed]" if f.suppressed else ""
        owasp = rules.owasp_code(f.rule)
        out.append(f"  {f.line:>5}:{f.column:<3} {sev} {f.rule.id} {f.rule.name} "
                   f"({f.rule.cwe_id}{', OWASP ' + owasp if owasp else ''}, confidence {f.confidence.name.lower()}){tag}")
        out.append(f"           {f.message}")
        if f.snippet:
            out.append(c(DIM, f"           > {f.snippet[:160]}"))
        if show_trace and len(f.trace) > 1:
            out.append(c(DIM, "           data flow:"))
            for i, s in enumerate(f.trace, 1):
                loc = f"{s.file}:{s.line}" if s.file != f.file else f"line {s.line}"
                out.append(c(DIM, f"             {i}. {loc}  {s.message}"))
        if f.extra.get("detector"):
            out.append(c(DIM, "           " + _secret_line(f.extra)))
        out.append(c(DIM, f"           fix: {f.rule.remediation}"))

    s = result.summary()
    sev = ", ".join(f"{k.lower()}: {v}" for k, v in s["by_severity"].items() if v)
    langs = ", ".join(f"{k} {v}" for k, v in sorted(s["files_by_language"].items()))
    out.append("")
    out.append(c(BOLD, f"{s['findings']} finding(s)") + (f" ({sev})" if sev else ""))
    unit = "chunk(s)" if any(k == "git commits" for k in s["files_by_language"]) else "file(s)"
    out.append(f"{s['files_scanned']} {unit} scanned [{langs}] in {s['duration_seconds']}s"
               + (f"; {s['suppressed_inline']} suppressed inline" if s["suppressed_inline"] else "")
               + (f"; {s['suppressed_by_baseline']} in baseline" if s["suppressed_by_baseline"] else ""))
    if s.get("by_owasp"):
        out.append("OWASP Top 10: " + ", ".join(f"{k} {v}" for k, v in s["by_owasp"].items()))
    for e in result.errors:
        out.append(f"{'error' if e.get('kind') == 'error' else 'warning'}: {e['file']}: {e['error']}")
    return "\n".join(out).lstrip("\n") + "\n"
