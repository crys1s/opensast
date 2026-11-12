"""Markdown report: readable as plain text, renders on GitHub, GitLab and in most editors.
Suits pull-request comments (``opensast scan . -f markdown -o report.md``)."""
from __future__ import annotations

from .. import __version__, rules
from .common import SEVERITY_ORDER, VERDICT_LABEL, by_file, generated_at, owasp_label


def _code(text: str) -> str:
    """A fenced block that the code itself cannot close."""
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render(result, **_) -> str:
    s = result.summary()
    out = ["# OpenSAST report", "",
           f"**Target:** `{result.root}`  ",
           f"**Scanned:** {s['files_scanned']} file(s) in {s['duration_seconds']} s · **Generated:** {generated_at()} · "
           f"OpenSAST {__version__}", ""]
    ai = getattr(result, "ai_summary", None)
    if ai and ai.get("text"):
        out += ["## Summary (AI-written)", "", ai["text"].strip(), "",
                f"<sub>Written by {ai.get('model', 'a language model')} from the findings below; check it against "
                f"them.</sub>", ""]
    out += ["## Findings by severity", "", "| Severity | Findings |", "|---|---:|"]
    out += [f"| {sev.name.title()} | {s['by_severity'].get(sev.name, 0)} |" for sev in SEVERITY_ORDER]
    out += [f"| **Total** | **{s['findings']}** |", ""]
    if s.get("by_owasp"):
        out += ["## OWASP Top 10 (2021)", "", "| Category | Findings |", "|---|---:|"]
        out += [f"| {_cell(owasp_label(k))} | {v} |" for k, v in s["by_owasp"].items()]
        out.append("")
    if s.get("by_owasp_2025"):
        out += ["## OWASP Top 10 (2025)", "", "| Category | Findings |", "|---|---:|"]
        out += [f"| {_cell(owasp_label(k, 2025))} | {v} |" for k, v in s["by_owasp_2025"].items()]
        out.append("")
    review = getattr(result, "review", None)
    if review is not None:
        out += ["## Agentic review", "", review.line(), ""]
    if not result.findings:
        out += ["## Findings", "", "No findings.", ""]
    else:
        out += ["## Findings", ""]
        for path, fs in by_file(result.findings).items():
            out += [f"### `{path}`", ""]
            for f in fs:
                tag = " _(suppressed)_" if f.suppressed else ""
                owasp = rules.owasp_code(f.rule)
                out += [f"#### {f.severity.name.title()}: {f.rule.name} — line {f.line}{tag}", "",
                        f"`{f.rule.id}` · [{f.rule.cwe_id}](https://cwe.mitre.org/data/definitions/{f.rule.cwe}.html)"
                        + (f" · OWASP {owasp}" if owasp else "")
                        + (f" · {', '.join(f.rule.checklist)}" if f.rule.checklist else "")
                        + f" · confidence {f.confidence.name.lower()}", "",
                        f.message, ""]
                if f.snippet:
                    out += [_code(f.snippet), ""]
                if len(f.trace) > 1:
                    out.append("**Data flow**")
                    out.append("")
                    for i, st in enumerate(f.trace, 1):
                        loc = f"{st.file}:{st.line}" if st.file != f.file else f"line {st.line}"
                        out.append(f"{i}. `{loc}` {st.message}")
                    out.append("")
                if f.review:
                    r = f.review
                    out += [f"**Review:** {VERDICT_LABEL.get(r['verdict'], r['verdict'])} "
                            f"({r.get('confidence', '?')} confidence). {r.get('reasoning', '')}".rstrip(), ""]
                    if r.get("attack"):
                        out += [f"**How it is exploited:** {r['attack']}", ""]
                    if r.get("fix"):
                        out += [f"**Suggested fix (review):** {r['fix']}", ""]
                ai_f = getattr(f, "ai", None)
                if ai_f:
                    if ai_f.get("explanation"):
                        out += [f"**Explanation (AI):** {ai_f['explanation']}", ""]
                    if ai_f.get("fix"):
                        out += ["**Suggested fix (AI):**", "", ai_f["fix"].strip(), ""]
                out += [f"**Fix:** {f.rule.remediation}", ""]
    if result.errors:
        out += ["## Files not fully analysed", "", "| File | Problem |", "|---|---|"]
        out += [f"| `{_cell(e['file'])}` | {_cell(e['error'])} |" for e in result.errors]
        out.append("")
    return "\n".join(out)
