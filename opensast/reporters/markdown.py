"""Markdown report: readable as plain text, renders on GitHub, GitLab and in most editors.
Suits pull-request comments (``opensast scan . -f markdown -o report.md``)."""
from __future__ import annotations

from .. import __version__, record, rules
from ..grouping import entries
from .common import (also_at, COVERAGE_NOTE, COVERAGE_TITLE, LEADS_NOTE, LEADS_TITLE, RATING_NOTE, SEVERITY_ORDER, VERDICT_LABEL, by_file, capped,
                     found_via_note, generated_at, ordered, owasp_label, split_tier, triage_head)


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
    if s["causes"] < s["findings"]:
        out += [f"Shown as {s['causes']} entries: findings with the same cause are listed once, with their places.", ""]
    if capped(result.findings):
        out += [f"<sub>{RATING_NOTE}</sub>", ""]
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
    triage = getattr(result, "triage", None)
    if triage is not None:
        out += ["## AI triage", "", triage.line(), "",
                "<sub>Annotations only: the engine's findings, severities and exit code are unchanged.</sub>", ""]
    if not result.findings:
        out += ["## Findings", "", "No findings.", ""]
    else:
        out += ["## Findings", ""]
        shown, places = entries(ordered(result.findings))
        main, coverage = split_tier(shown)
        groups = [(path, fs, False) for path, fs in by_file(main).items()] + \
                 [(path, fs, i == 0) for i, (path, fs) in enumerate(by_file(coverage).items())]
        for path, fs, first_coverage in groups:
            if first_coverage:
                out += [f"## {COVERAGE_TITLE} ({len(coverage)})", "", COVERAGE_NOTE, ""]
            out += [f"### `{path}`", ""]
            for f in fs:
                tag = " _(suppressed)_" if f.suppressed else ""
                owasp = rules.owasp_code(f.rule)
                out += [f"#### {f.severity.name.title()}: {f.rule.name} — line {f.line}{tag}", "",
                        f"`{f.rule.id}` · [{f.rule.cwe_id}](https://cwe.mitre.org/data/definitions/{f.rule.cwe}.html)"
                        + (f" · OWASP {owasp}" if owasp else "")
                        + (f" · {', '.join(f.rule.checklist)}" if f.rule.checklist else "")
                        + f" · confidence {f.confidence.name.lower()}"
                        + (f" · {record.why(f)}" if record.why(f) else ""), "",
                        f.message, ""]
                if f.snippet:
                    out += [_code(f.snippet), ""]
                if len(places[id(f)]) > 1:
                    out += [f"**{len(places[id(f)])} places with the same cause.** Also at:", ""]
                    out += [f"- `{line}`" for line in also_at(f, places[id(f)], 30)] + [""]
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
                t = getattr(f, "triage", None)
                if t and t.get("found_via"):
                    out += [f"**{found_via_note(t)}**", ""]
                if t and t.get("verdict"):
                    out += [f"**{triage_head(t)}.** {t.get('reason', '')}".rstrip(), ""]
                    out += [f"- evidence `{e.get('file', '')}:{e.get('line', '')}`: `{_cell(e.get('quote', ''))[:160]}`"
                            + (f" (engine: {_cell(e['engine'])[:200]})" if e.get("engine") else "")
                            for e in t.get("evidence", [])[:4]]
                    if t.get("evidence"):
                        out.append("")
                    if t.get("fix"):
                        out += [f"**Suggested fix (AI triage):** {t['fix']}", ""]
                ai_f = getattr(f, "ai", None)
                if ai_f:
                    if ai_f.get("explanation"):
                        out += [f"**Explanation (AI):** {ai_f['explanation']}", ""]
                    if ai_f.get("fix"):
                        out += ["**Suggested fix (AI):**", "", ai_f["fix"].strip(), ""]
                out += [f"**Fix:** {f.rule.remediation}", ""]
    leads = getattr(result, "triage_leads", None) or []
    if leads:
        out += [f"## {LEADS_TITLE} (not counted by --fail-on)", "", LEADS_NOTE, ""]
        for ld in leads:
            loc = ld["location"]
            out += [f"#### {ld['title']} — `{loc['file']}:{loc['lines'][0]}`", "",
                    f"`{ld['lead_id']}` · {ld['kind']} · needs human", ""]
            if ld.get("reason"):
                out += [ld["reason"], ""]
            out += [f"- evidence `{e.get('file', '')}:{e.get('line', '')}`: `{_cell(e.get('quote', ''))[:160]}`"
                    for e in ld.get("evidence", [])[:3]]
            if ld.get("suggested_rule"):
                out += [f"- proposed rule `{ld['suggested_rule']}` (see `opensast packs proposals`)"]
            out.append("")
    if result.errors:
        out += ["## Files not fully analysed", "", "| File | Problem |", "|---|---|"]
        out += [f"| `{_cell(e['file'])}` | {_cell(e['error'])} |" for e in result.errors]
        out.append("")
    return "\n".join(out)
