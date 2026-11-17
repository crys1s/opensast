"""HTML report: one self-contained page (no external files, scripts or fonts), so it opens
offline, can be attached to a ticket and is safe to archive. Every value from the scanned code
is HTML-escaped; the small inline script only filters the list and the page works without it.
"""
from __future__ import annotations

import html
import json

from .. import __version__, rules
from . import json_report
from .common import (COVERAGE_NOTE, COVERAGE_TITLE, LEADS_NOTE, LEADS_TITLE, SEVERITY_ORDER, TRIAGE_LABEL,
                     VERDICT_LABEL, by_file, found_via_note, generated_at, owasp_label, split_tier, triage_head)

CSS = """
:root{--bg:#fbfbfa;--fg:#1d1d1f;--muted:#6b6b70;--line:#e3e3e0;--card:#fff;--code:#f4f4f2;
--crit:#9b1c1c;--high:#c2410c;--med:#a16207;--low:#2563a8;--info:#5b5b66;--ok:#1f7a4d}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--fg:#e8e8ea;--muted:#9a9aa2;--line:#2c2c31;--card:#1b1b1f;
--code:#222227;--crit:#f87171;--high:#fb923c;--med:#facc15;--low:#7cb3f2;--info:#a1a1aa;--ok:#4ade80}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 12px}h3{font-size:15px;margin:24px 0 8px;
font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all}
.meta{color:var(--muted);font-size:13px}.meta code{font-size:12px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-top:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile b{display:block;font-size:24px;font-variant-numeric:tabular-nums}.tile span{color:var(--muted);font-size:13px}
.sev-CRITICAL{--c:var(--crit)}.sev-HIGH{--c:var(--high)}.sev-MEDIUM{--c:var(--med)}.sev-LOW{--c:var(--low)}
.sev-INFO{--c:var(--info)}.tile.sev b{color:var(--c)}
.badge{display:inline-block;min-width:74px;text-align:center;font-size:11px;font-weight:600;letter-spacing:.04em;
padding:2px 8px;border-radius:999px;color:var(--c);border:1px solid var(--c)}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{text-align:left;padding:6px 8px;
border-bottom:1px solid var(--line)}td.n{text-align:right;font-variant-numeric:tabular-nums}
.controls{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0 4px}.controls input,.controls select{font:inherit;
padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg)}
.controls input{flex:1;min-width:200px}
details.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:8px;
margin:8px 0;padding:0}details.f>summary{cursor:pointer;padding:10px 14px;list-style:none;display:flex;gap:10px;
align-items:baseline;flex-wrap:wrap}details.f>summary::-webkit-details-marker{display:none}
.f .title{font-weight:600}.f .where{color:var(--muted);font-size:13px;font-family:ui-monospace,Menlo,Consolas,monospace}
.f .body{padding:0 14px 14px}.f .tags{color:var(--muted);font-size:12px;margin-bottom:8px}
pre{background:var(--code);border-radius:6px;padding:10px 12px;overflow:auto;font-size:13px;margin:8px 0}
ol.flow{margin:6px 0 0;padding-left:22px;font-size:13px}ol.flow code{font-size:12px}
.box{border-radius:6px;padding:8px 12px;margin:10px 0;background:var(--code);font-size:14px}
.box .k{font-weight:600}.v-true_positive{border-left:3px solid var(--crit)}.v-false_positive{border-left:3px solid var(--ok)}
.v-uncertain,.v-agent_reported,.v-needs_human{border-left:3px solid var(--med)}.ai{border-left:3px solid var(--low)}
.supp{opacity:.6}.note{color:var(--muted);font-size:12px}.summary-ai{background:var(--card);border:1px solid var(--line);
border-radius:10px;padding:14px 16px;white-space:pre-wrap}footer{margin-top:40px;color:var(--muted);font-size:12px}
a{color:var(--low)}
"""

# The JSON report, embedded so the page can be read back (opensast compare REPORT.html); a data block, never run.
DATA_ID = "opensast-data"

JS = """
(function(){var q=document.getElementById('q'),s=document.getElementById('sev'),n=document.getElementById('shown');
function run(){var t=q.value.toLowerCase(),v=s.value,k=0;document.querySelectorAll('details.f').forEach(function(d){
var ok=(!v||d.dataset.sev===v)&&(!t||d.dataset.text.indexOf(t)>=0);d.style.display=ok?'':'none';if(ok)k++;});
document.querySelectorAll('section.file').forEach(function(sec){var any=sec.querySelector('details.f:not([style*="none"])');
sec.style.display=any?'':'none';});n.textContent=k;}q.addEventListener('input',run);s.addEventListener('change',run);
document.getElementById('expand').addEventListener('click',function(){document.querySelectorAll('details.f').forEach(
function(d){if(d.style.display!=='none')d.open=true;});});})();
"""


def e(x) -> str:
    return html.escape(str(x), quote=True)


def _triage_box(t: dict) -> str:
    box = []
    if t.get("found_via"):
        box.append(f'<div class="box v-needs_human">{e(found_via_note(t))}</div>')
    if t.get("verdict"):
        b = [f'<div class="box v-{e(t["verdict"])}"><span class="k">{e(triage_head(t))}</span>']
        if t.get("reason"):
            b.append(f"<div>{e(t['reason'])}</div>")
        if t.get("evidence"):
            b.append("<ul>" + "".join(f"<li><code>{e(x.get('file', ''))}:{e(x.get('line', ''))}</code> "
                                      f"<code>{e(x.get('quote', ''))}</code>"
                                      + (f" <em>engine: {e(x['engine'])}</em>" if x.get("engine") else "") + "</li>"
                                      for x in t["evidence"][:4]) + "</ul>")
        if t.get("fix"):
            b.append(f"<div><span class='k'>Suggested fix:</span></div><pre><code>{e(t['fix'])}</code></pre>")
        box.append("".join(b) + "</div>")
    return "".join(box)


def _leads(leads) -> str:
    items = []
    for ld in leads:
        loc = ld["location"]
        ev = "".join(f"<li><code>{e(x.get('file', ''))}:{e(x.get('line', ''))}</code> <code>{e(x.get('quote', ''))}</code></li>"
                     for x in ld.get("evidence", [])[:3])
        items.append(f'<div class="box v-needs_human"><span class="k">{e(ld["title"])}</span> '
                     f'<span class="where">{e(loc["file"])}:{loc["lines"][0]}</span> '
                     f'<span class="note">{e(ld["lead_id"])} · {e(ld["kind"])} · needs human</span>'
                     + (f"<div>{e(ld['reason'])}</div>" if ld.get("reason") else "")
                     + (f"<ul>{ev}</ul>" if ev else "")
                     + (f"<div class='note'>proposed rule {e(ld['suggested_rule'])} (opensast packs proposals)</div>"
                        if ld.get("suggested_rule") else "") + "</div>")
    return (f'<h2>{e(LEADS_TITLE)} ({len(leads)}), not counted by --fail-on</h2><div class="note">{e(LEADS_NOTE)}</div>'
            + "".join(items))


def _finding(f) -> str:
    t = getattr(f, "triage", None) or {}
    owasp = rules.owasp_code(f.rule)
    text = " ".join([f.file, f.rule.id, f.rule.name, f.rule.cwe_id, f.message]).lower()
    parts = [f'<details class="f sev-{f.severity.name}{" supp" if f.suppressed else ""}" data-sev="{f.severity.name}" '
             f'data-text="{e(text)}">',
             f'<summary><span class="badge">{f.severity.name}</span><span class="title">{e(f.rule.name)}</span>'
             f'<span class="where">line {f.line}</span>'
             + ('<span class="note">suppressed</span>' if f.suppressed else "")
             + (f'<span class="note">review: {e(VERDICT_LABEL.get(f.review["verdict"], f.review["verdict"]))}</span>'
                if f.review else "")
             + (f'<span class="note">AI: {e(TRIAGE_LABEL.get(t["verdict"], t["verdict"]))}</span>'
                if t.get("verdict") else "")
             + ('<span class="note">via proposed rule</span>' if t.get("found_via") else "") + "</summary>",
             '<div class="body">',
             f'<div class="tags">{e(f.rule.id)} · <a href="https://cwe.mitre.org/data/definitions/{f.rule.cwe}.html" '
             f'rel="noopener noreferrer">{e(f.rule.cwe_id)}</a>' + (f" · OWASP {e(owasp)}" if owasp else "")
             + (f" · {e(', '.join(f.rule.checklist))}" if f.rule.checklist else "")
             + f" · confidence {e(f.confidence.name.lower())}</div>",
             f"<div>{e(f.message)}</div>"]
    if f.snippet:
        parts.append(f"<pre><code>{e(f.snippet)}</code></pre>")
    if len(f.trace) > 1:
        items = []
        for st in f.trace:
            loc = f"{st.file}:{st.line}" if st.file != f.file else f"line {st.line}"
            items.append(f"<li><code>{e(loc)}</code> {e(st.message)}</li>")
        parts.append('<div class="k">Data flow</div><ol class="flow">' + "".join(items) + "</ol>")
    if f.review:
        r = f.review
        box = [f'<div class="box v-{e(r["verdict"])}"><span class="k">Review: '
               f'{e(VERDICT_LABEL.get(r["verdict"], r["verdict"]))}</span> ({e(r.get("confidence", "?"))} confidence)'
               + (" · cached" if r.get("cached") else "")]
        if r.get("reasoning"):
            box.append(f"<div>{e(r['reasoning'])}</div>")
        if r.get("attack"):
            box.append(f"<div><span class='k'>How it is exploited:</span> {e(r['attack'])}</div>")
        if r.get("fix"):
            box.append(f"<div><span class='k'>Suggested fix:</span></div><pre><code>{e(r['fix'])}</code></pre>")
        parts.append("".join(box) + "</div>")
    if t:
        parts.append(_triage_box(t))
    ai = getattr(f, "ai", None)
    if ai:
        box = ['<div class="box ai"><span class="k">AI explanation</span>'
               + (f" <span class='note'>({e(ai.get('model', ''))})</span>" if ai.get("model") else "")]
        if ai.get("explanation"):
            box.append(f"<div>{e(ai['explanation'])}</div>")
        if ai.get("fix"):
            box.append(f"<div><span class='k'>Suggested fix:</span></div><pre><code>{e(ai['fix'])}</code></pre>")
        parts.append("".join(box) + "</div>")
    parts.append(f"<div><span class='k'>Fix:</span> {e(f.rule.remediation)}</div></div></details>")
    return "".join(parts)


def render(result, **_) -> str:
    s = result.summary()
    tiles = "".join(f'<div class="tile sev sev-{sev.name}"><b>{s["by_severity"].get(sev.name, 0)}</b>'
                    f'<span>{sev.name.title()}</span></div>' for sev in SEVERITY_ORDER)
    tiles = f'<div class="tile"><b>{s["findings"]}</b><span>Findings</span></div>' + tiles + \
        f'<div class="tile"><b>{s["files_scanned"]}</b><span>Files scanned</span></div>'
    body = [f'<main><h1>OpenSAST report</h1><div class="meta">Target <code>{e(result.root)}</code> · '
            f'{e(generated_at())} · {s["duration_seconds"]} s · OpenSAST {e(__version__)}</div>',
            f'<div class="tiles">{tiles}</div>']
    ai = getattr(result, "ai_summary", None)
    if ai and ai.get("text"):
        body.append(f'<h2>Summary</h2><div class="summary-ai">{e(ai["text"].strip())}</div>'
                    f'<div class="note">Written by {e(ai.get("model", "a language model"))} from the findings below; '
                    f'check it against them.</div>')
    review = getattr(result, "review", None)
    if review is not None:
        body.append(f'<h2>Agentic review</h2><div class="box">{e(review.line())}</div>')
    triage = getattr(result, "triage", None)
    if triage is not None:
        body.append(f'<h2>AI triage</h2><div class="box">{e(triage.line())}</div><div class="note">Annotations only: '
                    "the engine's findings, severities and exit code are unchanged.</div>")
    tables = []
    if s.get("by_owasp"):
        rows = "".join(f"<tr><td>{e(owasp_label(k))}</td><td class='n'>{v}</td></tr>" for k, v in s["by_owasp"].items())
        tables.append(f"<div><h2>OWASP Top 10 (2021)</h2><table>{rows}</table></div>")
    if s.get("by_owasp_2025"):
        rows = "".join(f"<tr><td>{e(owasp_label(k, 2025))}</td><td class='n'>{v}</td></tr>"
                       for k, v in s["by_owasp_2025"].items())
        tables.append(f"<div><h2>OWASP Top 10 (2025)</h2><table>{rows}</table></div>")
    if s.get("by_cwe"):
        top = sorted(s["by_cwe"].items(), key=lambda kv: -kv[1])[:12]
        rows = "".join(f"<tr><td>{e(k)}</td><td class='n'>{v}</td></tr>" for k, v in top)
        tables.append(f"<div><h2>Top CWEs</h2><table>{rows}</table></div>")
    if tables:
        body.append('<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:24px">'
                    + "".join(tables) + "</div>")
    body.append(f'<h2>Findings (<span id="shown">{len(result.findings)}</span>)</h2>')
    if result.findings:
        opts = "".join(f'<option value="{sev.name}">{sev.name.title()}</option>' for sev in SEVERITY_ORDER)
        body.append('<div class="controls"><input id="q" type="search" placeholder="Filter by file, rule, CWE or text">'
                    f'<select id="sev"><option value="">All severities</option>{opts}</select>'
                    '<button id="expand" type="button" style="font:inherit;padding:6px 12px;border-radius:8px;'
                    'border:1px solid var(--line);background:var(--card);color:var(--fg)">Expand all</button></div>')
        main, coverage = split_tier(result.findings)
        for path, fs in by_file(main).items():
            body.append(f'<section class="file"><h3>{e(path)}</h3>' + "".join(_finding(f) for f in fs) + "</section>")
        if coverage:
            body.append(f'<h2>{e(COVERAGE_TITLE)} ({len(coverage)})</h2><div class="note">{e(COVERAGE_NOTE)}</div>')
            for path, fs in by_file(coverage).items():
                body.append(f'<section class="file"><h3>{e(path)}</h3>' + "".join(_finding(f) for f in fs)
                            + "</section>")
    else:
        body.append("<p>No findings.</p>")
    if getattr(result, "triage_leads", None):
        body.append(_leads(result.triage_leads))
    if result.errors:
        rows = "".join(f"<tr><td><code>{e(x['file'])}</code></td><td>{e(x['error'])}</td></tr>" for x in result.errors)
        body.append(f"<h2>Files not fully analysed</h2><table>{rows}</table>")
    body.append(f"<footer>Generated by OpenSAST {e(__version__)}. Findings are leads to review, not a verdict on the "
                f"code's security.</footer></main>")
    data = json.dumps(json.loads(json_report.render(result)), separators=(",", ":")).replace("<", "\\u003c")
    body.append(f'<script type="application/json" id="{DATA_ID}">{data}</script>')
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
            "content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' "
            "content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">"
            f"<title>OpenSAST report: {e(result.root)}</title><style>{CSS}</style></head><body>"
            + "".join(body) + f"<script>{JS}</script></body></html>\n")
