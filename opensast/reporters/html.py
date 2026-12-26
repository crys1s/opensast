"""HTML report: one self-contained page (no external files, scripts or fonts), so it opens
offline, can be attached to a ticket and is safe to archive. Every value from the scanned code
is HTML-escaped. Tabs and the By file / By finding views are CSS only; the small inline script only
filters the lists, and the page works without it.
"""
from __future__ import annotations

import html
import json

from .. import __version__, record, rules
from . import json_report
from ..grouping import entries
from .common import (COVERAGE_NOTE, COVERAGE_TITLE, LEADS_NOTE, LEADS_TITLE, RATING_NOTE, SEVERITY_ORDER, TRIAGE_LABEL,
                     VERDICT_LABEL, also_at, by_file, capped, found_via_note, generated_at, ordered, owasp_label, split_tier, triage_head)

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


TABS_CSS = """
.tabs{margin-top:28px}.tabs>input,.views>input{position:absolute;opacity:0;pointer-events:none}
.tabs>label{display:inline-block;padding:8px 14px;margin:0 4px 0 0;border:1px solid var(--line);border-bottom:none;
border-radius:8px 8px 0 0;background:var(--code);color:var(--muted);cursor:pointer;font-size:14px}
.tabs>input:checked+label{background:var(--card);color:var(--fg);font-weight:600;box-shadow:inset 0 3px 0 var(--low)}
.tabs>input:focus-visible+label,.views>input:focus-visible+label{outline:2px solid var(--low)}
.panel{display:none;border:1px solid var(--line);border-radius:0 8px 8px 8px;background:var(--card);padding:4px 18px 18px}
.panel>h2:first-child{margin-top:18px}
.views{margin-top:10px}.views>label{display:inline-block;padding:4px 12px;border:1px solid var(--line);font-size:13px;
cursor:pointer;color:var(--muted);background:var(--bg)}.views>label.v1{border-radius:999px 0 0 999px}
.views>label.v2{border-radius:0 999px 999px 0;margin-left:-1px}.views>input:checked+label{color:var(--fg);
background:var(--code);font-weight:600}.view{display:none}.vf:checked~.by-file,.vg:checked~.by-group{display:block}
section.group>h3,section.file-sg>h3{font-family:inherit;word-break:normal}section.group>h3 .note{font-weight:400}
.sev-ERROR{--c:var(--high)}.sev-WARNING{--c:var(--med)}.sev-INFO{--c:var(--info)}
.match{color:var(--ok)}.miss{color:var(--crit)}
.controls .btn{font:inherit;padding:6px 12px;border-radius:8px;border:1px solid var(--line);background:var(--card);
color:var(--fg);cursor:pointer}
"""

JS = """
(function(){document.querySelectorAll('.panel').forEach(function(p){var q=p.querySelector('.q'),
s=p.querySelector('.sev'),a=p.querySelector('.ai'),n=p.querySelector('.shown'),x=p.querySelector('.expand'),
c=p.querySelector('.collapse');if(!q)return;
function run(){var t=q.value.toLowerCase(),v=s.value,w=a?a.value:'',k=0;
p.querySelectorAll('.view details.f').forEach(function(d){var ai=d.dataset.ai||'none';
var ok=(!v||d.dataset.sev===v)&&(!t||d.dataset.text.indexOf(t)>=0)&&(!w||(w==='triaged'?ai!=='none':ai===w));
d.style.display=ok?'':'none';if(ok&&d.closest('.by-file'))k++;});p.querySelectorAll('.view section').forEach(function(sec){
sec.style.display=sec.querySelector('details.f:not([style*="none"])')?'':'none';});if(n)n.textContent=k;}
q.addEventListener('input',run);s.addEventListener('change',run);if(a)a.addEventListener('change',run);
x.addEventListener('click',function(){p.querySelectorAll('.view details.f').forEach(function(d){
if(d.style.display!=='none')d.open=true;});});
c.addEventListener('click',function(){p.querySelectorAll('.view details.f').forEach(function(d){d.open=false;});});});})();
"""

AI_FILTERS = (("triaged", "AI triaged"), ("true_positive", "AI: true positive"), ("false_positive", "AI: false positive"),
              ("needs_human", "AI: needs human"), ("none", "Not triaged"))


def _ai_bucket(verdict) -> str:
    """The AI-verdict filter value of a card: true_positive, false_positive, needs_human, or none (not triaged)."""
    if not verdict or verdict == "not_triaged":
        return "none"
    return verdict if verdict in ("true_positive", "false_positive") else "needs_human"


def finding_ai(f) -> str:
    """Triage's verdict, else the older --review verdict."""
    t = getattr(f, "triage", None) or {}
    if t.get("verdict"):
        return _ai_bucket(t["verdict"])
    r = getattr(f, "review", None) or {}
    return _ai_bucket(r.get("verdict") if r.get("verdict") in ("true_positive", "false_positive", "uncertain") else None)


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


def _finding(f, show_file: bool = False, note: str = "", places=()) -> str:
    t = getattr(f, "triage", None) or {}
    owasp = rules.owasp_code(f.rule)
    text = " ".join([*dict.fromkeys(p.file for p in places or [f]), f.rule.id, f.rule.name, f.rule.cwe_id, f.message]).lower()
    where = f"{f.file}:{f.line}" if show_file else f"line {f.line}"
    parts = [f'<details class="f sev-{f.severity.name}{" supp" if f.suppressed else ""}" data-sev="{f.severity.name}" '
             f'data-ai="{finding_ai(f)}" data-text="{e(text)}">',
             f'<summary><span class="badge">{f.severity.name}</span><span class="title">{e(f.rule.name)}</span>'
             f'<span class="where">{e(where)}</span>'
             + (f'<span class="note">impact {f.impact.name.lower()}</span>' if record.why(f) else "")
             + (f'<span class="note">{len(places)} places</span>' if len(places) > 1 else "")
             + ('<span class="note">suppressed</span>' if f.suppressed else "")
             + (f'<span class="note">review: {e(VERDICT_LABEL.get(f.review["verdict"], f.review["verdict"]))}</span>'
                if f.review else "")
             + (f'<span class="note">AI: {e(TRIAGE_LABEL.get(t["verdict"], t["verdict"]))}</span>'
                if t.get("verdict") else "")
             + ('<span class="note">via proposed rule</span>' if t.get("found_via") else "") + note + "</summary>",
             '<div class="body">',
             f'<div class="tags">{e(f.rule.id)} · <a href="https://cwe.mitre.org/data/definitions/{f.rule.cwe}.html" '
             f'rel="noopener noreferrer">{e(f.rule.cwe_id)}</a>' + (f" · OWASP {e(owasp)}" if owasp else "")
             + (f" · {e(', '.join(f.rule.checklist))}" if f.rule.checklist else "")
             + f" · confidence {e(f.confidence.name.lower())}"
             + (f" · {e(record.why(f))}" if record.why(f) else "") + "</div>",
             f"<div>{e(f.message)}</div>"]
    if f.snippet:
        parts.append(f"<pre><code>{e(f.snippet)}</code></pre>")
    if len(places) > 1:
        parts.append(f'<div class="k">{len(places)} places with the same cause. Also at:</div><ul>'
                     + "".join(f"<li><code>{e(line)}</code></li>" for line in also_at(f, places)) + "</ul>")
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


# ---------------------------------------------------------------- tabs, views and controls

def _tabs(tabs) -> str:
    """CSS-only tabs (radio buttons): the page works without its script. tabs: [(id, label, html)]."""
    if not tabs:
        return ""
    heads = "".join(f'<input type="radio" name="tabs" id="tab-{tid}"{" checked" if i == 0 else ""}>'
                    f'<label for="tab-{tid}">{label}</label>' for i, (tid, label, _) in enumerate(tabs))
    css = ",".join(f"#tab-{tid}:checked~#panel-{tid}" for tid, _, _ in tabs) + "{display:block}"
    panels = "".join(f'<div class="panel" id="panel-{tid}">{body}</div>' for tid, _, body in tabs)
    return f'<style>{css}</style><div class="tabs">{heads}{panels}</div>'


def _views(pid: str, by_file: str, by_group: str) -> str:
    return (f'<div class="views"><input type="radio" class="vf" name="view-{pid}" id="view-{pid}-f" checked>'
            f'<label class="v1" for="view-{pid}-f">By file</label>'
            f'<input type="radio" class="vg" name="view-{pid}" id="view-{pid}-g">'
            f'<label class="v2" for="view-{pid}-g">By finding</label>'
            f'<div class="view by-file">{by_file}</div><div class="view by-group">{by_group}</div></div>')


def _ai_select(buckets) -> str:
    """The AI-verdict filter, with counts; empty when nothing in the panel was triaged."""
    counts = {}
    for b in buckets:
        counts[b] = counts.get(b, 0) + 1
    triaged = sum(v for k, v in counts.items() if k != "none")
    if not triaged:
        return ""
    counts["triaged"] = triaged
    opts = "".join(f'<option value="{v}">{e(label)} ({counts[v]})</option>' for v, label in AI_FILTERS if counts.get(v))
    return f'<select class="ai" aria-label="AI verdict"><option value="">All verdicts</option>{opts}</select>'


def _controls(levels, shown: int, what: str = "file, rule, CWE or text", ai_buckets=()) -> str:
    opts = "".join(f'<option value="{e(v)}">{e(v.title())}</option>' for v in levels)
    return ('<div class="controls"><input class="q" type="search" placeholder="Filter by ' + e(what) + '">'
            f'<select class="sev" aria-label="Severity"><option value="">All severities</option>{opts}</select>'
            + _ai_select(ai_buckets)
            + '<button class="expand btn" type="button">Expand all</button>'
            '<button class="collapse btn" type="button">Collapse all</button>'
            f'<span class="note" style="align-self:center"><span class="shown">{shown}</span> shown</span></div>')


def _group_head(title: str, count: int, extra: str = "") -> str:
    return f"<h3>{title} <span class='note'>{count} finding{'s' if count != 1 else ''}{extra}</span></h3>"


def _opensast_views(pid: str, findings, notes=None) -> str:
    """The findings by file (as before) and by finding: one group per rule, most severe first."""
    notes = notes or {}
    findings, places = entries(ordered(findings), notes)
    by_f = "".join(f'<section class="file"><h3>{e(path)}</h3>'
                   + "".join(_finding(f, note=notes.get(id(f), ""), places=places[id(f)]) for f in fs) + "</section>"
                   for path, fs in by_file(findings).items())
    groups = {}
    for f in ordered(findings):
        groups.setdefault(f.rule.id, []).append(f)
    order = sorted(groups.values(), key=lambda fs: (-max(int(f.severity) for f in fs), -max(int(f.potential) for f in fs), -len(fs), fs[0].rule.id))
    by_g = "".join(f'<section class="group">'
                   + _group_head(f"{e(fs[0].rule.name)} <span class='note'>{e(fs[0].rule.id)} · {e(fs[0].rule.cwe_id)}</span>",
                                 sum(len(places[id(f)]) for f in fs))
                   + "".join(_finding(f, show_file=True, note=notes.get(id(f), ""), places=places[id(f)]) for f in fs) + "</section>"
                   for fs in order)
    return _views(pid, by_f, by_g)


def _findings_panel(pid: str, findings, title: str, intro: str = "", notes=None) -> str:
    if not findings:
        return f"<h2>{e(title)}</h2>{intro}<p>No findings.</p>"
    shown = entries(ordered(findings), notes)[0]
    many = f" <span class='note'>in {len(shown)} entries, one per cause</span>" if len(shown) < len(findings) else ""
    return (f"<h2>{e(title)} ({len(findings)}){many}</h2>{intro}"
            + _controls([s.name for s in SEVERITY_ORDER], len(shown), ai_buckets=[finding_ai(f) for f in shown])
            + _opensast_views(pid, findings, notes))


# ---------------------------------------------------------------- Semgrep (opensast compare)

SEMGREP_LEVELS = ("ERROR", "WARNING", "INFO")
WHY_LABEL = {"missing_source": "missing source", "missing_sink": "missing sink", "wrong_sanitiser": "wrong sanitiser",
             "flow_lost": "flow lost", "missing_rule": "missing rule", "unsupported": "unsupported", "other": "other"}


def _short_rule(rule: str) -> str:
    parts = [p for p in str(rule).split(".") if p]
    return parts[-1] if parts else str(rule)


def _cwe_links(cwes) -> str:
    return ", ".join(f'<a href="https://cwe.mitre.org/data/definitions/{int(c)}.html" rel="noopener noreferrer">'
                     f"CWE-{int(c)}</a>" for c in (cwes or [])[:3]) or "no CWE"


def _gap_box(g: dict) -> str:
    bits = [g["verdict"].replace("_", " ")]
    if g.get("why_missed"):
        bits.append(WHY_LABEL.get(g["why_missed"], g["why_missed"]))
    if g.get("engine_confirmed"):
        bits.append("engine-confirmed")
    out = [f'<div class="box v-{e(g["verdict"])}"><span class="k">Gap triage: {e(", ".join(bits))}</span>'
           + (f" <span class='note'>confidence {float(g['confidence']):.2f}</span>" if g.get("confidence") is not None else "")]
    if g.get("downgrade"):
        out.append(f"<div class='note'>downgraded: {e(g['downgrade'])}</div>")
    if g.get("reason"):
        out.append(f"<div>{e(g['reason'])}</div>")
    ev = g.get("evidence") or []
    if ev:
        out.append("<ul>" + "".join(f"<li><code>{e(x.get('file', ''))}:{e(x.get('line', ''))}</code> "
                                    f"<code>{e(x.get('quote', ''))}</code></li>" for x in ev[:4]) + "</ul>")
    for k in ("source", "sink"):
        p = g.get(k) or {}
        if p.get("line"):
            out.append(f"<div><span class='k'>{k.title()}:</span> <code>{e(p.get('file', ''))}:{e(p['line'])}</code> "
                       f"<code>{e(p.get('callee') or p.get('quote', ''))}</code>"
                       + (" <em>unverified</em>" if p.get("unverified") else "") + "</div>")
    if g.get("engine_change"):
        out.append(f"<div><span class='k'>Engine change:</span> {e(g['engine_change'])}</div>")
    if g.get("engine_check"):
        out.append(f"<div class='note'>engine check: {e(g['engine_check'])}</div>")
    if g.get("proposal"):
        out.append(f"<div class='note'>proposed pack entry {e(g['proposal'])}: opensast packs approve {e(g['proposal'])}</div>")
    return "".join(out) + "</div>"


def _sg_card(s: dict, show_file: bool, gap=None) -> str:
    sev = s.get("severity") or "WARNING"
    sev = sev if sev in SEMGREP_LEVELS else "WARNING"
    matched = s.get("opensast") or []
    text = " ".join([s["file"], s["rule"], s.get("message", ""), " ".join(f"cwe-{c}" for c in s.get("cwes") or [])])
    if gap and gap.get("verdict"):
        text += " " + gap["verdict"] + " " + (gap.get("why_missed") or "")
    where = f"{s['file']}:{s['line']}" if show_file else f"line {s['line']}"
    if matched:
        state = '<span class="note match">also OpenSAST: ' + e(", ".join(f"{m['rule']} (line {m['line']})"
                                                                         for m in matched[:3])) + "</span>"
    else:
        state = '<span class="note miss">OpenSAST missed</span>'
    if gap and gap.get("verdict"):
        state += f'<span class="note">AI: {e(gap["verdict"].replace("_", " "))}</span>'
    parts = [f'<details class="f sev-{sev}" data-sev="{sev}" data-ai="{_ai_bucket((gap or {}).get("verdict"))}" '
             f'data-text="{e(text.lower())}">'
             f'<summary><span class="badge">{e(sev)}</span><span class="title">{e(_short_rule(s["rule"]))}</span>'
             f'<span class="where">{e(where)}</span>{state}</summary><div class="body">'
             f'<div class="tags">Semgrep · <code>{e(s["rule"])}</code> · {_cwe_links(s.get("cwes"))}</div>']
    if s.get("message"):
        parts.append(f"<div>{e(s['message'])}</div>")
    if s.get("code"):
        parts.append(f"<pre><code>{e(s['code'])}</code></pre>")
    if matched:
        parts.append("<div class='k'>Matched OpenSAST findings</div><ul>" + "".join(
            f"<li><code>{e(m['rule'])}</code> line {e(m['line'])}"
            + (f" · {e(m['verdict'].replace('_', ' '))}" if m.get("verdict") and m["verdict"] != "not_triaged" else "")
            + "</li>" for m in matched) + "</ul>")
    if gap:
        parts.append(_gap_box(gap))
    parts.append("</div></details>")
    return "".join(parts)


def _sg_views(pid: str, rows, gaps) -> str:
    def gap(s):
        return gaps.get((s["rule"], s["file"], s["line"]))
    files = {}
    for s in rows:
        files.setdefault(s["file"], []).append(s)
    by_f = "".join(f'<section class="file-sg"><h3 style="font-family:ui-monospace,Menlo,Consolas,monospace">{e(path)}</h3>'
                   + "".join(_sg_card(s, False, gap(s)) for s in sorted(rs, key=lambda r: r["line"])) + "</section>"
                   for path, rs in sorted(files.items()))
    groups = {}
    for s in rows:
        groups.setdefault(s["rule"], []).append(s)
    rank = {v: i for i, v in enumerate(SEMGREP_LEVELS)}
    order = sorted(groups.values(), key=lambda rs: (min(rank.get(r.get("severity"), 1) for r in rs), -len(rs), rs[0]["rule"]))
    by_g = "".join('<section class="group">'
                   + _group_head(f"{e(_short_rule(rs[0]['rule']))} <span class='note'>{e(rs[0]['rule'])} · "
                                 f"{_cwe_links(rs[0].get('cwes'))}</span>", len(rs),
                                 f" · {sum(1 for r in rs if not r.get('opensast'))} missed by OpenSAST"
                                 if any(r.get("opensast") for r in rs) else "")
                   + "".join(_sg_card(s, True, gap(s)) for s in sorted(rs, key=lambda r: (r["file"], r["line"])))
                   + "</section>" for rs in order)
    return _views(pid, by_f, by_g)


def _sg_panel(pid: str, title: str, rows, gaps, intro: str = "") -> str:
    if not rows:
        return f"<h2>{e(title)}</h2>{intro}<p>None.</p>"
    buckets = [_ai_bucket((gaps.get((s["rule"], s["file"], s["line"])) or {}).get("verdict")) for s in rows]
    return (f"<h2>{e(title)} ({len(rows)})</h2>{intro}"
            + _controls(SEMGREP_LEVELS, len(rows), "file, Semgrep rule, CWE, message or verdict", buckets)
            + _sg_views(pid, rows, gaps))


def _compare_tabs(result, cmp: dict, semgrep_name: str, delta_md: str):
    """The Semgrep tabs: every Semgrep finding, what OpenSAST missed, and the confirmed true positives Semgrep missed."""
    c = cmp["counts"]
    gt = cmp.get("gap_triage") or {}
    gaps = {(r["semgrep"]["rule"], r["semgrep"]["file"], r["semgrep"]["line"]): r
            for r in gt.get("reviews") or [] if r.get("semgrep")}
    key = lambda r: (r["file"], r["line"], r["rule"])
    everything = sorted(list(cmp.get("semgrep_matched") or []) + list(cmp["semgrep_only"]), key=key)
    src = f" from <code>{e(semgrep_name)}</code>" if semgrep_name else ""
    match_note = (f"A Semgrep finding matches an OpenSAST one in the same file, within {cmp['settings']['tolerance']} "
                  "lines (OpenSAST's data-flow lines count) and with a compatible CWE.")
    sg_intro = (f'<div class="note">Every Semgrep finding{src}: {c["both"]} also reported by OpenSAST, '
                f'{c["semgrep_only"]} not. {match_note}</div>')
    tiles = "".join(f'<div class="tile"><b>{n}</b><span>{e(k)}</span></div>' for k, n in (
        ("Semgrep findings", c["semgrep"]), ("Both tools", c["both"]), ("Semgrep only", c["semgrep_only"]),
        ("OpenSAST only", c["opensast_only"]),
        ("OpenSAST only, confirmed", c["opensast_only_by_verdict"].get("true_positive", 0))))
    if gaps:
        v = gt.get("verdicts") or {}
        gap_note = (f"Gap triage reviewed {gt.get('reviewed', len(gaps))} of {gt.get('candidates', c['semgrep_only'])}: "
                    f"{v.get('true_positive', 0)} true positive (OpenSAST missed it), {v.get('false_positive', 0)} false "
                    f"positive (Semgrep noise), {v.get('needs_human', 0)} needs human; "
                    f"{gt.get('engine_confirmed', 0)} confirmed by an engine re-run"
                    + (f"; {gt['below_severity']} below {gt.get('min_severity', 'ERROR')} not sent (--gap-min-severity)"
                       if gt.get("below_severity") else "") + ". AI verdicts: read the code before acting.")
    else:
        gap_note = "Run compare with --triage-gaps (or --triage-delta) for the agent's verdict on each."
    only_intro = (f'<div class="note">What Semgrep reported and OpenSAST did not: misses for engine work, or Semgrep '
                  f'noise. {match_note} {gap_note}'
                  + (f" The engine work list is <code>{e(delta_md)}</code>." if delta_md else "") + "</div>"
                  f'<div class="tiles" style="margin-bottom:12px">{tiles}</div>')
    tabs = [("semgrep", f"Semgrep findings ({len(everything)})", _sg_panel("sg", "Semgrep findings", everything, gaps, sg_intro)),
            ("semgrep-only", f"Semgrep found, OpenSAST did not ({len(cmp['semgrep_only'])})",
             _sg_panel("sgo", "Semgrep found, OpenSAST did not", cmp["semgrep_only"], gaps, only_intro))]
    conf = cmp.get("confirmed_opensast_only") or []
    if conf:
        want = {(r["rule"], r["file"], r["line"]) for r in conf}
        fs = [f for f in result.findings if (f.rule.id, f.file, f.line) in want]
        intro = ('<div class="note">OpenSAST findings Semgrep did not report that AI triage, or a human with '
                 'opensast triage review, confirmed as true positives.</div>')
        tabs.append(("confirmed", f"OpenSAST found, Semgrep did not ({len(fs)})",
                     _findings_panel("conf", fs, "OpenSAST found, Semgrep did not", intro)))
    return tabs


# ---------------------------------------------------------------- the page

def render(result, compare=None, semgrep_name: str = "", delta_md: str = "", **_) -> str:
    """The report page; with ``compare`` (opensast compare's delta) it adds the Semgrep tabs."""
    s = result.summary()
    tiles = "".join(f'<div class="tile sev sev-{sev.name}"><b>{s["by_severity"].get(sev.name, 0)}</b>'
                    f'<span>{sev.name.title()}</span></div>' for sev in SEVERITY_ORDER)
    tiles = f'<div class="tile"><b>{s["findings"]}</b><span>Findings</span></div>' + tiles + \
        f'<div class="tile"><b>{s["files_scanned"]}</b><span>Files scanned</span></div>'
    if compare:
        tiles += f'<div class="tile"><b>{compare["counts"]["semgrep"]}</b><span>Semgrep findings</span></div>'
    title = "OpenSAST report" + (" with Semgrep comparison" if compare else "")
    body = [f'<main><h1>{title}</h1><div class="meta">Target <code>{e(result.root)}</code> · '
            f'{e(generated_at())} · {s["duration_seconds"]} s · OpenSAST {e(__version__)}</div>',
            f'<div class="tiles">{tiles}</div>']
    if capped(result.findings):
        body.append(f'<div class="note">{e(RATING_NOTE)}</div>')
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

    main, coverage = split_tier(result.findings)
    notes = {}
    if compare:
        missed = {(r["rule"], r["file"], r["line"]) for r in compare.get("confirmed_opensast_only") or []}
        missed |= {(r["rule"], r["file"], r["line"]) for r in compare.get("unconfirmed_opensast_only") or []}
        for f in result.findings:
            if not f.suppressed:
                notes[id(f)] = ('<span class="note">not in Semgrep</span>' if (f.rule.id, f.file, f.line) in missed
                                else '<span class="note match">also Semgrep</span>')
    tabs = [("opensast", f"OpenSAST findings ({len(main)})", _findings_panel("os", main, "OpenSAST findings", notes=notes))]
    if compare:
        tabs += _compare_tabs(result, compare, semgrep_name, delta_md)
    if coverage:
        tabs.append(("coverage", f"{e(COVERAGE_TITLE)} ({len(coverage)})",
                     _findings_panel("cov", coverage, COVERAGE_TITLE, f'<div class="note">{e(COVERAGE_NOTE)}</div>', notes)))
    if getattr(result, "triage_leads", None):
        tabs.append(("leads", f"{e(LEADS_TITLE)} ({len(result.triage_leads)})", _leads(result.triage_leads)))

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
    summary_tab = ""
    if tables:
        summary_tab = ('<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:24px">'
                       + "".join(tables) + "</div>")
    if result.errors:
        rows = "".join(f"<tr><td><code>{e(x['file'])}</code></td><td>{e(x['error'])}</td></tr>" for x in result.errors)
        summary_tab += f"<h2>Files not fully analysed ({len(result.errors)})</h2><table>{rows}</table>"
    if summary_tab:
        tabs.append(("summary", "OWASP, CWEs and errors" if result.errors else "OWASP and CWEs", summary_tab))
    body.append(_tabs(tabs))

    body.append(f"<footer>Generated by OpenSAST {e(__version__)}. Findings are leads to review, not a verdict on the "
                f"code's security.</footer></main>")
    data = json.dumps(json.loads(json_report.render(result)), separators=(",", ":")).replace("<", "\\u003c")
    body.append(f'<script type="application/json" id="{DATA_ID}">{data}</script>')
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
            "content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' "
            "content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">"
            f"<title>OpenSAST report: {e(result.root)}</title><style>{CSS}{TABS_CSS}</style></head><body>"
            + "".join(body) + f"<script>{JS}</script></body></html>\n")
