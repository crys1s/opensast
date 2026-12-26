"""Compare an OpenSAST JSON report with a Semgrep report (``opensast compare``).

``opensast compare REPORT.json --semgrep semgrep.json`` lists:

- **Semgrep only**: what Semgrep reported that OpenSAST did not (what OpenSAST missed, or Semgrep noise);
- **confirmed, OpenSAST only**: OpenSAST findings that AI triage judged true positive (or a human
  marked true positive with ``opensast triage review``) and Semgrep did not report;
- the counts in between: findings both tools reported, both-reported findings that triage judged
  false positive, and the OpenSAST-only findings by verdict.

Semgrep's ``--json`` and ``--sarif`` output are both read. Two findings match when they are in the
same file, their lines are within ``tolerance`` of each other (OpenSAST's trace lines count too, as
Semgrep may report the source where OpenSAST reports the sink), and their CWEs are compatible:
equal, or in the same family below (SQL injection and Hibernate injection, path traversal and its
variants, weak hash and weak crypto, ...). A finding without a CWE matches on location alone.
"""
from __future__ import annotations

import html
import json
import os
import re
from collections import Counter
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote, urlparse

# CWEs that tools use for the same weakness
FAMILIES: Tuple[Set[int], ...] = (
    {77, 78, 88}, {79, 80, 83, 87, 116}, {89, 564, 943}, {90}, {643, 652}, {22, 23, 35, 36, 73, 99},
    {326, 327, 328, 916, 759, 760}, {330, 335, 338}, {611, 776, 827}, {502}, {601}, {918},
    {94, 95, 96, 917, 1336}, {259, 321, 798, 522}, {352}, {200, 209, 532, 215}, {284, 285, 639, 862, 863, 566},
    {287, 306, 1390}, {295, 297, 311, 319}, {614, 1004}, {347, 345}, {113, 93}, {434}, {400, 1333, 770},
    {915}, {1321}, {942, 346}, {384}, {613}, {117},
)
SEMGREP_LEVEL = {"INFO": 1, "LOW": 1, "NOTE": 1, "WARNING": 2, "MEDIUM": 2, "ERROR": 3, "HIGH": 3, "CRITICAL": 4}
_CWE = re.compile(r"CWE[-_ ]?(\d+)", re.I)


def family(cwes: Iterable[int]) -> Set[int]:
    out = set(cwes)
    for fam in FAMILIES:
        if out & fam:
            out |= fam
    return out


def _cwes(values) -> Set[int]:
    if isinstance(values, (str, int)):
        values = [values]
    out = set()
    for v in values or []:
        out.update(int(m) for m in _CWE.findall(str(v)))
    return out


# ---------------------------------------------------------------- reading

def _norm(path: str) -> str:
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def rel_to(path: str, root: str) -> str:
    """The path relative to the scanned folder, however Semgrep wrote it: absolute, relative to
    another working directory, or as a file:// URI."""
    p = path
    if p.startswith("file:"):
        u = urlparse(p)
        p = unquote(u.path)
        if re.match(r"^/[A-Za-z]:/", p):  # file:///C:/...
            p = p[1:]
    p = _norm(p)
    if not root:
        return p
    r = _norm(os.path.abspath(root)).rstrip("/")
    if os.path.isabs(p) or re.match(r"^[A-Za-z]:/", p):
        if p.lower().startswith(r.lower() + "/"):
            return p[len(r) + 1:]
    if os.path.isdir(root):
        parts = p.split("/")
        for i in range(len(parts)):
            rest = "/".join(parts[i:])
            if rest and os.path.exists(os.path.join(root, rest)):
                return rest
    return p


def is_html(path: str) -> bool:
    return path.lower().endswith((".html", ".htm"))


REPORT_HINT = "write it with opensast scan PATH -f json -o FILE.json (or -f html -o FILE.html)"
SEMGREP_HINT = "write it with semgrep scan --json -o FILE.json (or --sarif -o FILE.sarif)"
_BOMS = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
         (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))


def read_text(path: str, hint: str) -> str:
    """A file's text in UTF-8, UTF-8 with a BOM, UTF-16 or UTF-32 (PowerShell's > and Out-File write UTF-16)."""
    with open(path, "rb") as fh:
        raw = fh.read()
    enc = next((e for bom, e in _BOMS if raw.startswith(bom)), "utf-8")
    try:
        text = raw.decode(enc)
    except UnicodeDecodeError:
        raise ValueError(f"{path}: not UTF-8 or UTF-16 text; {hint}") from None
    if not text.strip():
        raise ValueError(f"{path} is empty; {hint}")
    return text


def parse_json(text: str, path: str, hint: str):
    """JSON, also after lines a tool printed before it (a banner or progress captured with >)."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    for m in re.finditer(r"^[ \t]*[{\[]", text, re.M):
        try:
            return json.JSONDecoder().raw_decode(text, m.end() - 1)[0]
        except ValueError:
            continue
    first = text.strip().splitlines()[0][:80]
    what = ("an OpenSAST text report" if first.startswith("OpenSAST") or "finding(s)" in first
            else f"not JSON (it starts with {first!r})")
    raise ValueError(f"{path}: {what}; {hint}")


def load_opensast(path: str) -> dict:
    """An OpenSAST report as the JSON report's dict: a JSON report, or an HTML report (its embedded
    data, or for an older page, the findings read back from the markup)."""
    text = read_text(path, REPORT_HINT)
    if is_html(path) or text.lstrip()[:1] == "<":
        data = from_html(text, path)
    else:
        data = parse_json(text, path, REPORT_HINT)
    if not isinstance(data, dict) or "findings" not in data or "target" not in data:
        raise ValueError(f"{path}: not an OpenSAST report; {REPORT_HINT}")
    return data


_DATA = re.compile(r'<script type="application/json" id="opensast-data">(.*?)</script>', re.S)
_TAG = re.compile(r"<[^>]+>")


def _text(fragment: str) -> str:
    return html.unescape(_TAG.sub("", fragment)).strip()


def from_html(page: str, path: str = "") -> dict:
    m = _DATA.search(page)
    if m:
        return json.loads(m.group(1))
    # an older page: read the findings back from the markup. Each has its file, line, rule, CWE,
    # severity and AI verdict; snippets and traces are not recoverable, so matching uses the line alone.
    t = re.search(r'<div class="meta">Target <code>(.*?)</code>', page, re.S)
    if not t or "<h1>OpenSAST report</h1>" not in page:
        raise ValueError(f"{path}: not an OpenSAST HTML report")
    from .reporters.common import TRIAGE_LABEL
    label_to = {v: k for k, v in TRIAGE_LABEL.items()}
    findings = []
    for sec in re.finditer(r'<section class="file"><h3>(.*?)</h3>(.*?)</section>', page, re.S):
        file = _text(sec.group(1))
        for det in re.finditer(r'<details class="f sev-(\w+)( supp)?"[^>]*>(.*?)</details>', sec.group(2), re.S):
            body = det.group(3)
            line = re.search(r'<span class="where">line (\d+)</span>', body)
            tags = re.search(r'<div class="tags">([^<]*?) · <a [^>]*>CWE-(\d+)</a>', body)
            if not line or not tags:
                continue
            title = re.search(r'<span class="title">(.*?)</span>', body, re.S)
            msg = re.search(r'</div><div>(.*?)</div>', body, re.S)
            ai = re.search(r'<span class="note">AI: (.*?)</span>', body)
            f = {"rule_id": _text(tags.group(1)), "file": file, "line": int(line.group(1)),
                 "cwe": int(tags.group(2)), "severity": det.group(1), "suppressed": bool(det.group(2)),
                 "message": _text(msg.group(1)) if msg else (_text(title.group(1)) if title else "")}
            if ai and _text(ai.group(1)) in label_to:
                f["triage"] = {"verdict": label_to[_text(ai.group(1))]}
            findings.append(f)
    return {"target": _text(t.group(1)), "findings": findings, "errors": [], "from_markup": True}


def load_semgrep(path: str, root: str = "") -> List[dict]:
    """Semgrep results as {rule, file, line, end_line, cwes, severity, message}."""
    data = parse_json(read_text(path, SEMGREP_HINT), path, SEMGREP_HINT)
    out: List[dict] = []
    if isinstance(data, dict) and "runs" in data:  # SARIF
        for run in data.get("runs") or []:
            rules = {}
            for i, r in enumerate(((run.get("tool") or {}).get("driver") or {}).get("rules") or []):
                rules[i] = rules[r.get("id")] = r
            for res in run.get("results") or []:
                if res.get("suppressions"):
                    continue
                rule = rules.get(res.get("ruleIndex")) or rules.get(res.get("ruleId")) or {}
                props = rule.get("properties") or {}
                loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
                region = loc.get("region") or {}
                level = (res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning")
                line = int(region.get("startLine") or 1)
                out.append({"rule": res.get("ruleId") or rule.get("id") or "?",
                            "file": rel_to((loc.get("artifactLocation") or {}).get("uri", ""), root),
                            "line": line, "end_line": int(region.get("endLine") or line),
                            "cwes": sorted(_cwes(props.get("tags")) | _cwes(props.get("cwe"))),
                            "severity": {"error": "ERROR", "warning": "WARNING", "note": "INFO"}.get(level, level.upper()),
                            "message": ((res.get("message") or {}).get("text") or "").strip()})
        return out
    if not isinstance(data, dict) or "results" not in data:
        raise ValueError(f"{path}: not a Semgrep report; {SEMGREP_HINT}")
    for res in data.get("results") or []:
        extra = res.get("extra") or {}
        if extra.get("is_ignored"):
            continue
        meta = extra.get("metadata") or {}
        line = int((res.get("start") or {}).get("line") or 1)
        code = str(extra.get("lines") or "").rstrip()
        out.append({"rule": res.get("check_id", "?"), "file": rel_to(res.get("path", ""), root),
                    "line": line, "end_line": int((res.get("end") or {}).get("line") or line),
                    "cwes": sorted(_cwes(meta.get("cwe"))),
                    "severity": str(extra.get("severity") or "WARNING").upper(),
                    "message": " ".join(str(extra.get("message") or "").split()),
                    **({"code": code} if code and code != "requires login" else {})})
    return out


# ---------------------------------------------------------------- matching

def _os_entry(f: dict, root: str) -> dict:
    cw = _cwes(f.get("cwes")) | _cwes(f.get("cwe"))
    file = rel_to(f.get("file", ""), root)
    lines = {int(f.get("line") or 1)}
    lines.update(range(int(f.get("line") or 1), int(f.get("end_line") or f.get("line") or 1) + 1))
    lines.update(int(s.get("line") or 0) for s in f.get("trace") or [] if rel_to(s.get("file", ""), root) == file)
    return {"file": file, "lines": lines, "cwes": cw, "finding": f}


def _near(lines: Set[int], start: int, end: int, tol: int) -> bool:
    return any(start - tol <= n <= end + tol for n in lines)


def _compatible(a: Set[int], b: Set[int], any_cwe: bool) -> bool:
    return any_cwe or not a or not b or bool(family(a) & family(b))


def verdict_of(f: dict, feedback: Dict[str, dict]) -> Tuple[str, str]:
    """(verdict, who decided): a human's decision wins over the AI's."""
    fb = feedback.get(f.get("fingerprint") or "")
    if fb and fb.get("disposition") in ("true_positive", "false_positive"):
        return fb["disposition"], "human"
    t = f.get("triage") or {}
    if t.get("verdict"):
        return t["verdict"], "ai"
    return "not_triaged", ""


def compare(report: dict, semgrep: List[dict], tolerance: int = 2, any_cwe: bool = False,
            feedback: Optional[Dict[str, dict]] = None, min_semgrep: str = "INFO") -> dict:
    root = report.get("target") or ""
    root = root if os.path.isdir(root) else os.path.dirname(root)
    feedback = feedback or {}
    floor = SEMGREP_LEVEL.get(min_semgrep.upper(), 1)
    sg = [s for s in semgrep if SEMGREP_LEVEL.get(s["severity"], 2) >= floor]
    osf = [_os_entry(f, root) for f in report.get("findings") or [] if not f.get("suppressed")]
    by_file: Dict[str, List[int]] = {}
    for i, e in enumerate(osf):
        by_file.setdefault(e["file"].lower(), []).append(i)

    os_matched: Set[int] = set()
    sg_only, both = [], []
    for s in sg:
        hits = [i for i in by_file.get(s["file"].lower(), [])
                if _near(osf[i]["lines"], s["line"], s["end_line"], tolerance)
                and _compatible(osf[i]["cwes"], set(s["cwes"]), any_cwe)]
        if hits:
            os_matched.update(hits)
            both.append((s, hits))
        else:
            sg_only.append(dict(s, opensast_in_file=bool(by_file.get(s["file"].lower()))))

    verdicts = Counter()
    confirmed, unconfirmed = [], []
    for i, e in enumerate(osf):
        if i in os_matched:
            continue
        f = e["finding"]
        v, who = verdict_of(f, feedback)
        verdicts[v] += 1
        row = _os_row(f, e["file"], v, who)
        (confirmed if v == "true_positive" else unconfirmed).append(row)

    shared_fp = []
    for s, hits in both:
        vs = [verdict_of(osf[i]["finding"], feedback) for i in hits]
        if vs and all(v == "false_positive" for v, _ in vs):
            shared_fp.append(dict(s, opensast=[_os_row(osf[i]["finding"], osf[i]["file"], *verdict_of(osf[i]["finding"], feedback)) for i in hits]))

    key = lambda r: (-SEMGREP_LEVEL.get(r.get("severity", ""), _OS_LEVEL.get(r.get("severity", ""), 0)), r["file"], r["line"])
    matched = []
    for s, hits in both:
        matched.append(dict(s, opensast=[{"rule": osf[i]["finding"].get("rule_id"), "line": osf[i]["finding"].get("line"),
                                          "verdict": verdict_of(osf[i]["finding"], feedback)[0]} for i in hits]))
    _add_code(sg_only + matched, root)
    triaged = any((f.get("triage") or {}).get("verdict") for f in report.get("findings") or [])
    return {
        "target": report.get("target"),
        "settings": {"tolerance": tolerance, "any_cwe": any_cwe, "semgrep_min_severity": min_semgrep.upper()},
        "triaged": triaged,
        "human_feedback": sum(1 for e in osf if (e["finding"].get("fingerprint") or "") in feedback),
        "counts": {"semgrep": len(sg), "semgrep_filtered_out": len(semgrep) - len(sg), "opensast": len(osf),
                   "both": len(both), "opensast_findings_matched": len(os_matched),
                   "semgrep_only": len(sg_only), "opensast_only": len(osf) - len(os_matched),
                   "opensast_only_by_verdict": dict(verdicts), "both_false_positive": len(shared_fp)},
        "semgrep_only_by_cwe": _by_cwe(sg_only),
        "semgrep_only": sorted(sg_only, key=key),
        "semgrep_matched": sorted(matched, key=key),
        "confirmed_opensast_only": sorted(confirmed, key=key),
        "unconfirmed_opensast_only": sorted(unconfirmed, key=key),
        "both_false_positive": sorted(shared_fp, key=key),
    }


def _add_code(rows: List[dict], root: str, most: int = 6) -> None:
    """The code at each Semgrep finding, from the scanned files when Semgrep's output has none."""
    cache: Dict[str, Optional[List[str]]] = {}
    for r in rows:
        if r.get("code") or not root:
            continue
        if r["file"] not in cache:
            try:
                with open(os.path.join(root, r["file"]), encoding="utf-8", errors="replace") as fh:
                    cache[r["file"]] = fh.read().splitlines()
            except OSError:
                cache[r["file"]] = None
        lines = cache[r["file"]]
        if lines:
            start, end = r["line"], min(max(r["end_line"], r["line"]), r["line"] + most - 1)
            code = "\n".join(lines[start - 1:end]).rstrip()
            if code:
                r["code"] = code


_OS_LEVEL = {"INFO": 1, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _os_row(f: dict, file: str, verdict: str, who: str) -> dict:
    t = f.get("triage") or {}
    return {"rule": f.get("rule_id"), "cwe": f.get("cwe"), "severity": f.get("severity"), "file": file,
            "line": f.get("line"), "message": f.get("message", ""), "verdict": verdict, "decided_by": who,
            "confidence": t.get("confidence"), "reason": (t.get("reason") or "")[:300],
            "finding_id": t.get("finding_id"), "fingerprint": f.get("fingerprint"),
            **({"tier": f["tier"]} if f.get("tier") else {})}


def _by_cwe(rows: List[dict]) -> Dict[str, int]:
    c = Counter("CWE-" + str(r["cwes"][0]) if r["cwes"] else "no CWE" for r in rows)
    return dict(c.most_common())


# ---------------------------------------------------------------- output

def _cwe_txt(r: dict) -> str:
    if "cwes" in r:
        return ",".join(f"CWE-{c}" for c in r["cwes"][:2]) or "-"
    return f"CWE-{r['cwe']}" if r.get("cwe") else "-"


def _verdict_txt(r: dict) -> str:
    bits = [r["verdict"].replace("_", " ")]
    if r.get("decided_by") == "human":
        bits.append("by a human")
    elif r.get("confidence") is not None:
        bits.append(f"confidence {r['confidence']}")
    return ", ".join(bits)


def render_text(d: dict, limit: int = 0) -> str:
    c = d["counts"]
    v = c["opensast_only_by_verdict"]
    out = [f"OpenSAST vs Semgrep: {d['target']}",
           f"  Semgrep findings: {c['semgrep']}" + (f" ({c['semgrep_filtered_out']} below {d['settings']['semgrep_min_severity']} left out)" if c["semgrep_filtered_out"] else ""),
           f"  OpenSAST findings: {c['opensast']}",
           f"  both tools: {c['both']} Semgrep findings ({c['opensast_findings_matched']} OpenSAST findings)",
           f"  Semgrep only: {c['semgrep_only']}",
           f"  OpenSAST only: {c['opensast_only']} (true positive {v.get('true_positive', 0)}, needs human "
           f"{v.get('needs_human', 0)}, false positive {v.get('false_positive', 0)}, not triaged {v.get('not_triaged', 0)})",
           f"  both tools, but triage says false positive: {c['both_false_positive']}"]
    if not d["triaged"]:
        out.append("  note: the report has no triage verdicts, so no finding is confirmed; scan with --triage "
                   "(or --triage-only REPORT.json) first")
    if d["semgrep_only_by_cwe"]:
        out.append("  Semgrep only, by CWE: " + ", ".join(f"{k} {n}" for k, n in list(d["semgrep_only_by_cwe"].items())[:12]))

    def cut(rows):
        return rows if not limit else rows[:limit]

    out += ["", f"Semgrep found, OpenSAST did not ({len(d['semgrep_only'])}):"]
    for r in cut(d["semgrep_only"]):
        note = "" if r["opensast_in_file"] else "  [no OpenSAST finding in this file]"
        out.append(f"  {r['severity']:<8} {_cwe_txt(r):<14} {r['file']}:{r['line']}  {r['rule']}{note}")
        if r["message"]:
            out.append(f"      {r['message'][:160]}")
    out += ["", f"Confirmed true positives Semgrep did not report ({len(d['confirmed_opensast_only'])}):"]
    for r in cut(d["confirmed_opensast_only"]):
        out.append(f"  {r['severity']:<8} {_cwe_txt(r):<14} {r['file']}:{r['line']}  {r['rule']}  ({_verdict_txt(r)})")
        if r["reason"]:
            out.append(f"      {r['reason'][:200]}")
    if d["both_false_positive"]:
        out += ["", f"Both tools reported, triage says false positive ({len(d['both_false_positive'])}):"]
        for r in cut(d["both_false_positive"]):
            out.append(f"  {r['severity']:<8} {_cwe_txt(r):<14} {r['file']}:{r['line']}  {r['rule']}")
    if limit and max(len(d["semgrep_only"]), len(d["confirmed_opensast_only"]), len(d["both_false_positive"])) > limit:
        out += ["", f"(lists cut at {limit}; --limit 0 or -f json for all)"]
    return "\n".join(out) + "\n"


def render_markdown(d: dict) -> str:
    c = d["counts"]
    v = c["opensast_only_by_verdict"]
    esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
    out = [f"# OpenSAST vs Semgrep", "", f"Target: `{d['target']}`", "",
           "| | Count |", "|---|---|",
           f"| Semgrep findings | {c['semgrep']} |", f"| OpenSAST findings | {c['opensast']} |",
           f"| Both tools (Semgrep findings) | {c['both']} |", f"| Semgrep only | {c['semgrep_only']} |",
           f"| OpenSAST only | {c['opensast_only']} |",
           f"| OpenSAST only, confirmed true positive | {v.get('true_positive', 0)} |",
           f"| OpenSAST only, needs human / false positive / not triaged | {v.get('needs_human', 0)} / "
           f"{v.get('false_positive', 0)} / {v.get('not_triaged', 0)} |",
           f"| Both tools, triage says false positive | {c['both_false_positive']} |", ""]
    if not d["triaged"]:
        out += ["> The report has no triage verdicts, so no finding is confirmed. Run triage first.", ""]
    out += [f"## Semgrep found, OpenSAST did not ({len(d['semgrep_only'])})", "",
            "| Severity | CWE | Location | Semgrep rule | Message |", "|---|---|---|---|---|"]
    out += [f"| {r['severity']} | {_cwe_txt(r)} | `{esc(r['file'])}:{r['line']}` | `{esc(r['rule'])}` | {esc(r['message'][:200])} |"
            for r in d["semgrep_only"]]
    out += ["", f"## Confirmed true positives Semgrep did not report ({len(d['confirmed_opensast_only'])})", "",
            "| Severity | CWE | Location | OpenSAST rule | Verdict | Reason |", "|---|---|---|---|---|---|"]
    out += [f"| {r['severity']} | {_cwe_txt(r)} | `{esc(r['file'])}:{r['line']}` | {r['rule']} | {_verdict_txt(r)} | {esc(r['reason'])} |"
            for r in d["confirmed_opensast_only"]]
    if d["both_false_positive"]:
        out += ["", f"## Both tools reported, triage says false positive ({len(d['both_false_positive'])})", "",
                "| Severity | CWE | Location | Semgrep rule |", "|---|---|---|---|"]
        out += [f"| {r['severity']} | {_cwe_txt(r)} | `{esc(r['file'])}:{r['line']}` | `{esc(r['rule'])}` |"
                for r in d["both_false_positive"]]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- the HTML report's Semgrep section

SECTION_START, SECTION_END = "<!-- opensast-compare -->", "<!-- /opensast-compare -->"
_WHY = {"missing_source": "missing source", "missing_sink": "missing sink", "wrong_sanitiser": "wrong sanitiser",
        "flow_lost": "flow lost", "missing_rule": "missing rule", "unsupported": "unsupported", "other": "other"}


def render_html_section(d: dict, semgrep_name: str = "", delta_md: str = "") -> str:
    """The section added to an OpenSAST HTML report: what Semgrep found that OpenSAST did not."""
    e = lambda x: html.escape(str(x), quote=True)
    c = d["counts"]
    reviews = {(r["semgrep"]["rule"], r["semgrep"]["file"], r["semgrep"]["line"]): r
               for r in (d.get("gap_triage") or {}).get("reviews") or [] if r.get("semgrep")}
    tiles = "".join(f'<div class="tile"><b>{n}</b><span>{e(k)}</span></div>' for k, n in (
        ("Semgrep findings", c["semgrep"]), ("Both tools", c["both"]), ("Semgrep only", c["semgrep_only"]),
        ("OpenSAST only", c["opensast_only"]),
        ("OpenSAST only, confirmed", c["opensast_only_by_verdict"].get("true_positive", 0))))
    out = [SECTION_START, '<section id="semgrep-delta"><h2>Semgrep found, OpenSAST did not '
           f'({len(d["semgrep_only"])})</h2>',
           '<div class="note">From <code>opensast compare</code>'
           + (f" with <code>{e(semgrep_name)}</code>" if semgrep_name else "")
           + f": a Semgrep finding matches an OpenSAST one in the same file, within {d['settings']['tolerance']} "
           "lines and with a compatible CWE. Each row is a lead for engine work, or Semgrep noise; "
           + ("the AI verdicts come from gap triage (--triage-gaps): read the code before acting on them."
              if reviews else "run compare with --triage-gaps for the agent's verdict on each.")
           + (f" The engine work list is <code>{e(delta_md)}</code>." if delta_md else "") + "</div>",
           f'<div class="tiles">{tiles}</div>']
    if d["semgrep_only"]:
        head = ("<tr><th>Severity</th><th>CWE</th><th>Location</th><th>Semgrep rule</th><th>Message</th>"
                + ("<th>AI verdict</th>" if reviews else "") + "</tr>")
        rows = []
        for r in d["semgrep_only"]:
            v = ""
            if reviews:
                g = reviews.get((r["rule"], r["file"], r["line"]))
                if not g:
                    v = "<td class='note'>not reviewed</td>"
                else:
                    bits = [g["verdict"].replace("_", " ")]
                    if g.get("why_missed"):
                        bits.append(_WHY.get(g["why_missed"], g["why_missed"]))
                    if g.get("engine_confirmed"):
                        bits.append("engine-confirmed")
                    v = (f"<td>{e(', '.join(bits))}"
                         + (f"<div class='note'>{e((g.get('reason') or '')[:200])}</div>" if g.get("reason") else "")
                         + "</td>")
            note = "" if r.get("opensast_in_file") else "<div class='note'>no OpenSAST finding in this file</div>"
            rows.append(f"<tr><td>{e(r['severity'])}</td><td>{e(_cwe_txt(r))}</td>"
                        f"<td><code>{e(r['file'])}:{r['line']}</code>{note}</td><td><code>{e(r['rule'])}</code></td>"
                        f"<td>{e(r['message'][:240])}</td>{v}</tr>")
        out.append(f"<table>{head}{''.join(rows)}</table>")
    else:
        out.append("<p>Semgrep reported nothing that OpenSAST did not.</p>")
    conf = d["confirmed_opensast_only"]
    if conf:
        out.append(f"<h2>Confirmed true positives Semgrep did not report ({len(conf)})</h2>"
                   "<table><tr><th>Severity</th><th>CWE</th><th>Location</th><th>OpenSAST rule</th><th>Verdict</th></tr>"
                   + "".join(f"<tr><td>{e(r['severity'])}</td><td>{e(_cwe_txt(r))}</td><td><code>{e(r['file'])}:"
                             f"{r['line']}</code></td><td>{e(r['rule'])}</td><td>{e(_verdict_txt(r))}</td></tr>"
                             for r in conf) + "</table>")
    out.append("</section>" + SECTION_END)
    return "".join(out)


def add_to_html(page: str, section: str) -> str:
    """The page with the section before its findings; a section from an earlier comparison is replaced."""
    a, b = page.find(SECTION_START), page.find(SECTION_END)
    if a >= 0 and b > a:
        return page[:a] + section + page[b + len(SECTION_END):]
    for anchor in ("<h2>Findings (", "<footer>", "</main>"):
        i = page.find(anchor)
        if i >= 0:
            return page[:i] + section + page[i:]
    raise ValueError("not an OpenSAST HTML report")



def result_from_report(data: dict):
    """A ScanResult from a JSON report's dict, enough to render the HTML report (no code needed)."""
    from . import rules
    from .engine import ScanResult
    from .models import Confidence, Finding, Severity, TraceStep
    findings = []
    for d in data.get("findings") or []:
        try:
            rule = rules.get(d["rule_id"])
        except KeyError:
            continue
        f = Finding(rule, d["file"], int(d["line"]), int(d.get("column", 1)), d.get("message", ""),
                    d.get("snippet", ""), Severity[d.get("severity", rule.severity.name)],
                    Confidence[d.get("confidence", "MEDIUM")], end_line=d.get("end_line"),
                    trace=[TraceStep(t["file"], int(t["line"]), int(t.get("column", 1)), t.get("message", ""))
                           for t in d.get("trace") or []],
                    suppressed=bool(d.get("suppressed", False)),
                    extra=dict(d.get("secret") or {}, **({"tier": d["tier"]} if d.get("tier") else {})),
                    impact=Severity[d["impact"]] if d.get("impact") else None,
                    review=d.get("review"), ai=d.get("ai"), triage=d.get("triage"))
        findings.append(f)
    summ = data.get("summary") or {}
    result = ScanResult(data.get("target") or "", findings, int(summ.get("files_scanned") or 0),
                        dict(summ.get("files_by_language") or {}), list(data.get("errors") or []),
                        float(summ.get("duration_seconds") or 0.0))
    result.ai_summary = data.get("ai_summary")
    result.triage_leads = list(data.get("triage_leads") or [])
    result.triage = _summary("opensast.triage", "TriageSummary", data.get("triage"))
    result.review = _summary("opensast.review", "ReviewSummary", data.get("review"))
    return result


def _summary(module: str, name: str, d):
    """A dataclass summary back from its to_dict(), for its line() in the page; None if it does not fit."""
    if not isinstance(d, dict):
        return None
    import dataclasses
    import importlib
    try:
        cls = getattr(importlib.import_module(module), name)
        names = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in names})
    except Exception:                                  # noqa: BLE001
        return None
