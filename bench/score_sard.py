"""Score a opensast (or Semgrep) JSON report against a NIST SARD-style generated test suite.

The NIST Vulnerability Test Suite Generator (github.com/usnistgov/VTSG) writes one test case
per file, under ``.../CWE_<n>/safe/`` or ``.../CWE_<n>/unsafe/``: the directory is the label.
A case split over several files (``...-22a.cs``, ``...-22b.cs``) counts once. A case is
flagged when the tool reports, in any of its files, a finding whose CWE is accepted for the
case's CWE (a small alias table, as for the OWASP Benchmark).

Scores are per CWE, as for the OWASP Benchmark: TPR - FPR (the "Benchmark score").
"""
import collections
import json
import os
import re
import sys

from score_owasp import metrics

ACCEPT = {
    78: {78, 77}, 89: {89, 564}, 90: {90}, 91: {91, 643}, 643: {643, 91}, 22: {22, 23, 36, 73},
    79: {79, 80}, 95: {95, 94}, 98: {98, 22, 829}, 601: {601}, 327: {327, 326, 328}, 328: {328, 327, 916},
    862: {862, 639, 285},
}
CASE = re.compile(r"(?i)^(?P<stem>.+?\d)[a-e](?P<ext>\.\w+)$")
LABEL_DIR = re.compile(r"(?:^|/)(?P<cat>CWE_\d+)[^/]*/(?P<label>safe|unsafe)/")


def case_of(rel: str):
    """``.../CWE_89/unsafe/x-22a.cs`` -> (category 89, "unsafe", case id without the a/b suffix)."""
    m = LABEL_DIR.search(rel)
    if not m:
        return None
    d, base = os.path.split(rel)
    c = CASE.match(base)
    if c:
        base = c.group("stem") + c.group("ext")
    return int(m.group("cat")[4:]), m.group("label"), f"{d}/{base}"


def cwes_of(f):
    if "rule_id" in f:
        vals = f.get("cwes") or [f.get("cwe")]
        path = f["file"]
    else:
        vals = f.get("extra", {}).get("metadata", {}).get("cwe", []) or []
        vals = [vals] if isinstance(vals, str) else vals
        path = f["path"]
    out = set()
    for v in vals:
        m = re.search(r"CWE-(\d+)", str(v))
        if m:
            out.add(int(m.group(1)))
    return path, out


def score(suite_root: str, report: str, categories=None) -> dict:
    """``suite_root``: the directory that was scanned (the report's paths are relative to it)."""
    cases = {}
    for dirpath, _dirs, files in os.walk(suite_root):
        for fn in files:
            rel = os.path.relpath(os.path.join(dirpath, fn), suite_root).replace(os.sep, "/")
            c = case_of(rel)
            if c is not None and (categories is None or c[0] in categories):
                cases[c[2]] = (c[0], c[1])
    d = json.load(open(report))
    items = d.get("findings") if "findings" in d else d.get("results", [])
    flagged = collections.defaultdict(set)
    for f in items:
        path, cw = cwes_of(f)
        c = case_of(path.replace(os.sep, "/"))
        if c is not None:
            flagged[c[2]] |= cw
    per = collections.defaultdict(collections.Counter)
    for key, (cat, label) in cases.items():
        hit = bool(flagged.get(key, set()) & ACCEPT.get(cat, {cat}))
        real = label == "unsafe"
        per[f"CWE-{cat}"][("TP" if hit else "FN") if real else ("FP" if hit else "TN")] += 1
    res, tot = {}, collections.Counter()
    for cat, c in sorted(per.items(), key=lambda kv: int(kv[0][4:])):
        tot.update(c)
        res[cat] = metrics(c)
    res["_overall"] = metrics(tot)
    scored = [v["youden"] for k, v in res.items() if not k.startswith("_")]
    res["_avg_youden"] = round(sum(scored) / len(scored), 3) if scored else 0.0
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2]), indent=1))
