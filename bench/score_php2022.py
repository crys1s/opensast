"""Score a opensast (or Semgrep) JSON report against NIST's PHP test suite - XSS, SQLi 1.0.0
(SARD #114, Schuckert, Langweg and Katt, 2022).

Each test case is one file, ``<id>-v1.0.0_CWE<n>_<0|1>.php`` (``.txt`` in some copies), whose
header comment carries NIST's label: ``- State: Good`` or ``- State: Bad``. A case is
flagged when the tool reports, anywhere in the file, a finding whose CWE is accepted for the
case's CWE. Scores are per CWE and per injection context (``sql_apostrophe``, ``xss_javascript``
...), as TPR - FPR ("Benchmark score").
"""
import collections
import json
import os
import re
import sys

from score_owasp import metrics
from score_sard import cwes_of

ACCEPT = {79: {79, 80}, 89: {89, 564}}
NAME = re.compile(r"^(?P<id>\d+)-v[\d.]+_CWE(?P<cwe>\d+)_[01]\.(?:php|txt)$")


def label(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        head = fh.read(4000)
    state = re.search(r"- State: (\w+)", head)
    ctx = re.search(r"- Context: (\S+)", head)
    return (state.group(1).lower() == "bad") if state else None, ctx.group(1) if ctx else "?"


def score(suite_root: str, report: str, categories=None) -> dict:
    cases = {}
    for fn in os.listdir(suite_root):
        m = NAME.match(fn)
        if not m:
            continue
        cwe = int(m.group("cwe"))
        if categories is not None and cwe not in categories:
            continue
        bad, ctx = label(os.path.join(suite_root, fn))
        if bad is not None:
            cases[fn] = (cwe, bad, ctx)
    d = json.load(open(report))
    items = d.get("findings") if "findings" in d else d.get("results", [])
    flagged = collections.defaultdict(set)
    for f in items:
        path, cw = cwes_of(f)
        flagged[os.path.basename(path)] |= cw
    per = collections.defaultdict(collections.Counter)
    for fn, (cwe, bad, ctx) in cases.items():
        hit = bool(flagged.get(fn, set()) & ACCEPT.get(cwe, {cwe}))
        k = ("TP" if hit else "FN") if bad else ("FP" if hit else "TN")
        per[f"CWE-{cwe}"][k] += 1
        per[f"context:{ctx}"][k] += 1
    res, tot = {}, collections.Counter()
    for cat in sorted(per, key=lambda c: (not c.startswith("CWE"), c)):
        res[cat] = metrics(per[cat])
        if cat.startswith("CWE"):
            tot.update(per[cat])
    res["_overall"] = metrics(tot)
    scored = [v["youden"] for k, v in res.items() if k.startswith("CWE")]
    res["_avg_youden"] = round(sum(scored) / len(scored), 3) if scored else 0.0
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2]), indent=1))
