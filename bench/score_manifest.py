"""Score a opensast (or Semgrep) JSON report against a NIST SARD suite in the per-case layout
samate.nist.gov serves its test suites in: one folder per test case, ``<id>-v1.0.0/``, with
the code under ``src/`` and the ground truth in ``manifest.sarif``.

Suites in this layout: the PHP test suite - XSS, SQLi 1.0.0 (2022-05-12, 248,592 cases), the
C# vulnerability test suite (2016-09-12, 32,003 VTSG cases) and Juliet C/C++ 1.3.1 with extra
support (2022-08-11, 64,099 cases).

The manifest's ``state`` is the label:

- ``bad`` / ``good``: the whole case is flawed or safe. It is flagged when the tool reports,
  in any file of the case, a finding whose CWE is accepted for the case's CWE (TP or FP).
- ``mixed`` (Juliet): the case holds both. Its bad part is a TP when an accepted finding falls
  inside a bad region, its good part an FP when one falls inside a good region, as in
  ``score_juliet`` (C/C++ ``#ifndef OMITBAD`` / ``OMITGOOD`` blocks; ``bad*`` / ``good*``
  methods in C# and Java).

The case's CWE is the manifest's taxon. Scores are per CWE and, where the description names
one (PHP: ``Context: sql_apostrophe``), per context, as TPR - FPR ("Benchmark score"). The
scanned folder may hold any subset of the suite's case folders (``bench/sample.py``): only the
cases present are scored.
"""
import collections
import json
import os
import re
import sys

from score_owasp import metrics
from score_sard import cwes_of
import score_juliet
import score_sard

ACCEPT = {**score_sard.ACCEPT, **score_juliet.ACCEPT, 79: {79, 80}, 89: {89, 564}}
CASE_DIR = re.compile(r"^\d+-v[\d.]+$")
CONTEXT = re.compile(r"Context: (\S+)")
FILE_CWE = re.compile(r"(?i)^cwe_?(\d+)_")         # cwe_89__I_... (VTSG), CWE78_OS_... (Juliet)
LANG = {"c": "c", "cplusplus": "c", "csharp": "csharp", "java": "java"}


def read_manifest(path):
    """(cwe, state, context, language, [case files other than the shared support files])."""
    with open(path, encoding="utf-8") as fh:
        run = json.load(fh)["runs"][0]
    props = run.get("properties", {})
    taxa = [t.get("id") for tx in run.get("taxonomies", []) for t in tx.get("taxa", [])]
    if not taxa:
        taxa = [r.get("ruleId", "").replace("CWE-", "") for r in run.get("results", [])]
    cwe = next((int(t) for t in taxa if str(t).isdigit()), None)
    ctx = CONTEXT.search(props.get("description", ""))
    files = [a["location"]["uri"] for a in run.get("artifacts", [])
             if "testcasesupport" not in a["location"]["uri"]]
    if cwe is None:                                  # safe VTSG cases carry no taxon, only the file name
        cwe = next((int(m.group(1)) for f in files for m in [FILE_CWE.search(os.path.basename(f))] if m), None)
    return cwe, props.get("state"), ctx.group(1) if ctx else None, props.get("language", ""), files


def score(suite_root: str, report: str, categories=None) -> dict:
    """``suite_root``: the folder of case folders that was scanned (report paths are relative to it)."""
    cases = {}                                       # case id -> (cwe, state, context)
    regions = {}                                     # "case/rel path" -> [(start, end, kind)]
    for name in os.listdir(suite_root):
        mpath = os.path.join(suite_root, name, "manifest.sarif")
        if not CASE_DIR.match(name) or not os.path.exists(mpath):
            continue
        cwe, state, ctx, lang, files = read_manifest(mpath)
        if cwe is None or state not in ("bad", "good", "mixed"):
            continue
        if categories is not None and cwe not in categories:
            continue
        if state == "mixed":
            if lang not in LANG:
                continue                             # no way to split it into bad and good parts
            for rel in files:
                full = os.path.join(suite_root, name, rel)
                if os.path.exists(full):
                    regions[f"{name}/{rel}"] = score_juliet.methods(full, LANG[lang])
        cases[name] = (cwe, state, ctx)
    with open(report, encoding="utf-8") as fh:
        d = json.load(fh)
    items = d.get("findings") if "findings" in d else d.get("results", [])
    flagged = collections.defaultdict(set)           # case -> CWEs reported anywhere in it
    hits = collections.defaultdict(set)              # mixed case -> {"bad", "good"}
    for f in items:
        path, cw = cwes_of(f)
        path = path.replace(os.sep, "/")
        while path.startswith("./"):
            path = path[2:]
        case = path.split("/", 1)[0]
        if case not in cases:
            continue
        flagged[case] |= cw
        cwe, state, _ = cases[case]
        if state == "mixed" and cw & ACCEPT.get(cwe, {cwe}):
            line = f.get("line") or f.get("start", {}).get("line", 0)
            for start, end, kind in regions.get(path, []):
                if start <= line <= end:
                    hits[case].add(kind)
    per = collections.defaultdict(collections.Counter)
    for case, (cwe, state, ctx) in cases.items():
        if state == "mixed":
            h = hits.get(case, set())
            outcomes = ["TP" if "bad" in h else "FN", "FP" if "good" in h else "TN"]
        else:
            hit = bool(flagged.get(case, set()) & ACCEPT.get(cwe, {cwe}))
            outcomes = [("TP" if hit else "FN") if state == "bad" else ("FP" if hit else "TN")]
        for k in [f"CWE-{cwe}"] + ([f"context:{ctx}"] if ctx else []):
            for o in outcomes:
                per[k][o] += 1
    res, tot = {}, collections.Counter()
    cwe_keys = sorted((k for k in per if k.startswith("CWE")), key=lambda k: int(k[4:]))
    for cat in cwe_keys + sorted(k for k in per if not k.startswith("CWE")):
        res[cat] = metrics(per[cat])
        if cat.startswith("CWE"):
            tot.update(per[cat])
    res["_overall"] = metrics(tot)
    scored = [res[k]["youden"] for k in cwe_keys]
    res["_avg_youden"] = round(sum(scored) / len(scored), 3) if scored else 0.0
    res["_cases"] = len(cases)
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2]), indent=1))
