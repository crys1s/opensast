"""Score a opensast (or Semgrep) JSON report against NIST's Juliet 1.3 suites: C# (SARD #110),
Java (SARD #111) and C/C++ (SARD #112).

Juliet puts the flawed and the fixed code in the same test case: the flaw is in methods named
``Bad...`` (``Bad()``, ``BadSink``, ``BadSource``) and in files named ``..._bad.cs``; the fixed
variants are in ``Good...`` methods (``GoodG2B``, ``GoodB2G``, ``GoodG2BSink``) and
``..._goodG2B.cs``-style files. A case split over files (``_51a.cs``, ``_51b.cs``,
``_81_bad.cs``) counts once.

Each case is scored twice: its bad part is a TP when a finding of an accepted CWE falls inside
a bad method (FN otherwise), its good part an FP when one falls inside a good method (TN
otherwise). Methods are located with tree-sitter's C# and Java grammars; in C and C++ the bad
and good code are the ``#ifndef OMITBAD`` and ``#ifndef OMITGOOD`` blocks. Scores are per CWE,
as for the OWASP Benchmark: TPR - FPR ("Benchmark score").
"""
import collections
import json
import os
import re
import sys

from score_owasp import metrics
from score_sard import cwes_of

# Juliet CWE -> the CWEs a finding may carry to count for it
ACCEPT = {
    78: {78, 77}, 89: {89, 564}, 90: {90}, 643: {643, 91}, 80: {79, 80}, 81: {79, 80, 81}, 83: {79, 80, 83},
    601: {601}, 113: {113, 93}, 23: {22, 23, 36, 73}, 36: {22, 23, 36, 73}, 117: {117, 93}, 134: {134},
    470: {470}, 94: {94, 95}, 327: {327, 326, 328}, 328: {328, 327, 916}, 338: {338, 330}, 614: {614, 1004},
}
# Java and C/C++: the same CWE numbers, plus the ones only those suites have
ACCEPT.update({
    15: {15}, 209: {209, 497}, 256: {256, 312, 260}, 259: {259, 798, 321, 260}, 319: {319, 941},
    321: {321, 798, 259}, 329: {329}, 400: {400, 789, 770}, 789: {789, 400}, 598: {598},
    121: {121, 120, 787, 676, 242, 125}, 122: {122, 120, 787, 676, 242, 125}, 242: {242, 676, 120},
    676: {676, 120, 242}, 415: {415}, 416: {416}, 369: {369}, 190: {190}, 191: {191}, 367: {367}, 377: {377},
    244: {244}, 114: {114},
})
EXT = {"csharp": r"\.cs", "java": r"\.java", "c": r"\.(?:c|cpp)"}


def case_re(lang: str):
    return re.compile(rf"^(?P<case>CWE(?P<cwe>\d+)_.+?_\d+)(?:[a-e]|_bad|_good\w*)?{EXT[lang]}$")


CASE = case_re("csharp")


def c_regions(path):
    """C/C++: the #ifndef OMITBAD and #ifndef OMITGOOD blocks."""
    out, cur, start = [], None, 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            t = line.strip()
            if t.startswith("#ifndef OMITBAD"):
                cur, start = "bad", n
            elif t.startswith("#ifndef OMITGOOD"):
                cur, start = "good", n
            elif cur and t.startswith("#endif") and ("OMITBAD" in t or "OMITGOOD" in t):
                out.append((start, n, cur))
                cur = None
    return out


def methods(path, lang: str = "csharp"):
    """[(start line, end line, "bad" | "good")] for one test case file."""
    if lang == "c":
        return c_regions(path)
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    if lang == "java":
        from opensast.ir.lower_java import parser
    else:
        from opensast.ir.lower_csharp import parser
    src = open(path, "rb").read()
    tree = parser().parse(src)
    name = os.path.basename(path)
    whole = "bad" if re.search(r"_bad\.\w+$", name) else ("good" if re.search(r"_good\w*\.\w+$", name) else None)
    out, stack = [], [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type in ("method_declaration", "constructor_declaration", "local_function_statement"):
            nm = n.child_by_field_name("name")
            m = nm.text.decode().lower() if nm is not None else ""
            kind = "bad" if m.startswith("bad") else ("good" if m.startswith("good") else whole)
            if kind:
                out.append((n.start_point[0] + 1, n.end_point[0] + 1, kind))
        stack.extend(n.children)
    return out


def score(suite_root: str, report: str, categories=None, lang: str = "csharp") -> dict:
    CASE = case_re(lang)
    cases = {}                                       # case -> cwe
    regions = {}                                     # relative path -> [(start, end, kind)]
    for dirpath, _dirs, files in os.walk(suite_root):
        for fn in files:
            m = CASE.match(fn)
            if not m:
                continue
            cwe = int(m.group("cwe"))
            if categories is not None and cwe not in categories:
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), suite_root).replace(os.sep, "/")
            cases[m.group("case")] = cwe
            regions[rel] = methods(os.path.join(dirpath, fn), lang)
    d = json.load(open(report))
    items = d.get("findings") if "findings" in d else d.get("results", [])
    hits = collections.defaultdict(set)              # case -> {"bad", "good"}
    for f in items:
        path, cw = cwes_of(f)
        path = path.replace(os.sep, "/")
        m = CASE.match(os.path.basename(path))
        if not m or m.group("case") not in cases or not cw & ACCEPT.get(cases[m.group("case")], set()):
            continue
        line = f.get("line") or f.get("start", {}).get("line", 0)
        rel = next((r for r in (path, path.split(suite_root.rstrip("/") + "/", 1)[-1]) if r in regions), None)
        if rel is None:
            rel = next((r for r in regions if path.endswith(r) or r.endswith(path)), None)
        for start, end, kind in regions.get(rel, []):
            if start <= line <= end:
                hits[m.group("case")].add(kind)
    per = collections.defaultdict(collections.Counter)
    for case, cwe in cases.items():
        h = hits.get(case, set())
        per[f"CWE-{cwe}"]["TP" if "bad" in h else "FN"] += 1
        per[f"CWE-{cwe}"]["FP" if "good" in h else "TN"] += 1
    res, tot = {}, collections.Counter()
    for cat, c in sorted(per.items(), key=lambda kv: int(kv[0][4:])):
        tot.update(c)
        res[cat] = metrics(c)
    res["_overall"] = metrics(tot)
    scored = [v["youden"] for k, v in res.items() if not k.startswith("_")]
    res["_avg_youden"] = round(sum(scored) / len(scored), 3) if scored else 0.0
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2], lang=sys.argv[3] if len(sys.argv) > 3 else "csharp"), indent=1))
