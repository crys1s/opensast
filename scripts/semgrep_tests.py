"""Score OpenSAST on the annotated test files of Semgrep's rules, for chosen CWEs (internal use).

  python scripts/semgrep_tests.py SEMGREP_RULES_CHECKOUT [--areas auth,authz,sqli,session]
                                  [--out results.json] [--compare old.json] [--keep DIR]

Semgrep's rules repository ships a test file next to each rule, with ``# ruleid: <id>`` above a
line the rule must report and ``# ok: <id>`` above one it must not. Those annotations are a ready
labelled corpus: this script copies the test files of the rules whose CWE is in the chosen areas
(one folder per rule, so files do not see each other), scans them with OpenSAST, and scores each
``ruleid`` line as found (a finding of an accepted CWE on that line or the next two) or missed, and
each ``ok`` line with such a finding as a false positive.

Licence: the Semgrep Rules License allows use "only for your own internal business purposes".
Nothing from the checkout is written into this repository: the copies live in a temporary folder
(or ``--keep``) and the results only hold counts, rule ids and line numbers. Needs PyYAML (a
development tool, not an OpenSAST dependency).
"""
import argparse
import collections
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

AREAS = {
    "auth": {287, 290, 306, 307, 345, 347, 521, 522, 256, 257, 259, 640, 798, 916, 1390, 1391},
    "authz": {269, 284, 285, 352, 639, 862, 863, 915},
    "sqli": {89, 564, 943},
    "session": {331, 384, 539, 613, 614, 1004, 1275},
}
# a finding counts for a label when one of its CWEs is in the label CWE's family
FAMILIES = [
    {89, 564}, {943}, {352}, {614, 311, 319}, {1004}, {1275}, {613, 384}, {539, 315},
    {798, 259, 321, 1392}, {522, 256, 257, 312, 319, 916, 328, 327}, {521},
    {287, 290, 306, 345, 346, 347, 295}, {284, 285, 269, 639, 862, 863, 732}, {915, 1321}, {307, 799}, {640},
    {331, 330, 338},
]
LANGS = {"python": ".py", "java": ".java", "javascript": ".js", "typescript": ".ts", "csharp": ".cs", "php": ".php",
         "go": ".go", "ruby": ".rb", "c": ".c", "kotlin": ".kt", "scala": ".scala"}
TEST_EXTS = tuple(sorted(set(LANGS.values()) | {".jsx", ".tsx", ".mjs", ".html", ".erb", ".cshtml", ".xml",
                                                  ".properties", ".yml", ".json"}))
ANN = re.compile(r"(?:#|//|<!--|/\*|--)\s*(ruleid|ok)\s*:\s*([\w.\-]+(?:\s*,\s*[\w.\-]+)*)")


def family(cwe):
    for f in FAMILIES:
        if cwe in f:
            return f
    return {cwe}


def rules_in(root, areas):
    import yaml
    want = set().union(*(AREAS[a] for a in areas))
    out = []
    for path in glob.glob(os.path.join(root, "**", "*.yaml"), recursive=True):
        if ".test." in path or os.sep + "." in path or "problem-based-packs" in path:
            continue
        try:
            doc = yaml.safe_load(open(path, encoding="utf-8"))
        except Exception:
            continue
        for r in (doc or {}).get("rules", []) or []:
            langs = [l for l in r.get("languages", []) if l in LANGS]
            cwes = [int(m.group(1)) for c in (r.get("metadata") or {}).get("cwe") or []
                    for m in [re.match(r"CWE-(\d+)", str(c))] if m]
            hit = [c for c in cwes if c in want]
            if not langs or not hit:
                continue
            tests = [p for p in glob.glob(path[:-5] + ".*") if p.endswith(TEST_EXTS) and not p.endswith(".yaml")
                     and ".fixed." not in os.path.basename(p)]      # autofix output: already fixed
            if tests:
                area = next(a for a in areas if hit[0] in AREAS[a])
                out.append({"id": r["id"], "cwe": hit[0], "area": area, "lang": langs[0], "tests": tests,
                            "rule": os.path.relpath(path, root)})
    return out


def labels_of(test_path, rule_id):
    """[(kind, first line, last line)] for the annotations of this rule: from the line after the comment
    (or the comment's own line when code precedes it) up to two lines on, but never past the next
    annotation, so one label does not take the next case's finding."""
    out = []
    lines = open(test_path, encoding="utf-8", errors="replace").read().split("\n")
    marks = [i for i, line in enumerate(lines, 1) if ANN.search(line)]
    for i, line in enumerate(lines, 1):
        m = ANN.search(line)
        if not m or rule_id not in [x.strip() for x in m.group(2).split(",")]:
            continue
        first = i if line[:m.start()].strip() else i + 1
        nxt = next((j for j in marks if j > i), None)
        last = min(first + 2, nxt - 1) if nxt else first + 2
        out.append((m.group(1), first, max(first, last)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("semgrep")
    ap.add_argument("--areas", default="auth,authz,sqli,session")
    ap.add_argument("--out")
    ap.add_argument("--compare")
    ap.add_argument("--keep")
    ap.add_argument("--opensast-args", default="")
    ap.add_argument("--python", default=sys.executable,
                    help="the interpreter whose installed opensast scans (another worktree's .venv, for a before run)")
    a = ap.parse_args(argv)
    areas = a.areas.split(",")
    rules = rules_in(a.semgrep, areas)
    work = a.keep or tempfile.mkdtemp(prefix="opensast-sgtests-")
    if a.keep and os.path.isdir(work):
        shutil.rmtree(work)
    os.makedirs(work, exist_ok=True)
    cases = []                                         # (rule, rel file, kind, first line, last line)
    for r in rules:
        # one folder per rule file: several rules share an id (jsonwebtoken's and jose's hardcoded-jwt-secret)
        d = os.path.join(work, re.sub(r"[^\w.\-]", "_", r["rule"][:-5].replace(os.sep, "__")))
        os.makedirs(d, exist_ok=True)
        for t in r["tests"]:
            dest = os.path.join(d, os.path.basename(t))
            shutil.copyfile(t, dest)
            rel = os.path.relpath(dest, work).replace(os.sep, "/")
            for kind, line, last in labels_of(t, r["id"]):
                cases.append((r, rel, kind, line, last))
    report = os.path.join(work, "_report.json")
    cmd = [a.python, "-m", "opensast", "scan", work, "-f", "json", "-o", report, "--fail-on", "NEVER",
           "--no-secrets", *a.opensast_args.split()]
    # run from the work folder: `python -m opensast` imports from the current directory first, so
    # running from a checkout would scan with that checkout's code instead of the interpreter's
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, cwd=work)
    findings = collections.defaultdict(list)            # rel file -> [(line, {cwe})]
    for f in json.load(open(report, encoding="utf-8")).get("findings", []):
        cw = {int(m.group(1)) for c in (f.get("cwes") or [f.get("cwe")]) for m in [re.search(r"(\d+)", str(c))] if m}
        findings[f["file"].replace(os.sep, "/")].append((f["line"], cw, f["rule_id"]))
    per = collections.defaultdict(collections.Counter)
    detail = []
    for r, rel, kind, line, last in cases:
        fam = family(r["cwe"])
        hit = any(line <= fl <= last and cw & fam for fl, cw, _rid in findings.get(rel, []))
        k = (r["area"], r["cwe"], r["lang"])
        if kind == "ruleid":
            per[k]["TP" if hit else "FN"] += 1
        else:
            per[k]["FP" if hit else "TN"] += 1
        detail.append({"rule": r["id"], "file": rel, "line": line, "kind": kind, "hit": hit, "area": r["area"],
                       "cwe": r["cwe"], "lang": r["lang"]})

    def m(c):
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        return (round(tp / (tp + fn), 3) if tp + fn else None, round(tp / (tp + fp), 3) if tp + fp else None)

    totals = collections.defaultdict(collections.Counter)
    print(f"{len(rules)} Semgrep rules, {sum(1 for c in cases if c[2] == 'ruleid')} ruleid and "
          f"{sum(1 for c in cases if c[2] == 'ok')} ok lines")
    print(f"{'area':8} {'CWE':9} {'lang':11} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4}  recall  precision")
    for k in sorted(per):
        c = per[k]
        totals[k[0]].update(c)
        totals["_all"].update(c)
        r_, p_ = m(c)
        print(f"{k[0]:8} CWE-{k[1]:<5} {k[2]:11} {c['TP']:4} {c['FN']:4} {c['FP']:4} {c['TN']:4}  {r_!s:6}  {p_}")
    print()
    for k in sorted(totals):
        c = totals[k]
        r_, p_ = m(c)
        print(f"{k:8} TP={c['TP']} FN={c['FN']} FP={c['FP']} TN={c['TN']}  recall={r_} precision={p_}")
    res = {"rules": len(rules), "per": {f"{a}|{c}|{l}": dict(v) for (a, c, l), v in per.items()},
           "totals": {k: dict(v) for k, v in totals.items()}, "detail": detail}
    if a.out:
        json.dump(res, open(a.out, "w", encoding="utf-8"), indent=1)
    if a.compare:
        old = json.load(open(a.compare, encoding="utf-8"))
        before = {(d["file"], d["line"], d["kind"]): d["hit"] for d in old["detail"]}
        gained = [d for d in detail if d["kind"] == "ruleid" and d["hit"] and not before.get((d["file"], d["line"], "ruleid"))]
        lost = [d for d in detail if d["kind"] == "ruleid" and not d["hit"] and before.get((d["file"], d["line"], "ruleid"))]
        new_fp = [d for d in detail if d["kind"] == "ok" and d["hit"] and not before.get((d["file"], d["line"], "ok"))]
        print(f"\nvs {a.compare}: gained {len(gained)}, lost {len(lost)}, new false positives {len(new_fp)}")
        for d in lost + new_fp:
            print(f"  {'LOST' if d['kind'] == 'ruleid' else 'NEW FP'} {d['rule']} {d['file']}:{d['line']}")
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
