"""Score a opensast JSON or Semgrep JSON report against an OWASP Benchmark expectedresults CSV.

A test case counts as flagged when the tool reports, in that test's file, a finding whose CWE
is in the accepted set for the test's category (same rule as the official scorecards, with a
small alias table for CWEs that tools use interchangeably).
"""
import csv, json, re, sys, collections, os

ACCEPT = {
    "cmdi": {78, 77}, "crypto": {327, 326}, "hash": {328, 327, 916}, "ldapi": {90},
    "pathtraver": {22, 23, 36, 73}, "securecookie": {614}, "sqli": {89, 564},
    "trustbound": {501}, "weakrand": {330, 338}, "xpathi": {643}, "xss": {79, 80},
    "codeinj": {94, 95}, "deserialization": {502}, "redirect": {601}, "xxe": {611, 776},
}
TEST = re.compile(r"(BenchmarkTest\d{5})")

def cwes_of(f):
    if "rule_id" in f:  # opensast
        vals = f.get("cwes") or [f.get("cwe")]
        path = f["file"]
    else:  # semgrep
        vals = f.get("extra", {}).get("metadata", {}).get("cwe", []) or []
        if isinstance(vals, str):
            vals = [vals]
        path = f["path"]
    out = set()
    for v in vals:
        m = re.search(r"CWE-(\d+)", str(v))
        if m:
            out.add(int(m.group(1)))
    return path, out

def load(report):
    d = json.load(open(report))
    items = d.get("findings") if "findings" in d else d.get("results", [])
    flagged = collections.defaultdict(set)
    for f in items:
        path, cw = cwes_of(f)
        m = TEST.search(os.path.basename(path))
        if m:
            flagged[m.group(1)] |= cw
    return flagged

def score(expected, report):
    flagged = load(report)
    per = collections.defaultdict(lambda: collections.Counter())
    for row in csv.reader(open(expected)):
        if not row or row[0].startswith("#"):
            continue
        name, cat, real = row[0], row[1], row[2].strip() == "true"
        hit = bool(flagged.get(name, set()) & ACCEPT[cat])
        per[cat][("TP" if hit else "FN") if real else ("FP" if hit else "TN")] += 1
    res = {}
    tot = collections.Counter()
    for cat, c in sorted(per.items()):
        tot.update(c)
        res[cat] = metrics(c)
    res["_overall"] = metrics(tot)
    # Benchmark's headline score is the average of per-category Youden indices
    res["_avg_youden"] = round(sum(v["youden"] for k, v in res.items() if not k.startswith("_")) / len(per), 3)
    return res

def metrics(c):
    tp, fp, fn, tn = c["TP"], c["FP"], c["FN"], c["TN"]
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "recall": round(tpr, 3),
            "precision": round(prec, 3), "fpr": round(fpr, 3), "youden": round(tpr - fpr, 3)}

if __name__ == "__main__":
    r = score(sys.argv[1], sys.argv[2])
    print(json.dumps(r, indent=1))
