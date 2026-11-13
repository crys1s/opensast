"""Score a opensast or Semgrep JSON report against a hand-labelled set (bench/labels/*.json).

scope=file : a label is hit when the tool reports one of its CWEs anywhere in that file, or
             reports one elsewhere whose tainted value entered in that file (the first step of
             the finding's trace, or one of its other_sources): DVWA reads input in
             source/<level>.php and uses it in index.php. A label may also name files in
             "covered_by" whose findings count for it (DVWA's DOM XSS lives in xss_d/index.php).
scope=line : a label is hit when the tool reports one of its CWEs within `tolerance` lines.
For line scope, findings in the labelled files that match no label are counted as false positives
(only those with one of `unlabelled_cwes`, when the label set names them: a set that labels
injection flaws does not count a weak-hash finding against the tool).
"""
import json, re, sys, collections

def findings(report):
    d = json.load(open(report))
    out = []
    for f in d.get("findings", d.get("results", [])):
        if "rule_id" in f:
            vals, path, line = f.get("cwes") or [f["cwe"]], f["file"], f["line"]
            trace = f.get("trace") or []
            source = [trace[0].get("file")] if trace else []
            source += f.get("other_sources") or []       # other files the value can come from
        else:
            vals = f.get("extra", {}).get("metadata", {}).get("cwe", []) or []
            vals = [vals] if isinstance(vals, str) else vals
            path, line, source = f["path"], f["start"]["line"], []
        cw = {int(m.group(1)) for v in vals for m in [re.search(r"CWE-(\d+)", str(v))] if m}
        out.append((path, line, cw, source or [path]))
    return out

def norm(p, root):
    return p.split(root, 1)[1].lstrip("/") if root and root in p else p

def score(labels_file, report, root=""):
    spec = json.load(open(labels_file))
    rows = findings(report)
    fs = [(norm(p, root), l, c) for p, l, c, _src in rows]
    sources = [[norm(x, root) for x in src] for _p, _l, _c, src in rows]
    per = collections.defaultdict(collections.Counter)
    used = set()
    for lab in spec["labels"]:
        want = set(lab["cwes"])
        if spec["scope"] == "file":
            files = [lab["file"], *lab.get("covered_by", [])]
            hit = any((any(p.endswith(f) for f in files) or any(x.endswith(lab["file"]) for x in src)) and c & want
                      for (p, l, c), src in zip(fs, sources))
        else:
            tol = spec.get("tolerance", 0)
            idx = [i for i, (p, l, c) in enumerate(fs) if p.endswith(lab["file"]) and abs(l - lab["line"]) <= tol and c & want]
            used.update(idx)
            hit = bool(idx)
        per[lab["category"]][("TP" if hit else "FN") if lab["real"] else ("FP" if hit else "TN")] += 1
    if spec["scope"] == "line":
        only = set(spec["unlabelled_cwes"]) if spec.get("unlabelled_cwes") else None
        for i, (p, l, c) in enumerate(fs):
            if only is not None and not c & only:
                continue
            if i not in used and any(p.endswith(f) for f in spec["files"]):
                per["_unlabelled_findings"]["FP"] += 1
    tot = collections.Counter()
    res = {}
    for k, c in sorted(per.items()):
        tot.update(c)
        res[k] = m(c)
    res["_overall"] = m(tot)
    return res

def m(c):
    tp, fp, fn, tn = c["TP"], c["FP"], c["FN"], c["TN"]
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None}

if __name__ == "__main__":
    print(json.dumps(score(*sys.argv[1:]), indent=1))
