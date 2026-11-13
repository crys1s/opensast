"""Score AI triage against benchmark labels (python -m bench.run --triage).

A target scanned with --triage is scored twice: as the engine reported it, and with the findings
triage called false_positive removed (needs_human is kept). The comparison per category:

  retention   TP after / TP before: the share of real findings triage kept (target >= 0.98)
  fp_removed  (FP before - FP after) / FP before: the share of the engine's noise it dismissed

Neither number is part of the gate or the baseline: triage is measured, not trusted.
"""
import json


def filter_report(report: dict) -> dict:
    """The report without the findings triage dismissed."""
    out = dict(report)
    key = "findings" if "findings" in report else "results"
    out[key] = [f for f in report.get(key, []) if (f.get("triage") or {}).get("verdict") != "false_positive"]
    return out


def verdict_counts(report: dict) -> dict:
    counts = {"true_positive": 0, "false_positive": 0, "needs_human": 0, "untriaged": 0}
    cost = 0.0
    for f in report.get("findings", []):
        t = f.get("triage") or {}
        v = t.get("verdict")
        counts[v if v in counts else "untriaged"] += 1
        cost += float(t.get("cost_usd") or 0.0)
    counts["cost_usd"] = round(cost, 4)
    return counts


def compare(before: dict, after: dict) -> dict:
    """Retention and FP removal per category of two score tables from the same scorer."""
    out = {}
    for cat, b in before.items():
        a = after.get(cat)
        if not isinstance(b, dict) or not isinstance(a, dict) or "TP" not in b:
            continue
        tp_b, fp_b = b.get("TP", 0), b.get("FP", 0)
        tp_a, fp_a = a.get("TP", 0), a.get("FP", 0)
        out[cat] = {"TP": [tp_b, tp_a], "FP": [fp_b, fp_a],
                    "retention": round(tp_a / tp_b, 3) if tp_b else None,
                    "fp_removed": round((fp_b - fp_a) / fp_b, 3) if fp_b else None,
                    "precision": [b.get("precision"), a.get("precision")]}
    return out


def triaged_report(path: str, out_path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(filter_report(report), fh)
    return verdict_counts(report)


def line(name: str, cmp: dict, counts: dict) -> str:
    o = cmp.get("_overall", {})
    ret = o.get("retention")
    fpr = o.get("fp_removed")
    low = sorted(c for c, v in cmp.items() if not c.startswith("_") and v["retention"] is not None and v["retention"] < 0.95)
    return (f"{name:16} triage: retention={ret} fp_removed={fpr} precision {o.get('precision', [None, None])[0]} -> "
            f"{o.get('precision', [None, None])[1]}; {counts['true_positive']} TP / {counts['false_positive']} FP / "
            f"{counts['needs_human']} needs human verdicts, about ${counts['cost_usd']:.2f}"
            + (f"; retention below 0.95 in: {', '.join(low)}" if low else ""))
