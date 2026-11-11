"""Benchmark harness: fetch pinned targets, scan them with opensast (and optionally Semgrep), score, gate.

  python -m bench.run                       # scan + score, write bench/results/latest.json
  python -m bench.run --gate                # also compare with bench/baseline.json, exit 1 on regression
  python -m bench.run --write-baseline      # accept the current scores as the new baseline
  python -m bench.run --tool semgrep        # reference run with Semgrep (p/default)
  python -m bench.run --only DVWA,DSVW      # subset
"""
import argparse, json, os, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score_owasp, score_labels  # noqa: E402

CACHE = Path(os.environ.get("OPENSAST_BENCH_CACHE", HERE / ".cache"))

def fetch(t):
    dest = CACHE / t["name"]
    if shutil.which("git") is None:
        if not dest.exists():
            sys.exit(f"git is not installed and {dest} is not in the cache")
        return dest  # pre-populated cache (e.g. an image built with WITH_GIT=0)
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", t["repo"]], check=True)
    have = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if have != t["commit"]:
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", t["commit"]], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest

def scan(tool, target_dir, out, semgrep_config="p/default", extra=()):
    t0 = time.time()
    if tool == "opensast":
        cmd = [sys.executable, "-m", "opensast", "scan", str(target_dir), "-f", "json", "-o", str(out), "--fail-on", "NEVER", *extra]
    else:
        cmd = ["semgrep", "scan", "--config", semgrep_config, "--json", "-o", str(out), "--metrics=off", "-q", str(target_dir)]
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL)
    return round(time.time() - t0, 1)

def score(t, src, report):
    if t["scorer"] == "owasp":
        return score_owasp.score(str(src / t["expected"]), str(report))
    return score_labels.score(str(HERE / t["labels"]), str(report), str(src / t["scan"]).rstrip("/.") + "/")

def gate(cur, base, tol):
    """Regression = any category whose recall drops, or whose precision drops, by more than tol."""
    bad = []
    for name, b in base["targets"].items():
        c = cur["targets"].get(name)
        if c is None:
            continue
        for cat, bm in b["scores"].items():
            cm = c["scores"].get(cat)
            if not isinstance(bm, dict) or cm is None:
                continue
            for k in ("recall", "precision"):
                if k == "precision" and not cm.get("TP", 0) + cm.get("FP", 0):
                    continue  # no findings at all: the recall check already reports it
                if bm.get(k) is not None and (cm.get(k) or 0) < bm[k] - tol:
                    bad.append(f"{name}/{cat} {k} {bm[k]:.3f} -> {cm.get(k) or 0:.3f}")
    return bad

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", default="opensast", choices=["opensast", "semgrep"])
    ap.add_argument("--only")
    ap.add_argument("--semgrep-config", default="p/default", help="registry pack or local rules dir")
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--baseline", default=str(HERE / "baseline.json"))
    ap.add_argument("--opensast-args", default="", help="extra scan flags, e.g. for an experimental engine flag")
    ap.add_argument("--tolerance", type=float, default=0.0)
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()
    corpus = json.load(open(HERE / "corpus.json"))["targets"]
    if a.only:
        corpus = [t for t in corpus if t["name"] in a.only.split(",")]
    outdir = Path(a.out); outdir.mkdir(parents=True, exist_ok=True)
    res = {"tool": a.tool, "targets": {}}
    for t in corpus:
        src = fetch(t)
        report = outdir / f"{t['name']}.{a.tool}.json"
        secs = scan(a.tool, src / t["scan"], report, a.semgrep_config, a.opensast_args.split())
        s = score(t, src, report)
        res["targets"][t["name"]] = {"commit": t["commit"], "seconds": secs, "scores": s}
        o = s["_overall"]
        print(f"{t['name']:16} recall={o['recall']} precision={o['precision']} ({secs}s)")
    json.dump(res, open(outdir / f"latest.{a.tool}.json", "w"), indent=1)
    if a.write_baseline:
        stable = {"tool": res["tool"], "targets": {k: {kk: vv for kk, vv in v.items() if kk != "seconds"}
                                                   for k, v in res["targets"].items()}}
        json.dump(stable, open(a.baseline, "w"), indent=1)
        print("baseline written")
    if a.gate:
        bad = gate(res, json.load(open(a.baseline)), a.tolerance)
        for b in bad:
            print("REGRESSION", b)
        sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()
