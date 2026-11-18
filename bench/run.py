"""Benchmark harness: fetch pinned targets, scan them with opensast (and optionally Semgrep), score, gate.

  python -m bench.run                       # scan + score, write bench/results/latest.json
  python -m bench.run --gate                # also compare with bench/baseline.json, exit 1 on regression
  python -m bench.run --write-baseline      # accept the current scores as the new baseline
  python -m bench.run --tool semgrep        # reference run with Semgrep (p/default)
  python -m bench.run --only DVWA,DSVW      # subset
  python -m bench.run --list                # every target, default or optional (named with --only)
  python -m bench.run --only DVNA --triage  # also score after AI triage: retention and FP removal
  python -m bench.run --only DVNA --triage --opensast-args "--profile coverage"   # the coverage-tier gate
  python -m bench.run --only NIST-PHP-2022-full --suite NIST-PHP-2022-full=C:/dl/php-suite.zip
                                            # a full NIST suite you downloaded yourself
  python -m bench.sample C:/dl/php-suite C:/dl/php-sample --every 100
                                            # a slice of a per-case suite, then --suite NAME=C:/dl/php-sample
"""
import argparse, json, os, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score_owasp, score_labels, score_sard, score_juliet, score_php2022, score_manifest, score_precision  # noqa: E402
import triage_eval  # noqa: E402

CACHE = Path(os.environ.get("OPENSAST_BENCH_CACHE", HERE / ".cache"))
SUITES = {}                                          # --suite NAME=PATH: a suite downloaded by hand

def fetch_archive(t):
    """A suite published as a zip (NIST's full SARD downloads): download once, check its SHA-256
    when the corpus pins one, unpack. A copy you downloaded yourself can be named with
    --suite NAME=PATH (a .zip or an unpacked folder) instead."""
    import hashlib, urllib.request, zipfile
    local = SUITES.get(t["name"])
    if local and Path(local).is_dir():
        return Path(local)
    dest = CACHE / t["name"]
    if (dest / ".unpacked").exists():
        return dest
    zpath = Path(local) if local else CACHE / (t["name"] + ".zip")
    if not zpath.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        print(f"downloading {t['archive']} ({t.get('size', 'large')}) ...", flush=True)
        tmp = zpath.with_suffix(".part")
        # NIST's server answers 403 to Python's default user agent
        req = urllib.request.Request(t["archive"], headers={"User-Agent": "opensast-bench/1.0"})
        with urllib.request.urlopen(req) as r, open(tmp, "wb") as out:
            shutil.copyfileobj(r, out, 1 << 20)
        tmp.replace(zpath)
    if t.get("sha256"):
        h = hashlib.sha256()
        with open(zpath, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != t["sha256"]:
            sys.exit(f"{zpath}: SHA-256 {h.hexdigest()} does not match the corpus ({t['sha256']})")
    print(f"unpacking {zpath} ...", flush=True)
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        root = dest.resolve()
        for info in z.infolist():                    # no member may land outside dest (zip slip)
            target = (dest / info.filename).resolve()
            if root not in target.parents and target != root:
                sys.exit(f"{zpath}: unsafe member path {info.filename}")
        z.extractall(dest)
        for inner in [n for n in z.namelist() if n.lower().endswith(".zip")]:
            with zipfile.ZipFile(dest / inner) as zi:   # NIST nests one zip in another
                zi.extractall((dest / inner).with_suffix(""))
    (dest / ".unpacked").write_text(t["archive"])
    return dest


def fetch(t):
    if t.get("archive"):
        return fetch_archive(t)
    dest = CACHE / t["name"]
    if shutil.which("git") is None:
        if not dest.exists():
            sys.exit(f"git is not installed and {dest} is not in the cache")
        return dest  # pre-populated cache (e.g. an image built with WITH_GIT=0)
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", t["repo"]], check=True)
        if t.get("sparse"):                  # a large repository: fetch only the paths we scan
            subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", *t["sparse"]], check=True)
    have = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if have != t["commit"]:
        fetch_cmd = ["git", "-C", str(dest), "fetch", "-q", "--depth", "1"]
        if t.get("sparse"):
            fetch_cmd.append("--filter=blob:none")
        subprocess.run(fetch_cmd + ["origin", t["commit"]], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest

SCAN_TIMEOUT = None          # seconds per scan (--scan-timeout); None waits for ever


class ScanTimeout(Exception):
    pass


def _kill_tree(proc):
    """Stop a scan and everything it started (on Windows a venv's python.exe starts the real
    interpreter as a child, which killing the parent alone would leave running)."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
    else:
        proc.kill()
    proc.wait()


def scan(tool, target_dir, out, semgrep_config="p/default", extra=()):
    t0 = time.time()
    if os.path.exists(out):
        os.unlink(out)     # never score a report left over from an earlier run
    if tool == "opensast":
        cmd = [sys.executable, "-m", "opensast", "scan", str(target_dir), "-f", "json", "-o", str(out), "--fail-on", "NEVER", *extra]
    else:
        cmd = ["semgrep", "scan", "--config", semgrep_config, "--json", "-o", str(out), "--metrics=off", "-q", str(target_dir)]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        _out, err = proc.communicate(timeout=SCAN_TIMEOUT)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        raise ScanTimeout(f"{target_dir}: no result after {SCAN_TIMEOUT} s")
    if not os.path.exists(out):
        sys.exit(f"{tool} produced no report for {target_dir} (exit {proc.returncode}):\n{(err or '')[-2000:]}")
    return round(time.time() - t0, 1)

def scan_split(tool, target_dir, out, pattern, semgrep_config="p/default", extra=()):
    """Scan each folder matching ``pattern`` (a glob under the target) on its own and merge the
    reports, with paths relative to the target. For suites of independent test cases too large
    to analyse as one project (Juliet Java: one folder per CWE)."""
    t0 = time.time()
    merged = None
    parts = sorted(p for p in Path(target_dir).glob(pattern) if p.is_dir())
    for i, part in enumerate(parts, 1):
        tmp = Path(str(out) + f".part{i}")
        scan(tool, part, tmp, semgrep_config, extra)
        d = json.load(open(tmp))
        rel = part.relative_to(target_dir).as_posix()
        key = "findings" if "findings" in d else "results"
        for f in d.get(key, []):
            if "file" in f:
                f["file"] = f"{rel}/{f['file']}"
            elif "path" in f:
                f["path"] = f"{rel}/{f['path']}"
        if merged is None:
            merged = d
        else:
            merged[key].extend(d.get(key, []))
        tmp.unlink()
        print(f"  {rel}: {len(d.get(key, []))} findings ({i}/{len(parts)})", flush=True)
    json.dump(merged or {"findings": []}, open(out, "w"))
    return round(time.time() - t0, 1)


def _link_dir(link, target):
    """A directory link the scanner walks into: a junction on Windows (no admin rights needed),
    a symlink elsewhere."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def scan_batches(tool, target_dir, out, size, semgrep_config="p/default", extra=(), name="batch"):
    """Scan the case folders directly under ``target_dir`` ``size`` at a time and merge the
    reports. For NIST's per-case suites (32,000 to 250,000 independent case folders): each batch
    is a folder of links to its cases, so report paths stay ``<case>/...`` and nothing is copied."""
    t0 = time.time()
    cases = sorted(p.name for p in Path(target_dir).iterdir() if p.is_dir())
    merged = {"findings": [], "errors": []}
    work = CACHE / f"{name}.batches"
    work.mkdir(parents=True, exist_ok=True)
    nb = (len(cases) + size - 1) // size
    for i in range(nb):
        bdir = work / f"b{i + 1}"
        if bdir.exists():
            _unlink_batch(bdir)
        bdir.mkdir()
        try:
            for c in cases[i * size:(i + 1) * size]:
                _link_dir(bdir / c, Path(target_dir) / c)
            tmp = Path(str(out) + f".batch{i + 1}")
            scan(tool, bdir, tmp, semgrep_config, extra)
            with open(tmp, encoding="utf-8") as fh:
                d = json.load(fh)
            key = "findings" if "findings" in d else "results"
            merged["findings"].extend(d.get(key, []))
            merged["errors"].extend(d.get("errors", []))
            tmp.unlink()
            print(f"  batch {i + 1}/{nb}: {len(d.get(key, []))} findings ({round(time.time() - t0)}s)", flush=True)
        finally:
            _unlink_batch(bdir)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(merged, fh)
    return round(time.time() - t0, 1)


def _unlink_batch(bdir):
    """Remove a batch folder: each entry is a link, removed as a link (never rmtree, which
    could follow it into the suite)."""
    for e in os.scandir(bdir):
        os.rmdir(e.path) if os.name == "nt" else os.unlink(e.path)
    os.rmdir(bdir)


def prepare(t, src):
    """The directory to scan: the target as fetched, or a copy with files renamed (a suite that
    ships test cases as .txt) when the target asks for it."""
    scan_dir = src / t["scan"]
    ren = t.get("rename_ext")
    if not ren:
        return scan_dir
    out = CACHE / (t["name"] + ".prepared")
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    old, new = ren
    for p in scan_dir.rglob("*" + old):
        dest = out / p.relative_to(scan_dir).with_suffix(new)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dest)
    return out

def score(t, src, report, scanned=None):
    if t["scorer"] == "owasp":
        return score_owasp.score(str(src / t["expected"]), str(report))
    cats = set(t["categories"]) if t.get("categories") else None
    if t["scorer"] == "sard":
        return score_sard.score(str(src / t["scan"]), str(report), cats)
    if t["scorer"] == "juliet":
        return score_juliet.score(str(src / t["scan"]), str(report), cats, t.get("lang", "csharp"))
    if t["scorer"] == "php2022":
        return score_php2022.score(str(scanned or src / t["scan"]), str(report), cats)
    if t["scorer"] == "manifest":                     # NIST's per-case layout (manifest.sarif)
        return score_manifest.score(str(scanned or src / t["scan"]), str(report), cats)
    if t["scorer"] == "precision":                    # healthy code: findings per 10k lines, no labels
        return score_precision.score(str(scanned or src / t["scan"]), str(report), t["lang"])
    return score_labels.score(str(HERE / t["labels"]), str(report), str(src / t["scan"]).rstrip("/.") + "/")

def gate(cur, base, tol):
    """Regression = any category whose recall drops, or whose precision drops, by more than tol;
    on healthy code (scorer "precision"), any rule reported more often than in the baseline,
    including a rule the baseline did not have."""
    bad = []
    for name, c in cur["targets"].items():
        b = base["targets"].get(name)
        if b is None or "_overall" not in c["scores"] or "loc" not in c["scores"]["_overall"]:
            continue
        for rule, cm in c["scores"].items():
            if rule.startswith("_") or not isinstance(cm, dict):
                continue
            was = (b["scores"].get(rule) or {}).get("findings", 0)
            if cm["findings"] > was:
                bad.append(f"{name}/{rule} findings {was} -> {cm['findings']} (healthy code)")
    for name, b in base["targets"].items():
        c = cur["targets"].get(name)
        if c is None:
            continue
        if c.get("timeout") and not b.get("timeout"):
            bad.append(f"{name} timed out (the baseline finished)")
            continue
        for cat, bm in b["scores"].items():
            cm = c["scores"].get(cat)
            if not isinstance(bm, dict) or cm is None or "findings" in bm:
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
    ap.add_argument("--no-project-packs", action="store_true",
                    help="ignore the per-target model packs in bench/packs/ (to see what they add)")
    ap.add_argument("--tolerance", type=float, default=0.0)
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--suite", action="append", default=[], metavar="NAME=PATH",
                    help="use a suite you downloaded yourself (.zip or unpacked folder) for target NAME")
    ap.add_argument("--list", action="store_true", help="list the targets and exit")
    ap.add_argument("--set", dest="target_set", metavar="NAME",
                    help="run the targets of a set, e.g. healthy (every pinned healthy-code project)")
    ap.add_argument("--scan-timeout", type=int, metavar="SECONDS",
                    help="stop a scan that runs longer and record the target as timed out")
    ap.add_argument("--triage", action="store_true",
                    help="scan with --triage and also score with the findings triage dismissed removed: reports "
                         "retention (real findings kept) and FP removal per category; never part of the gate")
    a = ap.parse_args()
    if a.write_baseline and "coverage" in a.opensast_args.split():
        ap.error("--write-baseline with --profile coverage: the baseline is the default tier's")
    global SCAN_TIMEOUT
    SCAN_TIMEOUT = a.scan_timeout
    for item in a.suite:
        name, _, path = item.partition("=")
        SUITES[name] = path
    corpus = json.load(open(HERE / "corpus.json"))["targets"]
    if a.list:
        for t in corpus:
            kind = "zip " if t.get("archive") else "git "
            print(f"{t['name']:22} {'optional' if t.get('optional') else 'default ':9} {kind} {t.get('note', '')[:90]}")
        return 0
    if a.only:
        corpus = [t for t in corpus if t["name"] in a.only.split(",")]
    elif a.target_set:
        corpus = [t for t in corpus if t.get("set") == a.target_set]
    else:
        corpus = [t for t in corpus if not t.get("optional")]   # large suites run only when named
    outdir = Path(a.out); outdir.mkdir(parents=True, exist_ok=True)
    res = {"tool": a.tool, "targets": {}}
    for t in corpus:
        src = fetch(t)
        report = outdir / f"{t['name']}.{a.tool}.json"
        extra = a.opensast_args.split() + t.get("args", [])
        if a.triage and a.tool == "opensast" and "--triage" not in extra:
            extra.append("--triage")
        if a.triage and a.tool == "opensast" and "--triage-min-severity" not in extra:
            extra += ["--triage-min-severity", "INFO"]     # the triage gate scores every labelled finding
        if t.get("models") and not a.no_project_packs:
            extra += ["--models", str(HERE / t["models"])]   # the target's own helpers, see bench/packs/
        scanned = prepare(t, src)
        try:
            if t.get("batch"):
                secs = scan_batches(a.tool, scanned, report, t["batch"], a.semgrep_config, extra, t["name"])
            elif t.get("split"):
                secs = scan_split(a.tool, scanned, report, t["split"], a.semgrep_config, extra)
            else:
                secs = scan(a.tool, scanned, report, a.semgrep_config, extra)
        except ScanTimeout as exc:                   # recorded, and the run goes on to the next target
            res["targets"][t["name"]] = {"commit": t["commit"], "seconds": SCAN_TIMEOUT, "timeout": True,
                                         "scores": {"_overall": {"timeout": True, "recall": None, "precision": None}}}
            print(f"{t['name']:28} TIMED OUT ({exc})", flush=True)
            continue
        s = score(t, src, report, scanned)
        if t.get("acl_labels"):                       # access-control flaws, scored apart (bench/labels/*-acl.json)
            acl = score_labels.score(str(HERE / t["acl_labels"]), str(report), str(src / t["scan"]).rstrip("/.") + "/")
            s.update({"acl:" + k: v for k, v in acl.items()})
        res["targets"][t["name"]] = {"commit": t["commit"], "seconds": secs, "scores": s}
        o = s["_overall"]
        if "loc" in o:
            print(f"{t['name']:28} findings={o['findings']} per10k={o['per10k']} loc={o['loc']} "
                  f"(tests: {o['test_findings']}) ({secs}s)", flush=True)
        else:
            print(f"{t['name']:16} recall={o['recall']} precision={o['precision']} ({secs}s)", flush=True)
            if "acl:_overall" in s:
                ac = s["acl:_overall"]
                print(f"{'':16} access control: recall={ac['recall']} precision={ac['precision']}", flush=True)
        if a.triage and a.tool == "opensast":
            filtered = outdir / f"{t['name']}.{a.tool}.triaged.json"
            counts = triage_eval.triaged_report(str(report), str(filtered))
            s2 = score(t, src, filtered, scanned)
            cmp = triage_eval.compare(s, s2) if "loc" not in o else {
                "_overall": {"findings": [o["findings"], s2["_overall"]["findings"]]}}
            res["targets"][t["name"]]["triage"] = {"verdicts": counts, "compare": cmp}
            if "loc" in o:
                print(f"{t['name']:16} triage: findings {o['findings']} -> {s2['_overall']['findings']} (healthy code, "
                      f"all false positives), about ${counts['cost_usd']:.2f}", flush=True)
            else:
                print(triage_eval.line(t["name"], cmp, counts), flush=True)
    json.dump(res, open(outdir / f"latest.{a.tool}.json", "w"), indent=1)
    if a.write_baseline:
        stable = {"tool": res["tool"], "targets": {}}
        if os.path.exists(a.baseline):                # --only X updates X and keeps every other target
            stable = json.load(open(a.baseline))
        stable["targets"].update({k: {kk: vv for kk, vv in v.items() if kk not in ("seconds", "triage")}
                                  for k, v in res["targets"].items()})
        json.dump(stable, open(a.baseline, "w"), indent=1)
        print("baseline written")
    if a.gate:
        bad = gate(res, json.load(open(a.baseline)), a.tolerance)
        for b in bad:
            print("REGRESSION", b)
        sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()
