"""Copy a slice of a per-case NIST suite (one ``<id>-v1.0.0/`` folder per case, see
``score_manifest``) so a run on a 32k- or 250k-case suite can start small.

  python -m bench.sample SRC DEST --every 100            # every 100th case
  python -m bench.sample SRC DEST --cwe 89 --limit 500   # the first 500 CWE-89 cases
  python -m bench.run --only NIST-PHP-2022-full --suite NIST-PHP-2022-full=DEST

Cases are taken in id order, so ``--every`` keeps the suite's mix of CWEs, contexts and states.
DEST is replaced.
"""
import argparse
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from score_manifest import CASE_DIR, read_manifest  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("dest")
    ap.add_argument("--every", type=int, default=1, help="keep one case in N")
    ap.add_argument("--cwe", type=int, action="append", help="keep only these CWEs (repeatable)")
    ap.add_argument("--limit", type=int, help="stop after this many cases")
    a = ap.parse_args(argv)
    names = sorted((n for n in os.listdir(a.src) if CASE_DIR.match(n)), key=lambda n: int(n.split("-")[0]))
    if os.path.exists(a.dest):
        shutil.rmtree(a.dest)
    os.makedirs(a.dest)
    kept = 0
    for i, name in enumerate(names):
        if i % a.every:
            continue
        if a.cwe:
            m = os.path.join(a.src, name, "manifest.sarif")
            if not os.path.exists(m) or read_manifest(m)[0] not in a.cwe:
                continue
        shutil.copytree(os.path.join(a.src, name), os.path.join(a.dest, name))
        kept += 1
        if a.limit and kept >= a.limit:
            break
    print(f"{kept} of {len(names)} cases copied to {a.dest}")


if __name__ == "__main__":
    main()
