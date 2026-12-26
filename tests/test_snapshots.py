"""Golden snapshots: every finding opensast reports on the sample trees, one line each.

Any change that adds, drops or moves a finding fails here, so behaviour changes are always
visible in review. When the change is intended, regenerate and commit the snapshots:

    UPDATE_SNAPSHOTS=1 python -m unittest tests.test_snapshots
"""
import difflib
import os
import unittest

from opensast.engine import ScanOptions, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAP_DIR = os.path.join(ROOT, "tests", "snapshots")
TARGETS = {
    "vulnerable": (os.path.join(ROOT, "samples", "vulnerable"), True),
    "cwe": (os.path.join(ROOT, "samples", "cwe"), True),
    "safe": (os.path.join(ROOT, "samples", "safe"), False),
}


def line_of(f):
    impact = f" impact {f.potential.name}" if f.potential > f.severity else ""
    return (f"{f.file}:{f.line} {f.rule.id} {f.rule.cwe_id} {f.severity.name}/{f.confidence.name}{impact}"
            f"{' suppressed' if f.suppressed else ''}")


def render(path, local_sources):
    result = scan(path, ScanOptions(local_sources=local_sources, show_suppressed=True))
    lines = sorted(map(line_of, result.findings))
    lines += sorted(f"error {e['file']}: {e['error']}" for e in result.errors)
    return "\n".join(lines) + "\n"


class Snapshots(unittest.TestCase):
    maxDiff = None

    def check(self, name):
        path, local = TARGETS[name]
        got = render(path, local)
        snap = os.path.join(SNAP_DIR, f"{name}.txt")
        if os.environ.get("UPDATE_SNAPSHOTS") or not os.path.exists(snap):
            os.makedirs(SNAP_DIR, exist_ok=True)
            with open(snap, "w", encoding="utf-8") as fh:
                fh.write(got)
            return
        with open(snap, encoding="utf-8") as fh:
            want = fh.read()
        if got != want:
            diff = "".join(difflib.unified_diff(want.splitlines(True), got.splitlines(True),
                                                f"snapshots/{name}.txt", "this run"))
            self.fail(f"findings changed on samples/{name}; if intended, rerun with UPDATE_SNAPSHOTS=1\n{diff}")

    def test_vulnerable(self):
        self.check("vulnerable")

    def test_cwe(self):
        self.check("cwe")

    def test_safe(self):
        self.check("safe")


if __name__ == "__main__":
    unittest.main()
