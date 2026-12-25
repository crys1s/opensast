"""The Go tree-sitter engine (opensast/analyzers/go_taint.py): every `expect:` comment under
tests/probes/go/vulnerable is reported on its line, the safe twins under tests/probes/go/safe
produce no injection-class finding."""
import os
import re
import unittest

from opensast import engine, rules
from opensast.engine import ScanOptions, scan
from opensast.ir import lower_go

HERE = os.path.join(os.path.dirname(__file__), "probes", "go")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")
INJECTION = set(rules.TAINT_RULE_FOR.values())


def expected(folder):
    out = set()
    for dirpath, _dirs, files in os.walk(folder):
        for name in files:
            rel = os.path.relpath(os.path.join(dirpath, name), folder).replace(os.sep, "/")
            with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    m = EXPECT.search(line)
                    for rule in (m.group(1).replace(",", " ").split() if m else []):
                        out.add((rel, n, rule))
    return out


@unittest.skipUnless(lower_go.available(), "tree-sitter-go is not installed (pip install \"opensast[go]\")")
class GoEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = scan(os.path.join(HERE, "vulnerable"), ScanOptions(scan_secrets=False))
        cls.safe = scan(os.path.join(HERE, "safe"), ScanOptions(scan_secrets=False))

    def test_every_expected_finding(self):
        found = {(f.file, f.line, f.rule.id) for f in self.vuln.findings}
        missing = sorted(expected(os.path.join(HERE, "vulnerable")) - found)
        self.assertFalse(missing, "not reported: " + ", ".join(f"{f}:{n} {r}" for f, n, r in missing))

    def test_safe_twins_are_quiet(self):
        noisy = sorted(f"{f.file}:{f.line} {f.rule.id}" for f in self.safe.findings if f.rule.id in INJECTION)
        self.assertFalse(noisy, "false positives: " + ", ".join(noisy))

    def test_cross_package_trace(self):
        f = next(f for f in self.vuln.findings if f.file == "store/store.go" and f.rule.id == "SAST-SQLI-001")
        self.assertIn("handlers/http.go", " ".join(s.file for s in f.trace))   # the source is in the caller

    def test_no_engine_errors(self):
        self.assertFalse([e for e in self.vuln.errors + self.safe.errors if e["kind"] == "error"])



if __name__ == "__main__":
    unittest.main()
