"""The C/C++ tree-sitter engine (opensast/analyzers/c_taint.py): every `expect:` comment under
tests/probes/c/vulnerable is reported on its line, the safe twins under tests/probes/c/safe
produce no injection-class finding, and C falls back to the regex engine when asked to."""
import os
import re
import unittest

from opensast import rules
from opensast.engine import ScanOptions, scan
from opensast.ir import lower_c

HERE = os.path.join(os.path.dirname(__file__), "probes", "c")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")
INJECTION = set(rules.TAINT_RULE_FOR.values())
OPTS = dict(scan_secrets=False, local_sources=True)


def expected(folder):
    out = set()
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                m = EXPECT.search(line)
                for rule in (m.group(1).replace(",", " ").split() if m else []):
                    out.add((name, n, rule))
    return out


@unittest.skipUnless(lower_c.available(), "tree-sitter-c is not installed (pip install \"opensast[c]\")")
class CEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = scan(os.path.join(HERE, "vulnerable"), ScanOptions(**OPTS))
        cls.safe = scan(os.path.join(HERE, "safe"), ScanOptions(**OPTS))

    def test_every_expected_finding(self):
        found = {(f.file, f.line, f.rule.id) for f in self.vuln.findings}
        missing = sorted(expected(os.path.join(HERE, "vulnerable")) - found)
        self.assertFalse(missing, "not reported: " + ", ".join(f"{f}:{n} {r}" for f, n, r in missing))

    def test_safe_twins_are_quiet(self):
        noisy = sorted(f"{f.file}:{f.line} {f.rule.id}" for f in self.safe.findings if f.rule.id in INJECTION)
        self.assertFalse(noisy, "false positives: " + ", ".join(noisy))

    def test_no_engine_errors(self):
        self.assertFalse([e for e in self.vuln.errors + self.safe.errors if e["kind"] == "error"])

    def test_macros_and_windows_branch(self):
        from opensast.ir.lower_c import parse_unit
        with open(os.path.join(HERE, "vulnerable", "server.c"), encoding="utf-8") as fh:
            unit = parse_unit("server.c", fh.read())
        self.assertEqual(unit.macros["RUN"], "system")      # the non-Windows branch

    def test_pattern_engine_on_request(self):
        r = scan(os.path.join(HERE, "vulnerable"), ScanOptions(engines={"c": "pattern"}, **OPTS))
        found = {(f.file, f.line, f.rule.id) for f in r.findings}
        self.assertNotIn(("handler.cpp", 16, "SAST-CMDI-001"), found)   # the virtual call needs the engine
        self.assertIn(("server.c", 56, "SAST-CMDI-001"), found)         # the regex engine still runs


if __name__ == "__main__":
    unittest.main()
