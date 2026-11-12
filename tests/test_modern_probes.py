"""Modern framework patterns (docs/NEXT_RUN.md, 2.2 and Appendix A): every `expect:` comment in
tests/probes/modern/vulnerable must be reported on its line, and the safe twins in
tests/probes/modern/safe must produce no injection-class finding."""
import os
import re
import unittest

from opensast import rules
from opensast.engine import ScanOptions, scan

HERE = os.path.join(os.path.dirname(__file__), "probes", "modern")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")
INJECTION = set(rules.TAINT_RULE_FOR.values()) | {"SAST-CONF-003", "SAST-CONF-004", "SAST-INTEG-004"}


class ModernProbes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = scan(os.path.join(HERE, "vulnerable"), ScanOptions(scan_secrets=False))
        cls.safe = scan(os.path.join(HERE, "safe"), ScanOptions(scan_secrets=False))

    def test_every_expected_finding(self):
        found = {(os.path.basename(f.file), f.line, f.rule.id) for f in self.vuln.findings}
        missing = []
        folder = os.path.join(HERE, "vulnerable")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    m = EXPECT.search(line)
                    for rule in (m.group(1).replace(",", " ").split() if m else []):
                        if (name, n, rule) not in found:
                            missing.append(f"{name}:{n} {rule}")
        self.assertFalse(missing, "not reported: " + ", ".join(missing))

    def test_safe_twins_are_quiet(self):
        noisy = sorted(f"{os.path.basename(f.file)}:{f.line} {f.rule.id}" for f in self.safe.findings
                       if f.rule.id in INJECTION)
        self.assertFalse(noisy, "false positives: " + ", ".join(noisy))


if __name__ == "__main__":
    unittest.main()
