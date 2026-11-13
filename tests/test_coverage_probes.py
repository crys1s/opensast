"""Checklist coverage work (docs/COVERAGE_PLAN.md): every `expect:` comment in
tests/probes/coverage/vulnerable must be reported on its line, and the safe twins in
tests/probes/coverage/safe must produce none of the rules the vulnerable files expect."""
import os
import re
import unittest

from opensast.engine import ScanOptions, scan

HERE = os.path.join(os.path.dirname(__file__), "probes", "coverage")
EXPECT = re.compile(r"expect:\s*((?:SAST-[A-Z0-9\-]+[, ]*)+)")


def expectations(folder):
    out = []
    for dirpath, _dirs, files in os.walk(folder):
        for name in sorted(files):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, folder).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    m = EXPECT.search(line)
                    for rule in (m.group(1).replace(",", " ").split() if m else []):
                        out.append((rel, n, rule))
    return out


class CoverageProbes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vdir, cls.sdir = os.path.join(HERE, "vulnerable"), os.path.join(HERE, "safe")
        cls.vuln = scan(cls.vdir, ScanOptions(scan_secrets=False))
        cls.safe = scan(cls.sdir, ScanOptions(scan_secrets=False))
        cls.expected = expectations(cls.vdir)

    def rel(self, f, root):
        return os.path.relpath(os.path.join(root, f.file), root).replace(os.sep, "/") \
            if not os.path.isabs(f.file) else os.path.relpath(f.file, root).replace(os.sep, "/")

    def test_every_expected_finding(self):
        found = {(self.rel(f, self.vdir), f.line, f.rule.id) for f in self.vuln.findings}
        missing = [f"{p}:{n} {r}" for p, n, r in self.expected if (p, n, r) not in found]
        self.assertFalse(missing, "not reported: " + ", ".join(missing))

    def test_safe_twins_are_quiet(self):
        watched = {r for _p, _n, r in self.expected}
        noisy = sorted(f"{self.rel(f, self.sdir)}:{f.line} {f.rule.id}" for f in self.safe.findings
                       if f.rule.id in watched)
        self.assertFalse(noisy, "false positives: " + ", ".join(noisy))


class PropertiesProbes(unittest.TestCase):
    """.properties files cannot carry a trailing expect: comment, so their lines are listed here."""

    def findings(self, kind):
        res = scan(os.path.join(HERE, kind, "conf"), ScanOptions(scan_secrets=False))
        return {f.line for f in res.findings if f.file.endswith("application.properties") and f.rule.id == "SAST-DOS-003"}

    def test_removed_upload_limits(self):
        self.assertEqual(self.findings("vulnerable"), {2, 3})
        self.assertEqual(self.findings("safe"), set())


class DefaultCredentialProbes(unittest.TestCase):
    """SAST-SECRET-004 runs in the secret scanner, on config files that cannot carry comments."""
    EXPECTED = {("docker-compose.yml", 5), ("docker-compose.yml", 9), ("application.properties", 2),
                ("application.properties", 3), ("settings.py", 5)}

    def findings(self, kind):
        root = os.path.join(HERE, "secrets", kind)
        res = scan(root, ScanOptions(scan_secrets=True))
        return {(os.path.relpath(os.path.join(root, f.file), root).replace(os.sep, "/"), f.line)
                for f in res.findings if f.rule.id == "SAST-SECRET-004"}

    def test_defaults_are_reported(self):
        self.assertEqual(self.findings("vulnerable"), self.EXPECTED)

    def test_variables_policies_and_translations_are_not(self):
        self.assertEqual(self.findings("safe"), set())


if __name__ == "__main__":
    unittest.main()
