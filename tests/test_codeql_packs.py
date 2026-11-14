"""The CodeQL model packs (opensast/packs/codeql, THIRD_PARTY.md) on probes: every ``expect:``
line under tests/probes/codeql/<language>/vulnerable is reported with the packs and is not
without them (so the packs are what finds it), and the safe twins have none of those rules."""
import os
import re
import unittest

from opensast.engine import ScanOptions, scan

PROBES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probes", "codeql")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")


def expected(folder):
    want = set()
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                m = EXPECT.search(line)
                want |= {(name, n, r) for r in (m.group(1).replace(",", " ").split() if m else [])}
    return want


def found(folder, rule_ids, codeql=True):
    res = scan(folder, ScanOptions(scan_secrets=False, codeql_models=codeql))
    assert not [e for e in res.errors if e["kind"] == "error"], res.errors
    return {(os.path.basename(f.file), f.line, f.rule.id) for f in res.findings if f.rule.id in rule_ids}


class CodeQLPacks(unittest.TestCase):
    def test_each_language(self):
        for lang in sorted(os.listdir(PROBES)):
            with self.subTest(language=lang):
                vuln = os.path.join(PROBES, lang, "vulnerable")
                want = expected(vuln)
                rule_ids = {r for _f, _l, r in want}
                self.assertTrue(want)
                self.assertEqual(found(vuln, rule_ids), want)
                self.assertEqual(found(vuln, rule_ids, codeql=False) & want, set())
                self.assertEqual(found(os.path.join(PROBES, lang, "safe"), rule_ids), set())


if __name__ == "__main__":
    unittest.main()
