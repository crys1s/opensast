"""OWASP Top 10:2025 categories on every rule (docs/NEXT_RUN.md, 2.1)."""
import unittest

from opensast import rules
from opensast.cli import _owasp_codes


class Owasp2025Test(unittest.TestCase):
    def test_every_top10_rule_has_a_2025_category(self):
        for r in rules.RULES.values():
            if r.owasp:
                self.assertTrue(r.owasp2025.endswith(rules.OWASP_TOP10_2025[rules.owasp_code(r, 2025)][4:]), r.id)

    def test_moves(self):
        self.assertTrue(rules.get("SAST-SSRF-001").owasp2025.startswith("A01:2025"))     # SSRF -> access control
        self.assertTrue(rules.get("SAST-SQLI-001").owasp2025.startswith("A05:2025"))     # injection renumbered
        self.assertTrue(rules.get("SAST-DEP-001").owasp2025.startswith("A03:2025"))      # supply chain
        self.assertTrue(rules.get("SAST-DESIGN-002").owasp2025.startswith("A10:2025"))   # CWE-209 is on A10's list
        self.assertTrue(rules.get("SAST-INTEG-003").owasp2025.startswith("A03:2025"))

    def test_filter_codes(self):
        self.assertEqual(_owasp_codes("A01,3"), {"A01", "A03"})
        self.assertEqual(_owasp_codes("2025:A10,A05:2025"), {"2025:A10", "2025:A05"})
        self.assertTrue(rules.owasp_matches(rules.get("SAST-SSRF-001"), {"2025:A01"}))
        self.assertTrue(rules.owasp_matches(rules.get("SAST-SSRF-001"), {"A10"}))
        self.assertFalse(rules.owasp_matches(rules.get("SAST-SSRF-001"), {"2025:A10"}))
        with self.assertRaises(ValueError):
            _owasp_codes("A11")


if __name__ == "__main__":
    unittest.main()
