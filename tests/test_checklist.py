"""Pentest checklist ids on rules (opensast.checklists), the --checklist filter and opensast checklist."""
import contextlib
import io
import json
import os
import unittest

from opensast import checklists, rules
from opensast.cli import main
from opensast.engine import ScanOptions, scan

PROBES = os.path.join(os.path.dirname(__file__), "probes", "routes", "vulnerable")


class Checklist(unittest.TestCase):
    def test_every_id_is_known(self):
        known = set(checklists.WSTG_TITLES) | set(checklists.API_TITLES)
        for r in rules.RULES.values():
            self.assertTrue(set(r.checklist) <= known, (r.id, r.checklist))

    def test_access_control_rules_are_mapped(self):
        self.assertIn("API1:2023", rules.get("SAST-ACL-003").checklist)
        self.assertIn("WSTG-ATHZ-04", rules.get("SAST-ACL-003").checklist)
        self.assertIn("WSTG-SESS-10", rules.get("SAST-JWT-002").checklist)
        self.assertIn("WSTG-INPV-05", rules.get("SAST-SQLI-001").checklist)

    def test_filter(self):
        self.assertTrue(checklists.matches(("WSTG-ATHZ-04", "API1:2023"), {"api1"}))
        self.assertTrue(checklists.matches(("WSTG-ATHZ-04",), {"wstg"}))
        self.assertFalse(checklists.matches(("WSTG-ATHZ-04",), {"api2023"}))
        res = scan(PROBES, ScanOptions(scan_secrets=False, checklist={"API1"}, coverage_rules=True))
        self.assertTrue(res.findings)
        self.assertEqual({f.rule.id for f in res.findings}, {"SAST-ACL-003", "SAST-ACL-005"})

    def test_command(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["checklist", "--family", "api2023", "-f", "json"]), 0)
        rows = {r["id"]: r for r in json.loads(buf.getvalue())}
        self.assertIn("SAST-ACL-003", rows["API1:2023"]["rules"])

    def test_json_report_carries_ids(self):
        f = scan(PROBES, ScanOptions(scan_secrets=False, checklist={"API1"}, coverage_rules=True)).findings[0]
        self.assertIn("API1:2023", f.to_dict()["checklist"])


if __name__ == "__main__":
    unittest.main()
