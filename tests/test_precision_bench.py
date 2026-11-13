"""bench/score_precision.py and the healthy-code gate rule in bench/run.py."""
import json
import os
import shutil
import sys
import tempfile
import unittest

BENCH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench")
sys.path.insert(0, BENCH)
import score_precision  # noqa: E402
import run  # noqa: E402


class PrecisionScore(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        files = {"app/views.py": "a = 1\n\nb = 2\nc = 3\n", "tests/test_views.py": "x = 1\ny = 2\n",
                 "node_modules/lib.py": "skipped = 1\n", "README.md": "not python\n"}
        for rel, text in files.items():
            os.makedirs(os.path.join(self.root, os.path.dirname(rel)), exist_ok=True)
            with open(os.path.join(self.root, rel), "w") as fh:
                fh.write(text)

    def report(self, findings):
        path = os.path.join(self.root, "r.json")
        with open(path, "w") as fh:
            json.dump({"findings": [{"rule_id": r, "file": f, "line": 1} for r, f in findings]}, fh)
        return path

    def test_counts_per_rule_outside_tests(self):
        r = score_precision.score(self.root, self.report([
            ("SAST-SQLI-001", "app/views.py"), ("SAST-SQLI-001", "app/views.py"),
            ("SAST-CRYPTO-001", "tests/test_views.py"),          # a test: counted apart
            ("SAST-SECRET-001", "app/views.py"),                 # secrets are not engine precision
        ]), "python")
        self.assertEqual(r["SAST-SQLI-001"]["findings"], 2)
        self.assertNotIn("SAST-CRYPTO-001", r)
        self.assertNotIn("SAST-SECRET-001", r)
        o = r["_overall"]
        self.assertEqual((o["loc"], o["test_loc"], o["test_findings"], o["findings"]), (3, 2, 1, 2))
        self.assertEqual(o["per10k"], round(2 / (3 / 10000), 2))

    def test_gate_fails_on_a_rise_and_a_new_rule_only(self):
        def res(counts):
            scores = {k: {"findings": v, "per10k": 0} for k, v in counts.items()}
            scores["_overall"] = {"findings": sum(counts.values()), "loc": 1000, "recall": None, "precision": None}
            return {"targets": {"Healthy-x": {"scores": scores}}}
        base = res({"SAST-SQLI-001": 2, "SAST-XSS-001": 1})
        self.assertEqual(run.gate(res({"SAST-SQLI-001": 1}), base, 0.0), [])            # fewer: fine
        bad = run.gate(res({"SAST-SQLI-001": 3, "SAST-PATH-001": 1}), base, 0.0)
        self.assertEqual(len(bad), 2)
        self.assertTrue(any("SAST-PATH-001 findings 0 -> 1" in b for b in bad))


if __name__ == "__main__":
    unittest.main()
