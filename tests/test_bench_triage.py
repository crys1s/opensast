"""bench/triage_eval.py: a report scored before and after removing the findings triage dismissed."""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench"))
import score_labels  # noqa: E402
import triage_eval  # noqa: E402


def finding(file, line, cwe, verdict=None, cost=0.0):
    f = {"rule_id": "SAST-X-001", "cwe": f"CWE-{cwe}", "cwes": [f"CWE-{cwe}"], "file": file, "line": line, "trace": []}
    if verdict:
        f["triage"] = {"verdict": verdict, "cost_usd": cost}
    return f


class TriageEval(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.labels = os.path.join(self.d, "labels.json")
        with open(self.labels, "w", encoding="utf-8") as fh:
            json.dump({"scope": "line", "tolerance": 0, "files": ["a.py", "b.py"], "labels": [
                {"file": "a.py", "line": 1, "cwes": [89], "category": "sqli", "real": True},
                {"file": "a.py", "line": 2, "cwes": [89], "category": "sqli", "real": True},
                {"file": "a.py", "line": 3, "cwes": [89], "category": "sqli", "real": False},
                {"file": "b.py", "line": 1, "cwes": [79], "category": "xss", "real": True},
                {"file": "b.py", "line": 2, "cwes": [79], "category": "xss", "real": False},
            ]}, fh)

    def run_eval(self, findings):
        report = os.path.join(self.d, "r.json")
        filtered = os.path.join(self.d, "r.triaged.json")
        with open(report, "w", encoding="utf-8") as fh:
            json.dump({"findings": findings}, fh)
        counts = triage_eval.triaged_report(report, filtered)
        before = score_labels.score(self.labels, report)
        after = score_labels.score(self.labels, filtered)
        return triage_eval.compare(before, after), counts

    def test_dismissed_real_finding_lowers_retention_and_dismissed_noise_counts_as_removed(self):
        cmp, counts = self.run_eval([
            finding("a.py", 1, 89, "true_positive", 0.02),
            finding("a.py", 2, 89, "false_positive", 0.01),     # a real bug wrongly dismissed
            finding("a.py", 3, 89, "false_positive"),           # noise correctly dismissed
            finding("b.py", 1, 79, "needs_human"),              # kept
            finding("b.py", 2, 79, "needs_human"),              # kept: needs_human is not a dismissal
        ])
        self.assertEqual(cmp["sqli"]["retention"], 0.5)
        self.assertEqual(cmp["sqli"]["fp_removed"], 1.0)
        self.assertEqual(cmp["xss"]["retention"], 1.0)
        self.assertEqual(cmp["xss"]["fp_removed"], 0.0)
        self.assertEqual(cmp["_overall"]["TP"], [3, 2])
        self.assertEqual(counts["false_positive"], 2)
        self.assertAlmostEqual(counts["cost_usd"], 0.03)
        self.assertIn("retention below 0.95 in: sqli", triage_eval.line("T", cmp, counts))

    def test_untriaged_report_is_unchanged(self):
        cmp, counts = self.run_eval([finding("a.py", 1, 89), finding("a.py", 3, 89)])
        self.assertEqual(cmp["_overall"]["retention"], 1.0)
        self.assertEqual(cmp["_overall"]["fp_removed"], 0.0)
        self.assertEqual(counts["untriaged"], 2)


if __name__ == "__main__":
    unittest.main()
