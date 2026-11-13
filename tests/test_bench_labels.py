"""bench/score_labels.py: file-scope labels are hit by a finding in the labelled file, or by a
finding elsewhere whose tainted value entered in the labelled file (its first trace step)."""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench"))
import score_labels  # noqa: E402


def finding(file, line, cwe, trace=()):
    return {"rule_id": "SAST-X-001", "cwe": f"CWE-{cwe}", "cwes": [f"CWE-{cwe}"], "file": file, "line": line,
            "trace": [{"file": f, "line": n, "column": 0, "message": "m"} for f, n in trace]}


class FileScope(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        labels = {"scope": "file", "labels": [
            {"file": "fi/source/low.php", "cwes": [98], "category": "fi", "real": True},
            {"file": "fi/source/impossible.php", "cwes": [98], "category": "fi", "real": False},
            {"file": "xss/source/low.php", "cwes": [79], "category": "xss", "real": True},
        ]}
        self.labels = os.path.join(self.d, "labels.json")
        with open(self.labels, "w", encoding="utf-8") as fh:
            json.dump(labels, fh)

    def score(self, findings):
        report = os.path.join(self.d, "report.json")
        with open(report, "w", encoding="utf-8") as fh:
            json.dump({"findings": findings}, fh)
        return score_labels.score(self.labels, report, "/app/")

    def test_a_finding_at_the_sink_counts_for_the_file_the_input_came_from(self):
        res = self.score([finding("/app/fi/index.php", 30, 98,
                                  trace=[("/app/fi/source/low.php", 4), ("/app/fi/index.php", 30)])])
        self.assertEqual((res["fi"]["TP"], res["fi"]["FP"]), (1, 0))

    def test_the_source_file_must_be_the_first_step_and_the_cwe_must_match(self):
        res = self.score([
            finding("/app/fi/index.php", 30, 98, trace=[("/app/fi/index.php", 2), ("/app/fi/source/impossible.php", 9)]),
            finding("/app/xss/index.php", 12, 98, trace=[("/app/xss/source/low.php", 3)]),
        ])
        self.assertEqual(res["fi"]["FP"], 0)           # impossible.php is only a later step
        self.assertEqual(res["fi"]["TP"], 0)
        self.assertEqual(res["xss"]["TP"], 0)          # wrong CWE for that label

    def test_a_label_can_name_files_whose_findings_cover_it(self):
        with open(self.labels, encoding="utf-8") as fh:
            spec = json.load(fh)
        spec["labels"].append({"file": "xss_d/source/low.php", "cwes": [79], "category": "xss_d", "real": True,
                               "covered_by": ["xss_d/index.php"]})
        spec["labels"].append({"file": "xss_d/source/impossible.php", "cwes": [79], "category": "xss_d",
                               "real": False})
        with open(self.labels, "w", encoding="utf-8") as fh:
            json.dump(spec, fh)
        res = self.score([finding("/app/xss_d/index.php", 53, 79, trace=[("/app/xss_d/index.php", 52)])])
        self.assertEqual((res["xss_d"]["TP"], res["xss_d"]["FP"]), (1, 0))

    def test_findings_in_the_labelled_file_still_count(self):
        res = self.score([finding("/app/xss/source/low.php", 8, 79)])
        self.assertEqual(res["xss"]["TP"], 1)


if __name__ == "__main__":
    unittest.main()
