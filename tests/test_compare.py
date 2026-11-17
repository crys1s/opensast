"""`opensast compare`: an OpenSAST report against Semgrep's JSON or SARIF output."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from opensast import compare as cmp
from opensast.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))


def _finding(rule, cwe, file, line, verdict=None, fp="", trace=()):
    f = {"rule_id": rule, "cwe": cwe, "cwes": [f"CWE-{cwe}"], "severity": "HIGH", "confidence": "HIGH",
         "file": file, "line": line, "end_line": line, "message": rule, "fingerprint": fp or f"{rule}{file}{line}",
         "trace": [{"file": file, "line": n, "column": 1, "message": "step"} for n in trace]}
    if verdict:
        f["triage"] = {"verdict": verdict, "confidence": 0.9, "reason": f"{verdict} because", "finding_id": "f-" + fp}
    return f


class Compare(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        os.makedirs(os.path.join(self.dir, "app"))
        for name in ("db.py", "views.py", "util.py"):
            with open(os.path.join(self.dir, "app", name), "w") as fh:
                fh.write("x = 1\n" * 60)
        self.report = {"target": self.dir, "findings": [
            _finding("SAST-PY-SQLI", 89, "app/db.py", 20, "true_positive", "a"),        # both tools
            _finding("SAST-PY-CMDI", 78, "app/views.py", 40, "true_positive", "b"),     # OpenSAST only, confirmed
            _finding("SAST-PY-PATH", 22, "app/views.py", 50, "needs_human", "c"),       # OpenSAST only, unsure
            _finding("SAST-PY-XSS", 79, "app/util.py", 10, "false_positive", "d"),      # both, triage says FP
            _finding("SAST-PY-SSRF", 918, "app/util.py", 30, None, "e", trace=(5,)),    # matched by its source line
        ]}
        self.semgrep = {"results": [
            {"check_id": "python.sqlalchemy.sqli", "path": os.path.join(self.dir, "app", "db.py"),
             "start": {"line": 21}, "end": {"line": 21},
             "extra": {"severity": "ERROR", "message": "SQL injection", "metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
            {"check_id": "python.flask.xss", "path": "app/util.py", "start": {"line": 10}, "end": {"line": 11},
             "extra": {"severity": "WARNING", "message": "XSS", "metadata": {"cwe": "CWE-79: XSS"}}},
            {"check_id": "python.requests.ssrf", "path": "app/util.py", "start": {"line": 5}, "end": {"line": 5},
             "extra": {"severity": "ERROR", "message": "SSRF", "metadata": {"cwe": ["CWE-918"]}}},
            {"check_id": "python.lang.pickle", "path": "./app/db.py", "start": {"line": 20}, "end": {"line": 20},
             "extra": {"severity": "ERROR", "message": "pickle", "metadata": {"cwe": ["CWE-502"]}}},   # other CWE: missed
            {"check_id": "python.jwt.none", "path": "other/checkout/app/views.py", "start": {"line": 3}, "end": {"line": 3},
             "extra": {"severity": "INFO", "message": "jwt", "metadata": {}}},                           # missed
            {"check_id": "ignored", "path": "app/db.py", "start": {"line": 20}, "end": {"line": 20},
             "extra": {"severity": "ERROR", "is_ignored": True, "metadata": {}}},
        ]}

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        return path

    def test_delta(self):
        d = cmp.compare(self.report, cmp.load_semgrep(self.write("sg.json", self.semgrep), self.dir))
        c = d["counts"]
        self.assertEqual((c["semgrep"], c["both"], c["semgrep_only"], c["opensast_only"]), (5, 3, 2, 2))
        self.assertEqual({(r["rule"], r["file"]) for r in d["semgrep_only"]},
                         {("python.lang.pickle", "app/db.py"), ("python.jwt.none", "app/views.py")})
        self.assertEqual([r["rule"] for r in d["confirmed_opensast_only"]], ["SAST-PY-CMDI"])
        self.assertEqual(c["opensast_only_by_verdict"], {"true_positive": 1, "needs_human": 1})
        self.assertEqual([r["rule"] for r in d["both_false_positive"]], ["python.flask.xss"])

    def test_tolerance_and_any_cwe(self):
        sg = cmp.load_semgrep(self.write("sg.json", self.semgrep), self.dir)
        d = cmp.compare(self.report, sg, tolerance=0)
        self.assertIn("python.sqlalchemy.sqli", {r["rule"] for r in d["semgrep_only"]})
        d = cmp.compare(self.report, sg, any_cwe=True)
        self.assertNotIn("python.lang.pickle", {r["rule"] for r in d["semgrep_only"]})
        d = cmp.compare(self.report, sg, min_semgrep="WARNING")
        self.assertEqual(d["counts"]["semgrep_filtered_out"], 1)

    def test_human_feedback_wins(self):
        sg = cmp.load_semgrep(self.write("sg.json", self.semgrep), self.dir)
        d = cmp.compare(self.report, sg, feedback={"b": {"disposition": "false_positive"},
                                                   "c": {"disposition": "true_positive"}})
        self.assertEqual([(r["rule"], r["decided_by"]) for r in d["confirmed_opensast_only"]], [("SAST-PY-PATH", "human")])

    def test_sarif(self):
        sarif = {"runs": [{"tool": {"driver": {"name": "Semgrep", "rules": [
            {"id": "python.sqli", "properties": {"tags": ["CWE-89: SQL Injection", "OWASP-A03"]},
             "defaultConfiguration": {"level": "error"}}]}},
            "results": [{"ruleId": "python.sqli", "ruleIndex": 0, "message": {"text": "sqli"},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"},
                                                             "region": {"startLine": 19}}}]},
                        {"ruleId": "python.sqli", "suppressions": [{"kind": "inSource"}],
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/util.py"},
                                                             "region": {"startLine": 1}}}]}]}]}
        sg = cmp.load_semgrep(self.write("sg.sarif", sarif), self.dir)
        self.assertEqual(sg, [{"rule": "python.sqli", "file": "app/db.py", "line": 19, "end_line": 19, "cwes": [89],
                               "severity": "ERROR", "message": "sqli"}])
        self.assertEqual(cmp.compare(self.report, sg)["counts"]["both"], 1)

    def test_paths(self):
        self.assertEqual(cmp.rel_to(os.path.join(self.dir, "app", "db.py"), self.dir), "app/db.py")
        self.assertEqual(cmp.rel_to("file:///" + os.path.join(self.dir, "app", "db.py").replace("\\", "/"), self.dir),
                         "app/db.py")
        self.assertEqual(cmp.rel_to("..\\elsewhere\\app\\db.py", self.dir), "app/db.py")

    def test_cli(self):
        rep, sg = self.write("r.json", self.report), self.write("sg.json", self.semgrep)
        for fmt, needle in (("text", "Confirmed true positives Semgrep did not report (1)"),
                            ("markdown", "## Semgrep found, OpenSAST did not (2)")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["compare", rep, "--semgrep", sg, "-f", fmt]), 0)
            self.assertIn(needle, buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["compare", rep, "--semgrep", sg, "-f", "json"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["counts"]["semgrep_only"], 2)
        err = io.StringIO()
        from contextlib import redirect_stderr
        with redirect_stderr(err):
            self.assertNotEqual(main(["compare", rep, "--semgrep", rep]), 0)   # an OpenSAST report is not Semgrep's
        self.assertIn("not a Semgrep report", err.getvalue())

    def test_untriaged_note(self):
        report = {"target": self.dir, "findings": [_finding("SAST-PY-CMDI", 78, "app/views.py", 40)]}
        text = cmp.render_text(cmp.compare(report, []))
        self.assertIn("no triage verdicts", text)


if __name__ == "__main__":
    unittest.main()
