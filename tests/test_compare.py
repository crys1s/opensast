"""`opensast compare`: an OpenSAST report against Semgrep's JSON or SARIF output."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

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
                self.assertEqual(main(["compare", rep, "--semgrep", sg, "-f", fmt, "--no-files"]), 0)
            self.assertIn(needle, buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["compare", rep, "--semgrep", sg, "-f", "json", "--no-files"]), 0)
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

APP = """import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    os.system(cmd)  # </script><b>not markup</b>
    return "ok"
"""


def panel(page: str, tab: str) -> str:
    return page.split(f'<div class="panel" id="panel-{tab}">', 1)[1].split('<div class="panel"', 1)[0]


class HtmlReport(unittest.TestCase):
    """compare REPORT.html: the page's embedded data, the Semgrep section and delta.md."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.code = os.path.join(self.dir, "code")
        os.makedirs(self.code)
        with open(os.path.join(self.code, "app.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(APP)
        self.html = os.path.join(self.dir, "report.html")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.code, "-f", "html", "-o", self.html, "--fail-on", "NEVER", "--progress", "off"])
        self.sem = os.path.join(self.dir, "semgrep.json")
        with open(self.sem, "w", encoding="utf-8") as fh:
            json.dump({"results": [
                {"check_id": "semgrep.os-system", "path": "app.py", "start": {"line": 10}, "end": {"line": 10},
                 "extra": {"severity": "ERROR", "message": "command injection", "metadata": {"cwe": ["CWE-78"]}}},
                {"check_id": "semgrep.debug-<b>", "path": "app.py", "start": {"line": 4}, "end": {"line": 4},
                 "extra": {"severity": "WARNING", "message": "Flask app <debug>", "metadata": {"cwe": ["CWE-489"]}}},
            ]}, fh)

    def run_compare(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["compare", self.html, "--semgrep", self.sem, *extra])
        self.assertEqual(code, 0, err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_embedded_data_reads_back(self):
        with open(self.html, encoding="utf-8") as fh:
            page = fh.read()
        self.assertEqual(page.count("</script>"), 2, "a snippet must not close the data block")
        data = cmp.load_opensast(self.html)
        self.assertEqual(data["target"], os.path.abspath(self.code))
        f = next(x for x in data["findings"] if x["cwe"] == "CWE-78" and x["trace"])
        self.assertIn("</script>", f["snippet"])

    def test_section_and_delta_md(self):
        out, err = self.run_compare()
        self.assertIn("Semgrep only: 1", out)
        page_path = os.path.join(self.dir, "report.semgrep.html")
        with open(page_path, encoding="utf-8") as fh:
            page = fh.read()
        # tabs, in order: OpenSAST findings, Semgrep findings, Semgrep found and OpenSAST did not
        labels = [page.index(f'<label for="tab-{t}">') for t in ("opensast", "semgrep", "semgrep-only", "summary")]
        self.assertEqual(labels, sorted(labels))
        self.assertIn('<label for="tab-semgrep">Semgrep findings (2)</label>', page)
        self.assertIn('<label for="tab-semgrep-only">Semgrep found, OpenSAST did not (1)</label>', page)
        self.assertEqual(page.count('id="tab-opensast" checked'), 1)
        everything, only = panel(page, "semgrep"), panel(page, "semgrep-only")
        self.assertIn("semgrep.os-system", everything)
        self.assertIn("also OpenSAST: SAST-CMDI-001 (line 10)", everything)
        self.assertNotIn("semgrep.os-system", only, "matched findings are not in the missed tab")
        self.assertIn("semgrep.debug-&lt;b&gt;", only)
        self.assertIn("Flask app &lt;debug&gt;", only)
        self.assertIn("app = Flask(__name__)", only, "the code at the Semgrep line, from the scanned file")
        self.assertIn("<code>delta.md</code>", only)
        self.assertIn("also Semgrep", panel(page, "opensast"))
        # both views of each findings tab
        for p, n in (("opensast", 1), ("semgrep", 2), ("semgrep-only", 1)):
            body = panel(page, p)
            self.assertIn("By file</label>", body)
            self.assertIn("By finding</label>", body)
            self.assertEqual(body.count("<details class=\"f "), 2 * n, p)
        with open(os.path.join(self.dir, "delta.md"), encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("## Semgrep found, OpenSAST did not (1)", md)
        with open(self.html, encoding="utf-8") as fh:
            self.assertNotIn("tab-semgrep", fh.read(), "the original report is left alone")
        # in place, twice: one section, replaced
        self.run_compare("--html-out", self.html)
        self.run_compare("--html-out", self.html)
        with open(self.html, encoding="utf-8") as fh:
            page = fh.read()
        self.assertEqual(page.count('id="panel-semgrep-only"'), 1)
        self.assertEqual(cmp.load_opensast(self.html)["target"], os.path.abspath(self.code))

    def test_older_page_is_read_from_the_markup(self):
        with open(self.html, encoding="utf-8") as fh:
            page = fh.read()
        i = page.index('<script type="application/json"')
        old = page[:i] + page[page.index("</script>", i) + len("</script>"):]
        with open(self.html, "w", encoding="utf-8") as fh:
            fh.write(old)
        data = cmp.load_opensast(self.html)
        self.assertTrue(data["from_markup"])
        self.assertTrue(any(f["cwe"] in (78, "CWE-78") and f["line"] == 10 and f["file"] == "app.py" for f in data["findings"]))
        out, err = self.run_compare()
        self.assertIn("predates the embedded data", err)
        self.assertIn("Semgrep only: 1", out)
        with open(os.path.join(self.dir, "report.semgrep.html"), encoding="utf-8") as fh:
            self.assertIn('id="semgrep-delta"', fh.read(), "an older page keeps its markup and gets a section")

    def test_json_report_gets_the_page_too(self):
        rep = os.path.join(self.dir, "r.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.code, "-f", "json", "-o", rep, "--fail-on", "NEVER", "--progress", "off"])
            self.assertEqual(main(["compare", rep, "--semgrep", self.sem]), 0)
        with open(os.path.join(self.dir, "r.semgrep.html"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("semgrep.debug-&lt;b&gt;", panel(page, "semgrep-only"))
        self.assertIn("<span class=\"title\">command-injection</span>", page, "the findings are rendered from the JSON report")
        self.assertEqual(cmp.load_opensast(os.path.join(self.dir, "r.semgrep.html"))["target"],
                         os.path.abspath(self.code))
        self.assertTrue(os.path.exists(os.path.join(self.dir, "delta.md")))
        os.remove(os.path.join(self.dir, "delta.md"))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["compare", rep, "--semgrep", self.sem, "--no-files"]), 0)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "delta.md")))

    def test_inputs_that_are_not_json(self):
        rep = os.path.join(self.dir, "r.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.code, "-f", "json", "-o", rep, "--fail-on", "NEVER", "--progress", "off"])
        with open(self.sem, encoding="utf-8") as fh:
            sem = fh.read()

        def run(report, semgrep_text, encoding="utf-8"):
            path = os.path.join(self.dir, "sg-variant.json")
            with open(path, "w", encoding=encoding) as fh:
                fh.write(semgrep_text)
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = main(["compare", report, "--semgrep", path, "--no-files"])
            return code, err.getvalue()

        # what PowerShell's > writes (UTF-16, or UTF-8 with a BOM), and a banner before the JSON, all read
        for text, enc in ((sem, "utf-16"), (sem, "utf-8-sig"), ("Scanning 1 file...\nRan 2 rules\n" + sem, "utf-8")):
            self.assertEqual(run(rep, text, enc)[0], 0, enc)
        code, err = run(rep, "")
        self.assertNotEqual(code, 0)
        self.assertIn("sg-variant.json is empty", err)
        self.assertIn("semgrep scan --json -o", err)
        code, err = run(rep, "no findings\n")
        self.assertIn("not JSON (it starts with 'no findings')", err)
        text_rep = os.path.join(self.dir, "text.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.code, "-f", "text", "-o", text_rep, "--fail-on", "NEVER", "--progress", "off"])
        code, err = run(text_rep, sem)
        self.assertNotEqual(code, 0)
        self.assertIn("text.json", err)
        self.assertIn("-f json -o FILE.json", err)


class Families(unittest.TestCase):
    def test_tls_verification_and_cleartext_pair(self):
        """Semgrep files curl VERIFYPEER=false under CWE-319; OpenSAST under CWE-295."""
        from opensast.compare import family
        self.assertIn(319, family([295]))
        self.assertIn(295, family([319]))
        self.assertNotIn(89, family([295]))


if __name__ == "__main__":
    unittest.main()
