"""Several reports from one scan: -f and -o pair up in order, and an -o alone takes its extension's format."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast.cli import main

APP = 'import os\nfrom flask import request\n\n\ndef run():\n    os.system(request.args.get("cmd"))\n'
MORE = '\n\ndef run2():\n    os.system(request.form.get("c"))\n\n\ndef run3():\n    os.popen(request.args["d"])\n'


class Reports(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.code = os.path.join(self.dir, "code")
        os.makedirs(self.code)
        with open(os.path.join(self.code, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(APP)

    def scan(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["scan", self.code, "--fail-on", "NEVER", "--progress", "off", *argv])
        return code, out.getvalue(), err.getvalue()

    def path(self, name):
        return os.path.join(self.dir, name)

    def read(self, name):
        with open(self.path(name), encoding="utf-8") as fh:
            return fh.read()

    def test_json_and_html_from_one_scan(self):
        code, out, err = self.scan("-f", "json", "-o", self.path("r.json"), "-f", "html", "-o", self.path("r.html"))
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(self.read("r.json"))["findings"][0]["rule_id"], "SAST-CMDI-001")
        self.assertTrue(self.read("r.html").startswith("<!DOCTYPE html>"))
        self.assertIn("json report written to", err)
        self.assertIn("html report written to", err)

    def test_html_tabs_and_views(self):
        self.scan("-f", "html", "-o", self.path("r.html"))
        page = self.read("r.html")
        self.assertIn('<label for="tab-opensast">OpenSAST findings (1)</label>', page)
        self.assertIn('<label for="tab-summary">OWASP and CWEs</label>', page)
        self.assertNotIn("tab-semgrep", page, "Semgrep tabs come only from opensast compare")
        self.assertIn('<section class="file"><h3>app.py</h3>', page)
        self.assertIn('<section class="group"><h3>command-injection', page)
        self.assertEqual(page.count('<details class="f '), 2, "the finding in both views")

    def test_format_from_the_extension(self):
        code, _, err = self.scan("-o", self.path("a.json"), "-o", self.path("a.sarif"), "-o", self.path("a.md"),
                                 "-o", self.path("a.log"))
        self.assertEqual(code, 0, err)
        json.loads(self.read("a.json"))
        self.assertIn('"runs"', self.read("a.sarif"))
        self.assertTrue(self.read("a.md").startswith("#"))
        self.assertFalse(self.read("a.log").lstrip().startswith("{"), "an unknown extension is text")
        # an explicit -f wins over the extension
        self.scan("-f", "text", "-o", self.path("t.json"))
        self.assertFalse(self.read("t.json").lstrip().startswith("{"))

    def test_one_format_to_stdout(self):
        code, out, _ = self.scan("-f", "json")
        self.assertEqual(json.loads(out)["findings"][0]["rule_id"], "SAST-CMDI-001")

    def test_mismatches_are_refused(self):
        for argv in (["-f", "json", "-f", "html"], ["-f", "json", "-f", "html", "-o", self.path("x.json")],
                     ["-o", self.path("same.json"), "-f", "html", "-o", self.path("same.json")]):
            code, _, err = self.scan(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("error:", err)


class Verdicts(Reports):
    """A normal scan's HTML report: expand and collapse all, and a filter by AI verdict."""

    def page(self, verdicts):
        from opensast.compare import result_from_report
        from opensast.reporters import html
        with open(os.path.join(self.code, "app.py"), "a", encoding="utf-8") as fh:
            fh.write(MORE)
        self.scan("-f", "json", "-o", self.path("r.json"))
        data = json.loads(self.read("r.json"))
        self.assertEqual(len(data["findings"]), 3)
        for f, v in zip(data["findings"], verdicts):
            if v:
                f["triage"] = {"verdict": v, "confidence": 0.9, "reason": "r"}
        return html.render(result_from_report(data))

    def test_filter_and_buttons(self):
        page = self.page(["true_positive", "false_positive", None])
        self.assertIn('<button class="expand btn" type="button">Expand all</button>', page)
        self.assertIn('<button class="collapse btn" type="button">Collapse all</button>', page)
        self.assertIn('<select class="ai" aria-label="AI verdict"><option value="">All verdicts</option>'
                      '<option value="triaged">AI triaged (2)</option>'
                      '<option value="true_positive">AI: true positive (1)</option>'
                      '<option value="false_positive">AI: false positive (1)</option>'
                      '<option value="none">Not triaged (1)</option></select>', page)
        for v, n in (("true_positive", 2), ("false_positive", 2), ("none", 2)):
            self.assertEqual(page.count(f'data-ai="{v}"'), n, v + ": once in each view")

    def test_no_verdict_filter_without_triage(self):
        page = self.page([None, None, None])
        self.assertNotIn('class="ai"', page)
        self.assertIn("Collapse all", page)

    def test_needs_human_bucket(self):
        page = self.page(["needs_human", "true_positive", "true_positive"])
        self.assertIn('<option value="needs_human">AI: needs human (1)</option>', page)
        self.assertNotIn('value="none"', page, "every finding was triaged")


if __name__ == "__main__":
    unittest.main()
