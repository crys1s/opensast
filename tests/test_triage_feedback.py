"""Triage Phase 5 (opensast/triage/feedback.py): human feedback on AI verdicts and triage statistics,
through the CLI. Offline: the model is the scripted transport from test_triage."""
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout

from opensast import triage
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.reporters import RENDERERS
from opensast.triage import feedback

from test_triage import FLASK_APP, Base, opts, verdict_tool


class Feedback(Base):
    def report(self):
        self.fake(verdict_tool())
        root = self.project({"app.py": FLASK_APP})
        result = scan(root, ScanOptions())
        triage.run(result, opts(escalate=("never",)))
        path = os.path.join(root, "r.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(RENDERERS["json"](result))
        fid = result.findings[0].triage["finding_id"]
        return root, path, fid

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_stats_without_feedback(self):
        root, path, _fid = self.report()
        code, out, _ = self.cli("triage", "stats", path, "--root", root, "-f", "json")
        self.assertEqual(code, 0)
        s = json.loads(out)
        self.assertEqual(s["verdicts"], {"true_positive": 1})
        self.assertEqual(s["not_investigated"], 0)
        self.assertNotIn("feedback", s)

    def test_review_then_agreement(self):
        root, path, fid = self.report()
        code, out, _ = self.cli("triage", "review", path, fid, "false_positive", "--root", root, "--note", "test")
        self.assertEqual(code, 0)
        self.assertIn("the AI said true_positive", out)
        s = feedback.stats(path, root)
        self.assertEqual(s["feedback"]["disagreed"], 1)
        self.assertEqual(s["feedback"]["agreement"], 0.0)
        # the latest decision for a finding wins
        self.cli("triage", "review", path, fid, "true_positive", "--root", root)
        s = feedback.stats(path, root)
        self.assertEqual((s["feedback"]["agreed"], s["feedback"]["agreement"]), (1, 1.0))
        code, out, _ = self.cli("triage", "stats", path, "--root", root)
        self.assertIn("AI agreed 1", out)

    def test_unknown_finding_is_an_error(self):
        root, path, _fid = self.report()
        code, _out, err = self.cli("triage", "review", path, "f-000000", "true_positive", "--root", root)
        self.assertEqual(code, 2)
        self.assertIn("no triaged finding", err)

    def test_review_gate_is_gone(self):
        root = self.project({"app.py": FLASK_APP})
        code, _out, err = self.cli("scan", root, "--fail-on", "NEVER", "--progress", "off", "--review-gate",
                                   "-f", "json", "-o", os.path.join(root, "x.json"))
        self.assertEqual(code, 2)
        self.assertIn("--review-gate is gone", err)
        self.assertIn("opensast triage review", err)
