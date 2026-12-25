"""AI helper: explanations, fixes and the report summary, with a scripted model (no network)."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from opensast.ai import AIOptions, run_ai
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.triage import bedrock

AWS_KEY = "AKIA" + "QZ7EXAMPLEKEYZ2Q"
APP = f"""const express = require('express');
const {{ exec }} = require('child_process');
const app = express();
const awsKey = '{AWS_KEY}';
app.get('/ping', (req, res) => {{
  exec('ping -c 1 ' + req.query.host);
}});
""" + "\n" * 40 + """// far away from the finding
const unrelated = 'not part of the snippet';
"""


def project():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "app.js"), "w") as fh:
        fh.write(APP)
    return d


def scripted(sent):
    """A stand-in for the model client: transport(request, ...) -> a Converse response."""
    def respond(request, **kw):
        sent.append(request["messages"][0]["content"][0]["text"])
        if "toolConfig" in request:
            content = [{"toolUse": {"toolUseId": "e", "name": "explain_finding", "input": {
                "explanation": "host from the query string reaches a shell",
                "fix": "execFile('ping', ['-c', '1', host])", "confidence": "high"}}}]
        else:
            content = [{"text": "One command injection to fix first."}]
        return {"output": {"message": {"role": "assistant", "content": content}}, "stopReason": "end_turn",
                "usage": {"inputTokens": 50, "outputTokens": 20}}
    return respond


def with_model(sent):
    return mock.patch.object(bedrock, "transport", scripted(sent))


class Explain(unittest.TestCase):
    def test_explanations_summary_and_what_is_sent(self):
        root = project()
        result = scan(root, ScanOptions())
        sent = []
        with with_model(sent):
            rep = run_ai(result, AIOptions(explain=True, summary=True, workers=1))
        f = [x for x in result.findings if x.rule.id == "SAST-CMDI-001"][0]
        self.assertEqual(f.ai["fix"], "execFile('ping', ['-c', '1', host])")
        self.assertEqual(result.ai_summary["text"], "One command injection to fix first.")
        self.assertTrue(rep.summary)
        everything = "\n".join(sent)
        self.assertNotIn(AWS_KEY, everything)                    # secrets withheld
        self.assertNotIn("not part of the snippet", everything)  # only a small snippet
        self.assertNotIn(root, everything)                       # no absolute paths
        self.assertTrue(all(x.ai is None for x in result.findings if x.extra.get("detector")))

    def test_dry_run_and_cache(self):
        root = project()
        result = scan(root, ScanOptions())
        rep = run_ai(result, AIOptions(explain=True, dry_run=True))
        self.assertTrue(rep.dry_run)
        self.assertIn("app.js:6", rep.dry_run[0]["finding"])
        cache = os.path.join(root, "ai.json")
        with with_model([]):
            run_ai(result, AIOptions(explain=True, cache=cache, workers=1))
        again, second = scan(root, ScanOptions()), []
        with with_model(second):
            rep = run_ai(again, AIOptions(explain=True, cache=cache, workers=1))
        self.assertEqual(second, [])
        self.assertGreater(rep.cached, 0)

    def test_token_budget(self):
        root = project()
        result = scan(root, ScanOptions())
        sent = []
        with with_model(sent):
            run_ai(result, AIOptions(explain=True, max_tokens=10, workers=1))
        self.assertEqual(len(sent), 1)                              # stops after the first call goes over


class Reports(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_every_format_shows_the_ai_output(self):
        root = project()
        with with_model([]):
            for fmt, needle in (("text", "AI: host from"), ("markdown", "**Explanation (AI):**"),
                                ("html", "AI explanation"), ("json", '"ai"'), ("sarif", '"aiSummary"')):
                code, out, _ = self.run_cli("scan", root, "--ai-explain", "--ai-summary", "-f", fmt, "--fail-on", "NEVER")
                self.assertEqual(code, 0)
                self.assertIn(needle, out, fmt)

    def test_missing_key(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}):
            code, _, err = self.run_cli("scan", project(), "--ai-explain", "--ai-provider", "anthropic")
        self.assertEqual(code, 2)
        self.assertIn("ANTHROPIC_API_KEY", err)


class HtmlAndMarkdown(unittest.TestCase):
    def test_reports_escape_code(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "x.php"), "w") as fh:
            fh.write('<?php\necho "<b>" . $_GET["x"] . "</b><script>alert(1)</script>";\n')
        result = scan(d, ScanOptions())
        from opensast.reporters import RENDERERS
        page = RENDERERS["html"](result)
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("&lt;script&gt;alert(1)", page)
        self.assertEqual(page.count("<script>"), 1)               # only the report's own filter script
        md = RENDERERS["markdown"](result)
        self.assertIn("# OpenSAST report", md)
        self.assertIn("x.php", md)

    def test_markdown_fence_cannot_be_closed_by_code(self):
        from opensast.reporters.markdown import _code
        self.assertTrue(_code("a ``` b").startswith("````"))


if __name__ == "__main__":
    unittest.main()
