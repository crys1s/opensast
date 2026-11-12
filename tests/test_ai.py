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
from opensast.review.providers import Reply, ScriptedProvider, ToolCall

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
    def respond(system, messages, tools):
        sent.append(messages[0]["content"][0]["text"])
        if tools:
            return Reply(tool_calls=[ToolCall("e", "explain_finding", {
                "explanation": "host from the query string reaches a shell", "fix": "execFile('ping', ['-c', '1', host])",
                "confidence": "high"})], input_tokens=50, output_tokens=20)
        return Reply(text="One command injection to fix first.", input_tokens=30, output_tokens=10)
    return respond


class Explain(unittest.TestCase):
    def test_explanations_summary_and_what_is_sent(self):
        root = project()
        result = scan(root, ScanOptions())
        sent = []
        rep = run_ai(result, AIOptions(explain=True, summary=True, workers=1), ScriptedProvider(scripted(sent)))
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
        first = ScriptedProvider(scripted([]))
        run_ai(result, AIOptions(explain=True, cache=cache, workers=1), first)
        again = scan(root, ScanOptions())
        second = ScriptedProvider(scripted([]))
        rep = run_ai(again, AIOptions(explain=True, cache=cache, workers=1), second)
        self.assertEqual(second.calls, 0)
        self.assertGreater(rep.cached, 0)

    def test_token_budget(self):
        root = project()
        result = scan(root, ScanOptions())
        p = ScriptedProvider(scripted([]))
        run_ai(result, AIOptions(explain=True, max_tokens=10, workers=1), p)
        self.assertEqual(p.calls, 1)                              # stops after the first call goes over


class Reports(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_every_format_shows_the_ai_output(self):
        root = project()
        with mock.patch("opensast.review.providers.make_provider", return_value=ScriptedProvider(scripted([]))):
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
