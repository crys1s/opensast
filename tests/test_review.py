"""Agentic review: the agent loop, the sandboxed tools, verdicts, hunting, budget, cache, the CLI.
A scripted provider stands in for the model, so nothing here calls a network."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.review import ReviewOptions, gated_out, run_review
from opensast.review.providers import (AnthropicProvider, BedrockProvider, Reply, ScriptedProvider, ToolCall)
from opensast.review.workspace import WITHHELD, Workspace

APP = """const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host);
});
app.get('/safe', (req, res) => {
  const host = req.query.host;
  if (!/^[a-z0-9.]+$/.test(host)) return res.status(400).end();
  exec('ping -c 1 ' + host);
});
"""
AWS_KEY = "AKIA" + "QZ7EXAMPLEKEYZ2Q"          # shaped like an AWS access key id
SECRET_FILE = f"""const config = {{
  region: 'us-east-1',
  accessKeyId: '{AWS_KEY}',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY9',
}};
module.exports = config;
"""


def project():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "app.js"), "w") as fh:
        fh.write(APP)
    with open(os.path.join(d, "config.js"), "w") as fh:
        fh.write(SECRET_FILE)
    with open(os.path.join(d, ".env"), "w") as fh:
        fh.write("DB_PASSWORD=hunter2\n")
    return d


def verdict_for(line_to_verdict):
    """A model that reads the file once, then gives the verdict chosen by the finding's line."""
    def respond(system, messages, tools):
        task = messages[0]["content"][0]["text"]
        line = int(task.split("location: ")[1].split("\n")[0].rsplit(":", 1)[1])
        n_assistant = sum(1 for m in messages if m["role"] == "assistant")
        if n_assistant == 0:
            return Reply(tool_calls=[ToolCall("r1", "read_file", {"path": "app.js", "start": 1, "end": 12})],
                         input_tokens=100, output_tokens=10)
        v, c = line_to_verdict.get(line, ("uncertain", "low"))
        return Reply(tool_calls=[ToolCall("v1", "submit_verdict", {
            "verdict": v, "confidence": c, "reasoning": f"checked line {line}", "fix": "use execFile"})],
            input_tokens=200, output_tokens=20)
    return respond


class Triage(unittest.TestCase):
    def setUp(self):
        self.root = project()
        self.result = scan(self.root, ScanOptions())

    def taint(self):
        return {f.line: f for f in self.result.findings if f.rule.id == "SAST-CMDI-001"}

    def test_verdicts_are_added_and_nothing_is_removed(self):
        before = len(self.result.findings)
        lines = self.taint()
        self.assertIn(5, lines)
        provider = ScriptedProvider(verdict_for({5: ("true_positive", "high"), 10: ("false_positive", "high")}))
        s = run_review(self.result, ReviewOptions(workers=1), provider)
        self.assertEqual(len(self.result.findings), before)
        self.assertEqual(lines[5].review["verdict"], "true_positive")
        self.assertEqual(lines[5].review["fix"], "use execFile")
        self.assertGreaterEqual(s.reviewed, 1)
        self.assertEqual(s.calls, provider.calls)
        self.assertGreater(s.input_tokens, 0)
        self.assertIn("likely real", s.line())
        if 10 in lines:                                   # the regex check may or may not clear it
            self.assertTrue(gated_out(lines[10]))

    def test_secrets_are_never_sent(self):
        seen = []

        def respond(system, messages, tools):
            seen.append(json.dumps(messages))
            if len(seen) == 1:
                return Reply(tool_calls=[ToolCall("a", "read_file", {"path": "config.js"}),
                                         ToolCall("b", "read_file", {"path": ".env"}),
                                         ToolCall("c", "read_file", {"path": "../../etc/passwd"}),
                                         ToolCall("d", "search", {"pattern": "AKIA"})])
            return Reply(tool_calls=[ToolCall("v", "submit_verdict", {"verdict": "uncertain", "confidence": "low",
                                                                       "reasoning": "-"})])
        run_review(self.result, ReviewOptions(workers=1, max_findings=1), ScriptedProvider(respond))
        sent = "\n".join(seen)
        self.assertNotIn(AWS_KEY, sent)
        self.assertNotIn("hunter2", sent)
        self.assertIn("usually holds credentials", sent)
        self.assertIn("outside the scanned folder", sent)
        self.assertIn(WITHHELD, sent)
        secret_findings = [f for f in self.result.findings if f.extra.get("detector")]
        self.assertTrue(secret_findings)
        self.assertTrue(all(f.review is None for f in secret_findings))

    def test_budget_stops_the_review(self):
        provider = ScriptedProvider(verdict_for({}))
        s = run_review(self.result, ReviewOptions(workers=1, max_calls=2), provider)
        self.assertLessEqual(provider.calls, 2)
        self.assertTrue(any("budget" in e for e in s.errors))
        self.assertGreater(s.skipped, 0)

    def test_cache_reuses_verdicts(self):
        cache = os.path.join(self.root, "cache.json")
        first = ScriptedProvider(verdict_for({5: ("true_positive", "high")}))
        run_review(self.result, ReviewOptions(workers=1, cache=cache), first)
        again = scan(self.root, ScanOptions())
        second = ScriptedProvider(verdict_for({}))
        s = run_review(again, ReviewOptions(workers=1, cache=cache), second)
        self.assertEqual(second.calls, 0)
        self.assertGreater(s.cached, 0)
        hit = [f for f in again.findings if f.rule.id == "SAST-CMDI-001" and f.line == 5][0]
        self.assertTrue(hit.review["cached"])
        self.assertEqual(hit.review["verdict"], "true_positive")

    def test_model_that_never_answers(self):
        provider = ScriptedProvider(lambda s, m, t: Reply(text="thinking...", output_tokens=5))
        s = run_review(self.result, ReviewOptions(workers=1, max_findings=1, max_turns=3), provider)
        self.assertEqual(provider.calls, 3)
        self.assertEqual(s.reviewed, 0)
        self.assertTrue(any("turn limit" in e for e in s.errors))

    def test_dry_run_calls_nothing(self):
        s = run_review(self.result, ReviewOptions(dry_run=True, hunt=True))
        self.assertIsNotNone(s.dry_run)
        self.assertTrue(any("app.js:5" in x for x in s.dry_run["would_send"]))
        self.assertIn("dry run", s.line())


class Hunt(unittest.TestCase):
    def test_reported_issues_become_unverified_findings(self):
        root = project()
        result = scan(root, ScanOptions())

        def respond(system, messages, tools):
            if "submit_verdict" in [t.name for t in tools]:
                return Reply(tool_calls=[ToolCall("v", "submit_verdict", {"verdict": "true_positive",
                                                                           "confidence": "high", "reasoning": "-"})])
            return Reply(tool_calls=[
                ToolCall("i1", "report_issue", {"file": "app.js", "line": 9, "cwe": 1333, "title": "ReDoS-prone check",
                                                "severity": "low", "confidence": "high", "explanation": "..."}),
                ToolCall("i2", "report_issue", {"file": "nope.js", "line": 1, "cwe": 89, "title": "x",
                                                "severity": "high", "confidence": "high", "explanation": "..."}),
                ToolCall("i3", "report_issue", {"file": "app.js", "line": 999, "cwe": 89, "title": "x",
                                                "severity": "high", "confidence": "high", "explanation": "..."}),
                ToolCall("f", "finish", {})])
        s = run_review(result, ReviewOptions(workers=1, hunt=True), ScriptedProvider(respond))
        ai = [f for f in result.findings if f.rule.id == "SAST-AI-001"]
        self.assertEqual([(f.file, f.line, f.rule.cwe) for f in ai], [("app.js", 9, 1333)])
        self.assertEqual(ai[0].confidence.name, "MEDIUM")         # never above medium
        self.assertIn("unverified", ai[0].message)
        self.assertEqual(s.new_issues, 1)


class Providers(unittest.TestCase):
    MSGS = [{"role": "user", "content": [{"type": "text", "text": "hi"}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "search", "input": {"pattern": "x"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "", "is_error": True}]}]

    def test_bedrock_shapes(self):
        conv = BedrockProvider.to_converse(self.MSGS)
        self.assertEqual(conv[1]["content"][0]["toolUse"]["toolUseId"], "t")
        self.assertEqual(conv[2]["content"][0]["toolResult"]["status"], "error")
        r = BedrockProvider.from_converse({"output": {"message": {"content": [
            {"text": "a"}, {"toolUse": {"toolUseId": "u", "name": "read_file", "input": {"path": "x"}}}]}},
            "stopReason": "tool_use", "usage": {"inputTokens": 3, "outputTokens": 4}})
        self.assertEqual((r.text, r.tool_calls[0].name, r.input_tokens, r.output_tokens), ("a", "read_file", 3, 4))

    def test_anthropic_shapes(self):
        msgs = AnthropicProvider.to_anthropic(self.MSGS)
        self.assertEqual(msgs[2]["content"][0]["type"], "tool_result")
        self.assertTrue(msgs[2]["content"][0]["is_error"])
        r = AnthropicProvider.from_anthropic({"content": [{"type": "tool_use", "id": "u", "name": "list_dir",
                                                           "input": {}}], "usage": {"input_tokens": 5}})
        self.assertEqual((r.tool_calls[0].name, r.input_tokens), ("list_dir", 5))

    @unittest.skipUnless(__import__("importlib").util.find_spec("boto3"), "boto3 not installed")
    def test_bedrock_request_matches_the_service_model(self):
        from botocore.stub import Stubber
        from opensast.review import VERDICT_TOOL
        from opensast.review.agent import READ_TOOLS
        with mock.patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "y",
                                          "AWS_EC2_METADATA_DISABLED": "true"}):
            p = BedrockProvider("us.anthropic.claude-sonnet-5-5", region="us-east-1")
            with Stubber(p.client) as st:                 # validates the request against botocore's model
                st.add_response("converse", {"output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
                                             "stopReason": "end_turn",
                                             "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                                             "metrics": {"latencyMs": 1}})
                r = p.complete("system", self.MSGS, READ_TOOLS + [VERDICT_TOOL])
        self.assertEqual(r.text, "ok")


class Workspaces(unittest.TestCase):
    def test_private_key_blocks_and_symlinks(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "k.py"), "w") as fh:
            fh.write('KEY = """-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"""\n'
                     'print(1)\n')
        out = Workspace(d).read_file("k.py")
        self.assertNotIn("MIIEowIBAAKCAQEA", out)
        self.assertIn("print(1)", out)
        outside = tempfile.mkdtemp()
        try:
            os.symlink(outside, os.path.join(d, "link"))
        except (OSError, NotImplementedError):
            return
        self.assertIn("outside the scanned folder", Workspace(d).list_dir("link"))


class CLI(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_and_json(self):
        root = project()
        code, out, err = self.run_cli("scan", root, "--review", "--review-dry-run", "-f", "json", "--fail-on", "NEVER")
        self.assertEqual(code, 0)
        self.assertIn("would review app.js:5", err)
        self.assertIn("dry_run", json.loads(out)["review"])

    def test_gate_and_reports(self):
        root = project()
        everything_fp = ScriptedProvider(lambda s, m, t: Reply(tool_calls=[ToolCall("v", "submit_verdict", {
            "verdict": "false_positive", "confidence": "high", "reasoning": "the host is checked"})]))
        with mock.patch("opensast.review.providers.make_provider", return_value=everything_fp):
            code, out, _ = self.run_cli("scan", root, "--review", "--no-secrets", "--fail-on", "high")
            self.assertEqual(code, 1)                         # verdicts alone change nothing
            self.assertIn("review: likely false positive (high confidence)", out)
            code, _, _ = self.run_cli("scan", root, "--review", "--review-gate", "--no-secrets", "--fail-on", "high")
            self.assertEqual(code, 0)
            code, out, _ = self.run_cli("scan", root, "--review", "--no-secrets", "-f", "sarif", "--fail-on", "NEVER")
        run = json.loads(out)["runs"][0]
        self.assertIn("review", run["properties"])
        self.assertTrue(any("review" in r["properties"] for r in run["results"]))

    def test_missing_provider_setup_fails_before_scanning(self):
        root = project()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}):
            code, _, err = self.run_cli("scan", root, "--review", "--review-provider", "anthropic")
        self.assertEqual(code, 2)
        self.assertIn("ANTHROPIC_API_KEY", err)


if __name__ == "__main__":
    unittest.main()
