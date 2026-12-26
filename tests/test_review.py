"""AI hunt (--review-hunt), and --review as another name for --triage. A scripted model stands in for the
real one, so nothing here calls a network."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from opensast.cli import RETIRED_FLAGS, main
from opensast.engine import ScanOptions, scan
from opensast.review import ReviewSummary, hunt
from opensast.review.workspace import WITHHELD, Workspace
from opensast.triage import bedrock
from opensast.triage.config import TriageOptions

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
ISSUE = {"file": "app.js", "line": 9, "cwe": 1333, "title": "ReDoS-prone check", "severity": "low",
         "confidence": "high", "explanation": "..."}


def project():
    d = tempfile.mkdtemp()
    for name, body in (("app.js", APP), ("config.js", SECRET_FILE), (".env", "DB_PASSWORD=hunter2\n")):
        with open(os.path.join(d, name), "w") as fh:
            fh.write(body)
    return d


def tool(name, args, tid="t"):
    return {"toolUse": {"toolUseId": tid, "name": name, "input": args}}


class Model:
    """transport(request, ...) -> a Converse response; ``reply(request)`` gives the content blocks."""

    def __init__(self, reply):
        self.reply, self.requests = reply, []

    def __call__(self, request, **kw):
        self.requests.append(json.loads(json.dumps(request)))
        return {"output": {"message": {"role": "assistant", "content": self.reply(request)}}, "stopReason": "tool_use",
                "usage": {"inputTokens": 100, "outputTokens": 10}}


def submit(*issues):
    def reply(request):
        names = [t["toolSpec"]["name"] for t in request["toolConfig"]["tools"]]
        if "submit_issues" in names:
            return [tool("submit_issues", {"issues": list(issues)})]
        return [tool("submit_verdict", {"verdict": "needs_human", "confidence": 0.5, "evidence": [], "checklist": {},
                                        "reason": "scripted"})]
    return reply


def with_model(model):
    return mock.patch.object(bedrock, "transport", model)


class Hunt(unittest.TestCase):
    def setUp(self):
        self.root = project()
        self.result = scan(self.root, ScanOptions())

    def test_reported_issues_become_unverified_findings(self):
        model = Model(submit(ISSUE, dict(ISSUE, file="nope.js"), dict(ISSUE, line=999), dict(ISSUE, line="x"),
                             dict(ISSUE, file="../../etc/passwd"), "not an object"))
        with with_model(model):
            s = hunt(self.result, TriageOptions(), files=1)
        ai = [f for f in self.result.findings if f.rule.id == "SAST-AI-001"]
        self.assertEqual([(f.file, f.line, f.rule.cwe) for f in ai], [("app.js", 9, 1333)])
        self.assertEqual(ai[0].confidence.name, "MEDIUM")         # never above medium
        self.assertIn("unverified", ai[0].message)
        self.assertEqual((s.new_issues, s.files, s.calls, s.errors), (1, 1, 1, []))
        self.assertIn("1 new issue(s)", s.line())

    def test_the_file_is_sent_up_front(self):
        model = Model(submit())
        with with_model(model):
            hunt(self.result, TriageOptions(), files=1)
        task = model.requests[0]["messages"][0]["content"][0]["text"]
        self.assertIn("exec('ping -c 1 ' + req.query.host);", task)
        self.assertIn("app.js:5 SAST-CMDI-001", task)

    def test_secrets_are_never_sent(self):
        reads = [tool("read_file", {"path": p}, p) for p in ("config.js", ".env", "../../etc/passwd")]
        model = Model(lambda r: reads if len(r["messages"]) == 1 else submit()(r))
        with with_model(model):
            hunt(self.result, TriageOptions(), files=1)
        sent = json.dumps(model.requests)
        self.assertNotIn(AWS_KEY, sent)
        self.assertNotIn("hunter2", sent)
        self.assertIn("usually holds credentials", sent)
        self.assertIn("outside the scanned folder", sent)
        self.assertIn(WITHHELD, sent)

    def test_the_triage_budget_stops_it(self):
        model = Model(submit())
        with with_model(model):
            s = hunt(self.result, TriageOptions(budget_usd=0.0), files=1)
        self.assertEqual((model.requests, s.files), ([], 0))
        self.assertIn("budget", s.errors[0])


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

    def test_review_is_triage(self):
        root = project()
        model = Model(submit())
        with with_model(model):
            code, out, err = self.run_cli("scan", root, "--review", "--triage-cache", "", "-f", "json", "--fail-on", "medium")
        self.assertEqual(code, 1)                                 # verdicts never change the exit code
        self.assertIn("--review runs --triage", err)
        data = json.loads(out)
        self.assertTrue(any("triage" in f for f in data["findings"]))
        self.assertNotIn("review", data)
        self.assertTrue(all("submit_verdict" in json.dumps(r["toolConfig"]) for r in model.requests))

    def test_hunt_runs_after_triage_on_one_budget(self):
        root = project()
        model = Model(submit(ISSUE))
        with with_model(model):
            code, out, err = self.run_cli("scan", root, "--review-hunt", "--review-hunt-files", "1", "--triage-cache", "",
                                          "-f", "sarif", "--fail-on", "NEVER")
        self.assertEqual(code, 0)
        self.assertIn("AI hunt (bedrock us.anthropic.claude-sonnet-5-5): 1 file(s) read; 1 new issue(s)", err)
        run = json.loads(out)["runs"][0]
        self.assertEqual(run["properties"]["review"]["new_issues"], 1)
        self.assertIn("submit_issues", json.dumps(model.requests[-1]["toolConfig"]))

    def test_a_hunt_finding_never_fails_the_build(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "app.js"), "w") as fh:
            fh.write("const crypto = require('crypto');\nmodule.exports = (password) => crypto.createHash('md5').update(password).digest('hex');\n")
        with with_model(Model(submit(dict(ISSUE, line=2, severity="critical"), dict(ISSUE, line=1, severity="critical")))):
            code, out, _ = self.run_cli("scan", d, "--review-hunt", "--triage-cache", "", "-f", "json", "--fail-on", "critical")
        self.assertIn("SAST-AI-001", out)
        self.assertEqual(code, 0)

    def test_dry_run_sends_nothing(self):
        model = Model(submit())
        with with_model(model), mock.patch.object(bedrock, "model_lookup", lambda m, r, p: "ok"):   # else it asks AWS
            code, _, err = self.run_cli("scan", project(), "--review-hunt", "--ai-dry-run", "--fail-on", "NEVER")
        self.assertEqual((code, model.requests), (0, []))
        self.assertIn("would hunt in app.js", err)

    def test_retired_flags_stop_the_scan_and_name_the_new_one(self):
        root = project()
        for flag, use in RETIRED_FLAGS.items():
            value = [] if flag in ("--review-dry-run", "--review-gate") else ["1"]
            code, _, err = self.run_cli("scan", root, "--review", flag, *value)
            self.assertEqual(code, 2, flag)
            self.assertIn(f"{flag} is gone", err)
            self.assertIn(use, err)

    def test_missing_provider_setup_fails_before_scanning(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}):
            code, _, err = self.run_cli("scan", project(), "--review", "--ai-provider", "anthropic")
        self.assertEqual(code, 2)
        self.assertIn("ANTHROPIC_API_KEY", err)


class OldReports(unittest.TestCase):
    def test_a_summary_of_the_old_review_still_reads(self):
        line = ReviewSummary(model="bedrock m", reviewed=3, true_positive=2, uncertain=1).line()
        self.assertIn("3 finding(s) reviewed: 2 likely real", line)
        self.assertNotIn("file(s) read", line)


if __name__ == "__main__":
    unittest.main()
