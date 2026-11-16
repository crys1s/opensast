"""The activity log (opensast/activity.py, --activity-log): scan and agent events as JSON Lines,
with no code, prompts or tool outputs in it. The model is the scripted transport from test_triage."""
import json
import os
import tempfile
import unittest

from opensast import activity, triage
from opensast.cli import main

from test_triage import FLASK_APP, Base, opts, tool_use, verdict_tool


def events(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class ActivityLog(Base):
    def setUp(self):
        super().setUp()
        self.log = os.path.join(tempfile.mkdtemp(), "act.jsonl")
        self.tmp.append(os.path.dirname(self.log))

    def tearDown(self):
        activity.close()
        super().tearDown()

    def test_no_log_no_cost(self):
        self.assertFalse(activity.enabled())
        activity.event("x", a=1)            # a no-op, never raises

    def test_agent_events(self):
        verdict = verdict_tool()

        def handler(request, n):
            if n == 1:                       # the agent reads a file first, then answers
                return tool_use("read_file", {"path": "app.py", "start": 1, "end": 12})
            return verdict(request, n)
        self.fake(handler)
        root = self.project({"app.py": FLASK_APP})
        from opensast.engine import ScanOptions, scan
        result = scan(root, ScanOptions())
        activity.open_log(self.log)
        triage.run(result, opts(escalate=("never",)))
        activity.close()
        ev = events(self.log)
        kinds = [e["event"] for e in ev]
        for k in ("triage.group", "model.call", "tool.call", "triage.first_pass", "triage.verdict"):
            self.assertIn(k, kinds)
        tool = next(e for e in ev if e["event"] == "tool.call")
        self.assertEqual((tool["tool"], tool["input"]["path"]), ("read_file", "app.py"))
        self.assertGreater(tool["output_chars"], 0)
        call = next(e for e in ev if e["event"] == "model.call")
        self.assertEqual(call["tool_requests"], ["read_file"])
        self.assertIn("cost_usd", call)
        v = next(e for e in ev if e["event"] == "triage.verdict")
        self.assertEqual((v["verdict"], v["status"]), ("true_positive", "investigated"))
        self.assertTrue(v["evidence"][0].startswith("app.py:"))
        with open(self.log, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("os.system(cmd)", raw)          # no code, tool output or quotes
        self.assertNotIn("request.args.get", raw)

    def test_cli_writes_scan_events(self):
        root = self.project({"app.py": FLASK_APP})
        out = os.path.join(os.path.dirname(self.log), "r.json")
        self.assertEqual(main(["scan", root, "--fail-on", "NEVER", "-f", "json", "-o", out, "--progress", "off",
                               "--activity-log", self.log]), 0)
        ev = events(self.log)
        self.assertEqual(ev[0]["event"], "scan.start")
        self.assertEqual(ev[-1]["event"], "scan.end")
        self.assertGreaterEqual(ev[-1]["findings"], 1)
        self.assertIn("phase", {e["event"] for e in ev})
        self.assertFalse(activity.enabled())               # closed when the command ends


if __name__ == "__main__":
    unittest.main()
