"""Stable fingerprints, backward-compatible baselines and per-file / per-phase error isolation."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from opensast.analyzers import python_analyzer
from opensast.analyzers.generic_analyzer import GenericAnalyzer
from opensast.engine import ScanOptions, scan
from opensast.reporters import render_sarif
from opensast.scope import enclosing_scope

APP = '''from flask import request
import sqlite3


def find(conn):
    name = request.args["name"]
    return conn.execute("SELECT * FROM t WHERE n = '" + name + "'")
'''
JS = '''const { exec } = require("child_process");
function run(req, res) {
  exec("ls " + req.query.dir);
}
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, rel, text):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def fps(self, **kw):
        return {f.rule.id: f.fingerprint() for f in scan(self.dir, ScanOptions(**kw)).findings}


class Fingerprints(Base):
    def test_survives_line_shift_rename_and_move(self):
        self.write("app.py", APP)
        before = self.fps()
        self.assertIn("SAST-SQLI-001", before)
        self.write("app.py", "# a comment\n\n\n" + APP)                     # lines move down
        self.assertEqual(before, self.fps())
        os.rename(os.path.join(self.dir, "app.py"), os.path.join(self.dir, "views.py"))   # file renamed
        self.assertEqual(before, self.fps())
        os.makedirs(os.path.join(self.dir, "pkg"))
        os.rename(os.path.join(self.dir, "views.py"), os.path.join(self.dir, "pkg", "db.py"))   # moved
        self.assertEqual(before, self.fps())

    def test_identical_code_in_two_files_gets_two_ids(self):
        self.write("a.py", APP)
        self.write("b.py", APP)
        found = [f for f in scan(self.dir).findings if f.rule.id == "SAST-SQLI-001"]
        self.assertEqual(2, len(found))
        self.assertEqual(2, len({f.fingerprint() for f in found}))

    def test_baseline_written_by_0_3_0_still_matches(self):
        self.write("app.py", APP)
        findings = scan(self.dir).findings
        legacy = os.path.join(self.dir, "old-baseline.json")
        with open(legacy, "w", encoding="utf-8", newline="\n") as fh:   # 0.3.0 wrote only the old-style fingerprint
            json.dump({"findings": [{"fingerprint": f.legacy_fingerprint()} for f in findings]}, fh)
        self.assertEqual([], scan(self.dir, ScanOptions(baseline=legacy, excludes=["*.json"])).findings)

    def test_scope_finder(self):
        self.assertEqual("find", enclosing_scope(APP.splitlines(), 7))
        self.assertEqual("run", enclosing_scope(JS.splitlines(), 3))
        java = "class A {\n  public String get(HttpServletRequest r) {\n    return r.getParameter(\"x\");\n  }\n}"
        self.assertEqual("get", enclosing_scope(java.splitlines(), 3))
        go = "func (s *Server) handle(w http.ResponseWriter, r *http.Request) {\n\tx := 1\n}"
        self.assertEqual("handle", enclosing_scope(go.splitlines(), 2))
        c = "static int parse(char *buf, size_t n) {\n    return strcpy(buf, src);\n}"
        self.assertEqual("parse", enclosing_scope(c.splitlines(), 2))
        self.assertEqual("", enclosing_scope(["x = 1", "y = str(x)"], 2))


class ErrorIsolation(Base):
    def test_crash_in_one_language_keeps_the_rest_and_marks_sarif_failed(self):
        self.write("app.py", APP)
        self.write("server.js", JS)
        with mock.patch.object(GenericAnalyzer, "analyze", side_effect=RuntimeError("boom")):
            result = scan(self.dir)
        self.assertIn("SAST-SQLI-001", {f.rule.id for f in result.findings})
        self.assertEqual([("server.js", "error")], [(e["file"], e["kind"]) for e in result.errors])
        run = json.loads(render_sarif(result))["runs"][0]["invocations"][0]
        self.assertFalse(run["executionSuccessful"])
        note = run["toolExecutionNotifications"][0]
        self.assertEqual(("error", "opensast/analyzer-error"), (note["level"], note["descriptor"]["id"]))
        self.assertEqual("server.js", note["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

    def test_crash_in_python_pattern_rules_keeps_taint_findings(self):
        self.write("app.py", APP)
        with mock.patch.object(python_analyzer.PatternChecker, "run", side_effect=ValueError("bad")):
            result = scan(self.dir)
        self.assertIn("SAST-SQLI-001", {f.rule.id for f in result.findings})
        self.assertTrue(any(e["kind"] == "error" and "pattern rules" in e["error"] for e in result.errors))

    def test_unparsable_file_is_reported_as_skipped_not_failed(self):
        self.write("app.py", APP)
        self.write("broken.py", "def (:\n")
        result = scan(self.dir)
        self.assertEqual([("broken.py", "skipped")], [(e["file"], e["kind"]) for e in result.errors])
        run = json.loads(render_sarif(result))["runs"][0]["invocations"][0]
        self.assertTrue(run["executionSuccessful"])
        self.assertEqual("opensast/file-skipped", run["toolExecutionNotifications"][0]["descriptor"]["id"])

    def test_clean_scan_is_successful(self):
        self.write("app.py", APP)
        run = json.loads(render_sarif(scan(self.dir)))["runs"][0]["invocations"][0]
        self.assertTrue(run["executionSuccessful"])
        self.assertEqual([], run["toolExecutionNotifications"])


if __name__ == "__main__":
    unittest.main()
