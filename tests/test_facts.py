"""Engine facts (opensast.facts) and the triage tools that answer from them."""
import os
import shutil
import tempfile
import textwrap
import unittest

from opensast import facts
from opensast.engine import ScanOptions, scan
from opensast.triage.tools import Tools, TriageWorkspace

FILES = {
    "app/Repo.java": """
        package app;
        import javax.servlet.http.*;
        public class Repo {
            public String clean(String s) { return org.owasp.encoder.Encode.forHtml(s); }
            public void run(java.sql.Statement st, String q) throws Exception { st.executeQuery(q); }
            public void handle(HttpServletRequest req, java.sql.Statement st) throws Exception {
                String id = req.getParameter("id");
                run(st, "select * from t where id=" + id);
                clean(id);
            }
        }
    """,
    "app/Other.java": """
        package app;
        public class Other {
            public void run(String q) { }
            public void go() { run("x"); }
        }
    """,
    "app/Store.java": """
        package app;
        interface Store { void save(String v); }
        class DiskStore implements Store { public void save(String v) { } }
        class DbStore implements Store { public void save(String v) { } }
        class Service {
            private Store store;
            void keep(String v) { store.save(v); }
        }
    """,
    "web/app.js": """
        const express = require('express');
        const app = express();
        function lookup(db, id) { return db.query("select * from t where id=" + id); }
        app.get('/u', (req, res) => { lookup(req.db, req.query.id); });
    """,
    "web/page.php": """
        <?php
        function show($x) { echo $x; }
        show($_GET['q']);
    """,
    "py/views.py": """
        from flask import request
        def fetch(cur, q):
            cur.execute("select * from t where id=" + q)
        @app.route("/h")
        def handler(cur):
            fetch(cur, request.args["id"])
    """,
    "lib/tool.rs": """
        fn helper(x: i32) -> i32 {
          x
        }
        fn main() { helper(1); }
    """,
    "fixtures/Hidden.java": """
        package fixtures;
        public class Hidden { public void secretThing() { } public void call() { secretThing(); } }
    """,
}


def _project(files):
    root = tempfile.mkdtemp()
    for rel, src in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(src))
    return root


class EngineFacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = _project(FILES)
        opts = ScanOptions()
        opts.record_facts = True
        cls.result = scan(cls.root, opts)
        cls.facts = cls.result.facts
        ws = TriageWorkspace(cls.root, [], ("**/fixtures/**",))
        cls.tools = Tools(ws, None, cls.facts)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def one(self, name):
        found = self.facts.find(name)
        self.assertEqual(len(found), 1, [s.qualname for s in found])
        return found[0]

    def test_languages_and_off_by_default(self):
        self.assertTrue({"java", "javascript", "php", "python"} <= self.facts.languages)
        self.assertNotIn("rust", self.facts.languages)
        self.assertIsNone(scan(self.root, ScanOptions()).facts)

    def test_symbols_and_summaries(self):
        run = self.one("Repo.run")
        self.assertEqual((run.kind, run.file, run.params), ("method", "app/Repo.java", ["st", "q"]))
        self.assertEqual([(k["input"], k["category"]) for k in run.sinks], [("parameter 1 (q)", "sql")])
        clean = self.one("clean")
        self.assertEqual(clean.returns, [{"input": "parameter 0 (s)", "safe_for": ["xss"]}])
        fetch = self.one("fetch")
        self.assertEqual((fetch.language, fetch.line, fetch.end_line), ("python", 3, 4))
        self.assertEqual(self.one("handler").annotations, ['@app.route("/h")'])
        self.assertEqual(self.one("show").kind, "function")

    def test_call_edges_per_language(self):
        for name, caller_line in (("Repo.run", ("app/Repo.java", 9)), ("fetch", ("py/views.py", 7)),
                                  ("lookup", ("web/app.js", 5)), ("show", ("web/page.php", 4))):
            edges = self.facts.callers(self.one(name))
            self.assertEqual([(e.file, e.line) for e in edges], [caller_line], name)

    def test_qualified_names_separate_same_named_methods(self):
        self.assertEqual(len(self.facts.find("run")), 2)
        out = self.tools.callers("Repo.run")
        self.assertIn("1 call site(s) the engine resolved", out)
        self.assertIn("app/Repo.java:9", out)
        self.assertNotIn("Other.java", out)
        self.assertNotIn("name match only", out)

    def test_interface_dispatch_is_marked_ambiguous(self):
        impls = self.facts.find("save")
        self.assertEqual(len(impls), 2)                       # the interface method has no body
        out = self.tools.callers("DiskStore.save")
        self.assertIn("dispatch is ambiguous: one of 2 implementations", out)
        self.assertIn("one of 2 implementations", self.tools.callees("Service.keep"))

    def test_callees_and_inspect(self):
        out = self.tools.callees("Repo.handle")
        self.assertIn("line 9: app.Repo.run", out)
        self.assertIn("line 10: app.Repo.clean", out)
        out = self.tools.inspect_symbol("clean")
        self.assertIn("parameter 0 (s) reaches the return value; safe for: xss", out)
        out = self.tools.inspect_symbol("Repo.run")
        self.assertIn("parameter 1 (q) reaches a sql sink", out)
        out, err = self.tools.run("find_definition", {"symbol": "fetch"}, code_mode=True)
        self.assertFalse(err)
        self.assertIn('cur.execute("select * from t where id=" + q)', out)

    def test_fallback_is_labelled(self):
        out = self.tools.callers("helper")                    # Rust: no facts
        self.assertIn("name match only", out)
        self.assertIn("lib/tool.rs:5", out)
        self.assertIn("name match only", self.tools.inspect_symbol("helper"))
        self.assertIn("no engine facts", Tools(self.tools.ws).callers("run"))

    def test_excluded_paths_stay_hidden(self):
        self.assertTrue(self.facts.find("secretThing"))
        out = self.tools.callers("secretThing")
        self.assertNotIn("Hidden.java", out)
        self.assertNotIn("fixtures", self.tools.inspect_symbol("secretThing"))

    def test_round_trip(self):
        again = facts.Facts.from_dict(self.facts.to_dict())
        self.assertEqual(again.languages, self.facts.languages)
        self.assertEqual(len(again.edges), len(self.facts.edges))
        self.assertEqual([e.line for e in again.callers(again.find("Repo.run")[0])], [9])

    def test_tool_specs(self):
        names = [s["name"] for s in Tools.specs()]
        self.assertTrue({"callers", "callees", "inspect_symbol"} <= set(names))


STOPPED_FILES = {
    "S.java": """
        import javax.servlet.http.*;
        public class S {
            public void a(HttpServletRequest req, java.sql.Statement st) throws Exception {
                String id = req.getParameter("id");
                int n = Integer.parseInt(id);
                st.executeQuery("select * from t where id=" + n);
            }
            public void b(HttpServletRequest req, java.sql.Statement st) throws Exception {
                String id = org.owasp.encoder.Encode.forHtml(req.getParameter("id"));
                st.executeQuery("select * from t where id=" + id);
            }
        }
    """,
    "v.py": """
        import html, os
        from flask import Flask, request
        app = Flask(__name__)
        @app.route("/a")
        def a():
            n = int(request.args["n"])
            os.system("sleep " + str(n))
        @app.route("/b")
        def b():
            x = html.escape(request.args["x"])
            os.system("echo " + x)
    """,
    "w.js": """
        const express = require('express');
        const app = express();
        const escape = require('escape-html');
        app.get('/a', (req, res) => { res.send(escape(req.query.q)); });
    """,
    "p.php": """
        <?php
        $id = filter_var($_GET['id'], FILTER_VALIDATE_INT);
        mysqli_query($db, "select * from t where id=" . $id);
    """,
}


class _StoppedProject:
    @classmethod
    def setUpClass(cls):
        cls.root = _project(STOPPED_FILES)
        opts = ScanOptions()
        opts.record_facts = True
        cls.result = scan(cls.root, opts)
        cls.facts = cls.result.facts
        cls.tools = Tools(TriageWorkspace(cls.root), None, cls.facts)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)


class StoppedFlows(_StoppedProject, unittest.TestCase):
    """Flows a sanitiser stopped, and the sanitisers on a reported flow's path."""

    def stopped(self, file):
        return {(s["line"], s["category"], s["sanitiser"], s["sanitiser_line"]) for s in self.facts.stopped
                if s["file"] == file}

    def test_findings_unchanged_by_recording(self):
        plain = scan(self.root, ScanOptions())
        key = lambda r: sorted((f.rule.id, f.file, f.line, len(f.trace)) for f in r.findings)
        self.assertEqual(key(plain), key(self.result))
        self.assertIsNone(plain.facts)

    def test_stopped_per_language(self):
        self.assertIn((7, "sql", "Integer.parseInt()", 6), self.stopped("S.java"))
        self.assertIn((8, "cmd", "int()", 7), self.stopped("v.py"))
        self.assertIn((5, "xss", "escape() (escape-html)", 5), self.stopped("w.js"))
        php = self.stopped("p.php")
        self.assertTrue(any(c == "sql" and n.startswith("filter_var(") and l == 3 for _, c, n, l in php), php)

    def test_reported_flow_keeps_wrong_context_sanitiser(self):
        self.assertEqual(self.facts.applied[("S.java", 11, "sql")],
                         [{"sanitiser": "Encode.forHtml()", "file": "S.java", "line": 10, "safe_for": ["xss"]}])
        self.assertEqual(self.facts.applied[("v.py", 12, "cmd")][0]["sanitiser"], "html.escape()")
        self.assertFalse([s for s in self.facts.stopped if (s["file"], s["line"]) == ("S.java", 11)])

    def test_find_sanitiser_answers_from_the_engine(self):
        bundle = {"rule": {"id": "SAST-SQLI-001"}, "location": {"file": "S.java", "line": 11},
                  "trace": [{"file": "S.java", "line": 10, "var": "id"}, {"file": "S.java", "line": 11, "var": "id"}]}
        out, err = self.tools.run("find_sanitiser", {}, bundle)
        self.assertFalse(err)
        self.assertIn("on this finding's path: Encode.forHtml() at S.java:10, safe for xss; not for sql", out)
        self.assertIn("stopped flow:", out)
        self.assertIn("by Integer.parseInt() at S.java:6", out)
        self.assertIn("text search:", out)

    def test_find_sanitiser_without_facts_is_text_only(self):
        bundle = {"rule": {"id": "SAST-SQLI-001"}, "location": {"file": "S.java", "line": 11},
                  "trace": [{"file": "S.java", "line": 11, "var": "id"}]}
        out, _ = Tools(self.tools.ws).run("find_sanitiser", {}, bundle)
        self.assertNotIn("engine facts", out)
        self.assertTrue(out.startswith("text search:"))

    def test_round_trip_keeps_stopped_and_applied(self):
        again = facts.Facts.from_dict(self.facts.to_dict())
        self.assertEqual(again.stopped, self.facts.stopped)
        self.assertEqual(again.applied, self.facts.applied)


class EngineEvidence(_StoppedProject, unittest.TestCase):
    """verdict.check with the engine's facts as a separate evidence category."""
    BUNDLE = {"rule": {"id": "SAST-SQLI-001"}, "location": {"file": "S.java", "line": 11},
              "trace": [{"file": "S.java", "line": 10}, {"file": "S.java", "line": 11}]}
    ESCAPE = 'String id = org.owasp.encoder.Encode.forHtml(req.getParameter("id"));'

    def check(self, verdict_name, evidence):
        from opensast.triage import verdict
        v = {"verdict": verdict_name, "confidence": 0.95, "evidence": evidence, "checklist": {}, "reason": "r"}
        with open(os.path.join(self.root, "S.java"), encoding="utf-8") as fh:
            corpus = verdict.Corpus(fh.read())
        return verdict.check(v, corpus, 0.7, lambda ev: self.tools.judge_evidence(self.BUNDLE, ev))

    def test_wrong_context_sanitiser_cannot_clear_a_finding(self):
        out = self.check("false_positive", [{"file": "S.java", "line": 10, "quote": self.ESCAPE}])
        self.assertEqual((out["verdict"], out["downgrade"]), ("needs_human", "contradicts_engine"))
        self.assertIn("safe for xss, not for sql", out["reason"])

    def test_other_code_evidence_keeps_the_verdict(self):
        out = self.check("false_positive", [
            {"file": "S.java", "line": 10, "quote": self.ESCAPE},
            {"file": "S.java", "line": 9, "quote": "public void b(HttpServletRequest req, java.sql.Statement st)"}])
        self.assertEqual(out["verdict"], "false_positive")
        self.assertIn("not for sql", out["evidence"][0]["engine"])
        self.assertIn("definition of S.b", out["evidence"][1]["engine"])

    def test_true_positive_is_labelled_not_downgraded(self):
        out = self.check("true_positive", [{"file": "S.java", "line": 10, "quote": self.ESCAPE}])
        self.assertEqual(out["verdict"], "true_positive")
        self.assertIn("engine applied Encode.forHtml()", out["evidence"][0]["engine"])

    def test_stopped_flow_sanitiser_is_labelled(self):
        out = self.check("true_positive", [{"file": "S.java", "line": 6, "quote": "int n = Integer.parseInt(id);"}])
        self.assertIn("as making data safe for sql", out["evidence"][0]["engine"])


class SavedFacts(unittest.TestCase):
    """REPORT.json.facts.json for --triage-only, keyed by content hashes."""

    def setUp(self):
        self.root = _project({"S.java": STOPPED_FILES["S.java"], "v.py": STOPPED_FILES["v.py"]})
        self.out = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.out, ignore_errors=True)

    def scan_cli(self, *extra):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from opensast.cli import main
        report = os.path.join(self.out, "r.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.root, "-f", "json", "-o", report, "--fail-on", "NEVER", *extra])
        return report

    def test_written_only_when_asked(self):
        report = self.scan_cli()
        self.assertFalse(os.path.exists(report + facts.SUFFIX))
        report = self.scan_cli("--save-facts")
        self.assertTrue(os.path.exists(report + facts.SUFFIX))

    def test_triage_only_loads_and_drops_changed_files(self):
        from opensast.triage import report as triage_report
        report = self.scan_cli("--save-facts")
        result = triage_report.load(report, ScanOptions())
        self.assertTrue(result.facts.find("S.b"))
        self.assertTrue(result.facts.find("v.a"))
        self.assertIn(("S.java", 11, "sql"), result.facts.applied)
        with open(os.path.join(self.root, "S.java"), "a", encoding="utf-8") as fh:
            fh.write("// edited\n")
        result = triage_report.load(report, ScanOptions())
        self.assertFalse(result.facts.find("S.b"))
        self.assertTrue(result.facts.find("v.a"))
        self.assertNotIn(("S.java", 11, "sql"), result.facts.applied)
        self.assertFalse([s for s in result.facts.stopped if "S.java" in (s["file"], s["sanitiser_file"])])
        self.assertTrue(any("changed since the scan" in e["error"] for e in result.errors))


if __name__ == "__main__":
    unittest.main()
