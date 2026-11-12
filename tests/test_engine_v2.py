"""Python engine v2 (the default since 0.5): the taint solver over the IL control-flow graph.

Two kinds of test. Parity: on every sample tree v2 reports exactly what the 0.4 engine (v1,
still available as --engine python=v1) reports, down to the message and the data-flow
trace. Differences: the cases where v2 is meant to be more precise than v1, each asserted
both ways so the reason for the difference stays visible.
"""
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast.cli import main
from opensast.engine import ScanOptions, compare_engines, parse_engines, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAP_DIR = os.path.join(ROOT, "tests", "snapshots")
TARGETS = {     # the trees tests/test_snapshots.py covers: name -> (path, local sources on)
    "vulnerable": (os.path.join(ROOT, "samples", "vulnerable"), True),
    "cwe": (os.path.join(ROOT, "samples", "cwe"), True),
    "safe": (os.path.join(ROOT, "samples", "safe"), False),
}
CMDI = "SAST-CMDI-001"

HEADER = ("import os\n"
          "from flask import Flask, request\n"
          "app = Flask(__name__)\n\n")


def detail(result):
    return {(f.rule.id, f.file, f.line): (f.message, f.confidence, f.severity,
                                          [(t.file, t.line, t.column, t.message) for t in f.trace])
            for f in result.findings}


class Parity(unittest.TestCase):
    def test_v2_reproduces_the_golden_snapshots(self):
        for name, (path, local) in TARGETS.items():
            result = scan(path, ScanOptions(local_sources=local, show_suppressed=True, engines={"python": "v2"}))
            lines = sorted(f"{f.file}:{f.line} {f.rule.id} {f.rule.cwe_id} {f.severity.name}/{f.confidence.name}"
                           f"{' suppressed' if f.suppressed else ''}" for f in result.findings)
            lines += sorted(f"error {e['file']}: {e['error']}" for e in result.errors)
            with open(os.path.join(SNAP_DIR, f"{name}.txt"), encoding="utf-8") as fh:
                self.assertEqual("\n".join(lines) + "\n", fh.read(), f"v2 differs from the snapshot of samples/{name}")

    def test_v2_messages_and_traces_match_v1(self):
        for name, (path, local) in TARGETS.items():
            v1 = detail(scan(path, ScanOptions(local_sources=local, engines={"python": "v1"})))
            v2 = detail(scan(path, ScanOptions(local_sources=local, engines={"python": "v2"})))
            v1.pop(("SAST-XSS-001", "python/app.py", 62), None)   # see test_cli_compare_on_the_samples
            self.assertEqual(v1, v2, f"samples/{name}")

    def test_v2_has_no_analysis_errors_on_its_own_source(self):
        result = scan(os.path.join(ROOT, "opensast"), ScanOptions(engines={"python": "v2"}))
        self.assertEqual([e for e in result.errors if e.get("kind") == "error"], [])


class Differences(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def lines(self, body: str, engine: str, rule: str = CMDI):
        with open(os.path.join(self.dir, "app.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(HEADER + body)
        result = scan(self.dir, ScanOptions(scan_secrets=False, engines={"python": engine}))
        self.assertEqual([e for e in result.errors if e.get("kind") == "error"], [])
        offset = HEADER.count("\n")
        return sorted(f.line - offset for f in result.findings if f.rule.id == rule)

    def both(self, body: str, rule: str = CMDI):
        return self.lines(body, "v1", rule), self.lines(body, "v2", rule)

    def test_taint_from_a_path_that_returned_does_not_leak(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    cmd = "ls"\n'
                           '    if request.args.get("debug"):\n'
                           '        cmd = request.args["cmd"]\n'
                           '        return "refused"\n'
                           '    os.system(cmd)\n')
        self.assertEqual((v1, v2), ([7], []))

    def test_unreachable_code_is_not_reported(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    return "ok"\n'
                           '    os.system(request.args["x"])\n')
        self.assertEqual((v1, v2), ([4], []))

    def test_value_set_before_continue_reaches_the_next_iteration(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    cmd = "ls"\n'
                           '    for part in request.args.getlist("p"):\n'
                           '        if part.startswith("x"):\n'
                           '            cmd = part\n'
                           '            continue\n'
                           '        os.system(cmd)\n'
                           '        cmd = "ls"\n')
        # A real flow: the value set just before `continue` reaches the sink on the next trip
        # round the loop. v2 finds it through the back edge.
        self.assertEqual((v1, v2), ([8], [8]))

    def test_loop_runs_to_a_fixpoint(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    a = b = c = "x"\n'
                           '    for _ in range(5):\n'
                           '        os.system(a)\n'
                           '        a = b\n'
                           '        b = c\n'
                           '        c = request.args["c"]\n')
        self.assertEqual((v1, v2), ([], [5]))          # v1 gives up after two trips round the loop

    def test_handler_sees_the_state_inside_the_try_body(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    cmd = "ls"\n'
                           '    try:\n'
                           '        cmd = request.args["cmd"]\n'
                           '        risky()\n'
                           '    except Exception:\n'
                           '        os.system(cmd)\n')
        self.assertEqual((v1, v2), ([8], [8]))

    def test_handler_does_not_see_values_assigned_after_the_try(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    cmd = "ls"\n'
                           '    try:\n'
                           '        risky()\n'
                           '    except Exception:\n'
                           '        os.system(cmd)\n'
                           '    cmd = request.args["cmd"]\n')
        self.assertEqual((v1, v2), ([], []))

    def test_sanitiser_on_one_branch_only_does_not_sanitise_the_join(self):
        v1, v2 = self.both('import shlex\n'
                           '@app.route("/a")\n'
                           'def view():\n'
                           '    cmd = request.args["cmd"]\n'
                           '    if request.args.get("safe"):\n'
                           '        cmd = shlex.quote(cmd)\n'
                           '    os.system("echo " + cmd)\n')
        self.assertEqual((v1, v2), ([7], [7]))

    def test_sanitiser_on_every_path_holds(self):
        v1, v2 = self.both('import shlex\n'
                           '@app.route("/a")\n'
                           'def view():\n'
                           '    cmd = request.args["cmd"]\n'
                           '    if request.args.get("x"):\n'
                           '        cmd = shlex.quote(cmd)\n'
                           '    else:\n'
                           '        cmd = shlex.quote(cmd.strip())\n'
                           '    os.system("echo " + cmd)\n')
        self.assertEqual((v1, v2), ([], []))

    def test_comprehension_variable_does_not_leak(self):
        v1, v2 = self.both('@app.route("/a")\n'
                           'def view():\n'
                           '    name = "report.txt"\n'
                           '    sizes = [len(name) for name in request.args.getlist("n")]\n'
                           '    return open(name).read()\n', rule="SAST-PATH-001")
        self.assertEqual((v1, v2), ([], []))

    def test_cross_file_summaries_still_work(self):
        os.makedirs(os.path.join(self.dir, "pkg"))
        with open(os.path.join(self.dir, "pkg", "__init__.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("")
        with open(os.path.join(self.dir, "pkg", "db.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("def build(q):\n    return 'SELECT * FROM t WHERE n = ' + q\n\n"
                     "def run(conn, sql):\n    return conn.execute(sql)\n")
        with open(os.path.join(self.dir, "views.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("from flask import request\nfrom pkg.db import build, run\n\n"
                     "def view(conn):\n    return run(conn, build(request.args['n']))\n")
        for engine in ("v1", "v2"):
            result = scan(self.dir, ScanOptions(scan_secrets=False, engines={"python": engine}))
            hits = [(f.file, f.line, len(f.trace)) for f in result.findings if f.rule.id == "SAST-SQLI-001"]
            self.assertEqual(hits, [("pkg/db.py", 5, 5)], engine)


class Selection(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_parse_engines(self):
        self.assertEqual(parse_engines([]), {})
        self.assertEqual(parse_engines(["python=v1"]), {"python": "v1"})
        self.assertEqual(parse_engines(["python=v2"]), {"python": "v2"})
        for bad in ("python", "python=v9", "cobol=v2"):
            with self.assertRaises(ValueError):
                parse_engines([bad])

    def test_default_engine_is_v2(self):
        from opensast.analyzers.python_analyzer import PythonProject
        self.assertEqual(ScanOptions().engines, {})
        self.assertEqual(PythonProject().engine, "v2")
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "app.py"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(HEADER + '@app.route("/a")\ndef view():\n    return "ok"\n    os.system(request.args["x"])\n')
            default = scan(d, ScanOptions(scan_secrets=False))
            self.assertNotIn(CMDI, [f.rule.id for f in default.findings])    # v2: unreachable code
        finally:
            shutil.rmtree(d)

    def test_cli_rejects_unknown_engine(self):
        code, _, err = self.run_cli("scan", os.path.join(ROOT, "samples", "safe"), "--engine", "python=v9")
        self.assertEqual(code, 2)
        self.assertIn("python=v2|v1", err)

    def test_cli_compare_on_the_samples(self):
        # the one intended difference: v1 also reports the output of pickle.loads() returned from
        # a view as XSS; v2 reports the deserialisation itself (line 59) and not its output
        code, out, _ = self.run_cli("scan", os.path.join(ROOT, "samples", "vulnerable"), "--engine", "python=v1",
                                    "--compare", "--local-sources")
        self.assertEqual(code, 1, out)
        self.assertIn("only with the default engine (not reported by python=v1): 0", out)
        self.assertIn("only with python=v1: 1\n  python/app.py:62  SAST-XSS-001", out)
        # every finding outside python/ is common to both runs (102 since the Go engine: a command's
        # output written to the response, go/main.go:30, is no longer XSS)
        self.assertIn("same in both: 102", out)

    def test_cli_compare_needs_an_engine(self):
        code, _, err = self.run_cli("scan", os.path.join(ROOT, "samples", "safe"), "--compare")
        self.assertEqual(code, 2)
        self.assertIn("--engine", err)

    def test_compare_lists_findings_only_one_engine_reports(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "app.py"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(HEADER + '@app.route("/a")\ndef view():\n    return "ok"\n    os.system(request.args["x"])\n')
            diff = compare_engines(d, ScanOptions(scan_secrets=False), {"python": "v1"})
            self.assertIn(CMDI, [f.rule.id for f in diff["only_selected"]])
            self.assertNotIn(CMDI, [f.rule.id for f in diff["only_default"]])
            code, out, _ = self.run_cli("scan", d, "--engine", "python=v1", "--compare", "--no-secrets")
            self.assertEqual(code, 1)
            self.assertIn("only with python=v1: 1", out)
        finally:
            shutil.rmtree(d)

    def test_il_command_prints_the_graph(self):
        path = os.path.join(ROOT, "samples", "vulnerable", "python", "db_helpers.py")
        code, out, _ = self.run_cli("il", path)
        self.assertEqual(code, 0)
        self.assertIn("function find_user", out)
        self.assertIn("(entry)", out)
        self.assertIn("call conn.execute", out)
        code, out, _ = self.run_cli("il", path, "--function", "find_user")
        self.assertEqual((code, out.count("function ")), (0, 1))
        code, _, err = self.run_cli("il", path, "--function", "nope")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
