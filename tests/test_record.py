"""HIGH is earned (docs/ROADMAP.md, step 1): no finding is HIGH without a record that proves its rule, and a
finding says so when a check on its way was not understood."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from bench import rule_record
from opensast import record, rules
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.models import Confidence, Finding, Severity, TraceStep
from opensast.reporters import RENDERERS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIPE = {"Dockerfile": "FROM debian:12\nRUN curl -fsSL https://x.example/i.sh | sh\nUSER app\n"}
FLASK = "import os\nfrom flask import request\nfrom x import {n}\ndef f():\n    n = request.args['n']\n{c}    os.system('ls ' + n)\n"


def scan_files(files, **kw):
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        return scan(d, ScanOptions(**kw))


def message(name, text):
    """The one data-flow finding of a file."""
    found = [f for f in scan_files({name: text}).findings if f.trace]
    assert len(found) == 1, [f.message for f in found]
    return found[0].message


def proven(*ids):
    return mock.patch.object(record, "records", lambda: {i: record.Record(20, 18, 6, 5) for i in ids})


class HighIsEarned(unittest.TestCase):
    def test_no_high_without_a_record(self):
        """The samples and every probe: whatever is HIGH or CRITICAL comes from a proven rule."""
        seen, capped = 0, 0
        for folder in ("samples/vulnerable", "samples/cwe", "tests/probes"):
            for f in scan(os.path.join(ROOT, folder), ScanOptions(local_sources=True)).findings:
                seen += 1
                capped += f.potential > f.severity
                if f.severity >= Severity.HIGH:
                    self.assertTrue(record.of(f.rule.id).proven, f"{f.rule.id} at {f.file}:{f.line} is {f.severity.name}")
        self.assertGreater(seen, 300)
        self.assertGreater(capped, 100)              # they are there, with their impact

    def test_every_rule_in_the_catalogue(self):
        for r in rules.RULES.values():
            if not record.of(r.id).proven:
                self.assertLessEqual(record.rated(r), Severity.MEDIUM, r.id)
        self.assertEqual(record.rated(rules.get("SAST-INTEG-001")), rules.get("SAST-INTEG-001").severity)

    def test_the_bar(self):
        for numbers, want in (((10, 8, 5, 3), True), ((9, 9, 5, 5), False), ((10, 7, 5, 5), False), ((50, 50, 2, 2), False)):
            self.assertEqual(record.Record(*numbers).proven, want, numbers)

    def test_a_record_starts_over(self):
        old = {"set1": [100, 1, 9, 1], "set4": [12, 11, 5, 4]}
        self.assertFalse(record.parse({"rules": {"X": old}})["X"].proven)
        self.assertTrue(record.parse({"rules": {"X": {**old, "counts_from": 4}}})["X"].proven)
        self.assertEqual(record.parse({"rules": {"X": {**old, "counts_from": 5}}})["X"], record.Record())

    def test_a_proven_rule_keeps_its_severity(self):
        f = [f for f in scan_files(PIPE).findings if f.rule.id == "SAST-INTEG-001"][0]
        self.assertEqual((f.severity, record.why(f)), (Severity.HIGH, ""))
        files = {"a.py": FLASK.format(n="log", c="")}
        with proven("SAST-CMDI-001"):
            self.assertEqual([f.severity.name for f in scan_files(files).findings if f.trace], ["CRITICAL"])
        f = [f for f in scan_files(files).findings if f.trace][0]
        self.assertEqual((f.severity.name, f.potential.name), ("MEDIUM", "CRITICAL"))
        self.assertIn("impact critical, rule not proven: 0 of 4 judged findings real", record.why(f))

    def test_a_proven_rule_is_medium_past_an_unread_check(self):
        with proven("SAST-CMDI-001"):
            f = [f for f in scan_files({"a.py": FLASK.format(n="is_ok", c="    if not is_ok(n):\n        return\n")}).findings
                 if f.trace][0]
            self.assertEqual((f.severity.name, f.potential.name), ("MEDIUM", "CRITICAL"))
            self.assertIn("not understood", record.why(f))

    def test_a_live_credential_is_proof(self):
        f = Finding(rules.get("SAST-SECRET-002"), "a.env", 1, 1, "live", "", Severity.CRITICAL, Confidence.HIGH,
                    extra={"verification": "verified"})
        record.settle(f)
        self.assertEqual(f.severity, Severity.CRITICAL)
        f.extra["verification"], f.impact = "unknown", None
        record.settle(f)
        self.assertEqual((f.severity, f.potential), (Severity.MEDIUM, Severity.CRITICAL))

    def test_the_teams_own_detector_keeps_its_severity(self):
        from opensast.secrets import load_custom
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "detectors.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump([{"name": "Acme token", "keywords": ["acme_"], "regex": "\\b(acme_[a-z0-9]{32})\\b", "severity": "high"}], fh)
            found = scan_files({"a.py": "T = 'acme_k3j9x7q2m5w8r1t6y4u0p3s7d9f2g5h8'\n"}, detectors=load_custom(path)).findings
        self.assertEqual({f.severity for f in found if f.extra.get("custom_detector")}, {Severity.HIGH})

    def test_low_ratings_are_not_raised(self):
        f = Finding(rules.get("SAST-CMDI-001"), "a.py", 1, 1, "m", "", Severity.LOW, Confidence.LOW)
        record.settle(f)
        self.assertEqual((f.severity, record.why(f)), (Severity.LOW, ""))

    def test_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            def code(files, fail_on):
                for name in os.listdir(d):
                    os.remove(os.path.join(d, name))
                for name, text in files.items():
                    with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                        fh.write(text)
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    return main(["scan", d, "--fail-on", fail_on])
            unproven = {"a.py": FLASK.format(n="log", c="")}
            self.assertEqual([code(unproven, "high"), code(unproven, "medium"), code(PIPE, "high")], [0, 1, 1])

    def test_reports_show_both(self):
        result = scan_files({"a.py": FLASK.format(n="log", c=""), **PIPE})
        for fmt in ("text", "markdown", "html"):
            out = RENDERERS[fmt](result)
            self.assertIn("impact critical", out, fmt)
            self.assertIn("HIGH and CRITICAL are earned", out, fmt)
        both = {(f["rule_id"], f["severity"], f["impact"]) for f in json.loads(RENDERERS["json"](result))["findings"]}
        self.assertLessEqual({("SAST-CMDI-001", "MEDIUM", "CRITICAL"), ("SAST-INTEG-001", "HIGH", "HIGH")}, both)
        run = json.loads(RENDERERS["sarif"](result))["runs"][0]
        by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}      # what code scanning shows
        self.assertEqual(by_id["SAST-CMDI-001"]["properties"]["security-severity"], "5.5")
        self.assertEqual(by_id["SAST-CMDI-001"]["defaultConfiguration"]["level"], "warning")
        self.assertEqual(by_id["SAST-INTEG-001"]["properties"]["security-severity"], "8.0")

    def test_severest_impact_first(self):
        found = scan_files({"a.py": "import hashlib\nPW = hashlib.md5(password).hexdigest()\n" +
                            FLASK.format(n="log", c="")}).findings
        self.assertEqual([f.potential for f in found], sorted((f.potential for f in found), reverse=True))
        self.assertEqual(found[0].rule.id, "SAST-CMDI-001")

    def test_impact_survives_a_saved_report(self):
        from opensast.triage import report
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w", encoding="utf-8") as fh:
                fh.write(FLASK.format(n="log", c=""))
            path = os.path.join(d, "r.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(RENDERERS["json"](scan(d, ScanOptions())))
            got = report.load(path, ScanOptions())
            findings = getattr(got[0] if isinstance(got, tuple) else got, "findings")
        self.assertIn((Severity.MEDIUM, Severity.CRITICAL), {(f.severity, f.potential) for f in findings})


class SaysWhatItDidNotUnderstand(unittest.TestCase):
    NONE = "the engine recognised no check or sanitiser on the way"

    def check(self, name, safe, open_, test):
        """The same code with a check the engine cannot read, and without one."""
        got = message(name, safe)
        self.assertIn(f"On the way {test}() (line", got)
        self.assertIn("could not tell what that test allows", got)
        self.assertIn(self.NONE, message(name, open_))

    def test_python(self):
        self.check("a.py", FLASK.format(n="is_ok", c="    if not is_ok(n):\n        return\n"),
                   FLASK.format(n="log", c="    if log(n):\n        return\n"), "is_ok")

    def test_php(self):
        php = '<?php\n$n = $_GET["n"];\n%s\nreadfile("/srv/" . $n);\n'
        for line, test in (('if (!name_ok($n)) { exit; }', "name_ok"), ('if (!isset($map[$n])) { exit; }', "isset"),
                           ('if (!array_key_exists($n, $map)) { exit; }', "array_key_exists")):
            self.check("a.php", php % line, php % 'if (!isset($n)) { exit; }', test)

    def test_javascript(self):
        js = ('const express=require("express"),fs=require("fs");const app=express();\nfunction own(s){ return re.test(s); }\n'
              'app.get("/f",(req,res)=>{\n const p=req.query.p;\n %s\n res.end(fs.readFileSync(p));\n});\n')
        for line, test in (("if(!isAllowed(p)) return res.end();", "isAllowed"), ("assertInside(p);", "assertInside"),
                           ("const ok=isAllowed(p); if(!ok) return res.end();", "isAllowed")):
            self.check("a.js", js % line, js % "String(p);", test)
        self.check("a.js", (js % "if(!nameOk(p)) return res.end();").replace("own(", "nameOk("), js % "", "nameOk")

    def test_java_and_go(self):
        java = ("import javax.servlet.http.*;\nclass A extends HttpServlet {\n void doGet(HttpServletRequest r, HttpServletResponse s)"
                " throws Exception {\n  String n = r.getParameter(\"n\");\n  %s\n  Runtime.getRuntime().exec(n);\n }\n"
                " boolean isAllowed(String x) { return LIST.contains(x); }\n}\n")
        self.check("A.java", java % "if (!isAllowed(n)) return;", java % "", "isAllowed")
        go = ('package a\nimport ("net/http";"os/exec")\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
              ' n := r.URL.Query().Get("n")\n %s\n exec.Command("sh","-c",n).Run()\n}\n')
        self.check("a.go", go % "if !validName(n) { return }", go % "", "validName")

    def test_a_check_in_the_called_function(self):
        got = message("a.py", "import os\nfrom flask import request\nfrom x import is_ok\ndef run(c):\n    if is_ok(c):\n"
                              "        os.system('ls ' + c)\ndef f():\n    run(request.args['n'])\n")
        self.assertIn("On the way is_ok() (line 5)", got)

    def test_a_path_around_the_check_counts(self):
        """When one path skips the check, the finding is about that path."""
        got = message("a.php", '<?php\n$n = $_GET["n"];\nif ($fast) { note(1); } else { if (!name_ok($n)) { exit; } }\n'
                               'readfile("/srv/" . $n);\n')
        self.assertIn(self.NONE, got)

    def test_an_understood_check_stays_quiet(self):
        found = scan_files({"a.py": FLASK.format(n="log", c="    if n not in ('a', 'b'):\n        return\n")}).findings
        self.assertEqual([f.message for f in found if f.trace], [])

    def test_a_helper_that_returns_the_value(self):
        js = ('const express=require("express");const app=express();\nfunction %s(s){ return s.replace(/x/g,"y"); }\n'
              'app.get("/f",(req,res)=>{\n const p=req.query.p;\n res.send("<b>"+%s(p)+"</b>");\n});\n')
        self.assertIn("goes through escapeHtml() (line 5)", message("a.js", js % ("escapeHtml", "escapeHtml")))
        self.assertIn(self.NONE, message("a.js", js % ("shorten", "shorten")))

    def test_names(self):
        from opensast.analyzers.python_taint_v2 import _TEST_NAME, _TEST_NOT, _THROWS_NAME
        judges = lambda n: bool(_TEST_NAME.search(n)) and not _TEST_NOT.match(n)      # noqa: E731
        for n in ("isAllowed", "is_safe", "name_ok", "has", "hasRole", "in_array", "contains", "validName", "checkPath"):
            self.assertTrue(judges(n), n)
        for n in ("issue", "hash", "insert", "is_null", "isEmpty", "file_exists", "checkout", "query", "container", "island"):
            self.assertFalse(judges(n), n)
        for n in ("invalidate", "checkout", "requires", "mustache", "require"):
            self.assertFalse(_THROWS_NAME.search(n), n)


class RecordFile(unittest.TestCase):
    def test_only_known_rules_and_numbers(self):
        """The file holds counts: no project is named, because some flaws may be unknown to its maintainers."""
        from opensast.packs.toml_lite import load_file, loads
        data = load_file(record.PATH)[0]
        with open(record.PATH, encoding="utf-8") as fh:
            self.assertEqual(loads(fh.read()), data)              # Python 3.9 and 3.10 read it alike
        for rule_id, sets in data["rules"].items():
            rules.get(rule_id)
            for key, row in sets.items():
                if key == "counts_from":
                    continue
                judged, real, projects, projects_real = row
                self.assertTrue(judged >= real >= projects_real >= 0 and judged >= projects >= projects_real, (rule_id, key))

    def test_built_from_verdicts(self):
        v = lambda repo, verdict, sev="HIGH", **kw: {"repo": repo, "rule": "SAST-X-1", "severity": sev, "verdict": verdict, **kw}  # noqa: E731
        got = rule_record.tally({4: [v("a", "real"), v("a", "wrong"), v("b", "minor"), v("c", "real", "MEDIUM"),
                                     v("d", "real", "MEDIUM", impact="CRITICAL")]})
        self.assertEqual(got, {"SAST-X-1": {4: [4, 2, 3, 2]}})     # judged by impact, or a capped rule could never earn it
        text = rule_record.render(got, {"SAST-X-1": 4})
        self.assertEqual(rule_record.restarts(text), {"SAST-X-1": 4})


if __name__ == "__main__":
    unittest.main()
