"""Functions passed as arguments (docs/NEXT_RUN.md, cross-function plan phase 4), the Ruby and
Kotlin tree-sitter engines (phase 5), and the Python engine's worklist inside recursive groups.

Every `expect:` comment in a probe's vulnerable folder must be reported on its line, and the
safe twins must have no injection finding."""
import os
import re
import tempfile
import unittest

from opensast import rules
from opensast.engine import ScanOptions, scan

PROBES = os.path.join(os.path.dirname(__file__), "probes")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")
INJECTION = set(rules.TAINT_RULE_FOR.values())


class _Twins:
    folder = ""

    @classmethod
    def setUpClass(cls):
        base = os.path.join(PROBES, cls.folder)
        cls.vuln = scan(os.path.join(base, "vulnerable"), ScanOptions(scan_secrets=False))
        cls.safe = scan(os.path.join(base, "safe"), ScanOptions(scan_secrets=False))

    def test_every_expected_finding(self):
        found = {(os.path.basename(f.file), f.line, f.rule.id) for f in self.vuln.findings}
        missing = []
        folder = os.path.join(PROBES, self.folder, "vulnerable")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    m = EXPECT.search(line)
                    for rule in (m.group(1).replace(",", " ").split() if m else []):
                        if (name, n, rule) not in found:
                            missing.append(f"{name}:{n} {rule}")
        self.assertFalse(missing, "not reported: " + ", ".join(missing))

    def test_safe_twins_are_quiet(self):
        noisy = sorted(f"{os.path.basename(f.file)}:{f.line} {f.rule.id}" for f in self.safe.findings
                       if f.rule.id in INJECTION)
        self.assertFalse(noisy, "false positives: " + ", ".join(noisy))


class Callbacks(_Twins, unittest.TestCase):
    """run(exec, v), withCmd(req, c => exec(c)), wrap(fn) returning a handler, a lambda given to a
    Java Consumer or a C# Action, a PHP closure or callable string, a Python callback or lambda."""
    folder = "callbacks"

    def test_trace_goes_through_the_helper(self):
        f = next(f for f in self.vuln.findings if os.path.basename(f.file) == "cb.js" and f.line == 7)
        self.assertTrue(any("'fn' called with it" in s.message for s in f.trace), [s.message for s in f.trace])
        self.assertTrue(any(os.path.basename(s.file) == "lib.js" for s in f.trace))


class Ruby(_Twins, unittest.TestCase):
    folder = "ruby"

    def test_flow_into_a_model_class_method(self):
        f = next(f for f in self.vuln.findings if os.path.basename(f.file) == "report.rb")
        self.assertEqual(os.path.basename(f.trace[0].file), "users_controller.rb")


class Kotlin(_Twins, unittest.TestCase):
    folder = "kotlin"

    def test_property_is_the_java_getter(self):
        f = next(f for f in self.vuln.findings if f.line == 30)
        self.assertIn("getQueryString", f.message + " ".join(s.message for s in f.trace))


class SafeIdioms(_Twins, unittest.TestCase):
    """Common safe code a review of 12 November reported as CRITICAL or HIGH: typed handler
    parameters, normalize() + startsWith(), abort() after an allow-list, a lookup in a dict or map,
    workflow expressions passed through env, labels in translation files. The vulnerable twins are
    the look-alikes that must still be reported."""
    folder = "idioms"

    @classmethod
    def files(cls, side):
        base = os.path.join(PROBES, cls.folder, side)
        return [(os.path.relpath(os.path.join(d, n), base).replace(os.sep, "/"), os.path.join(d, n))
                for d, _dirs, names in os.walk(base) for n in names]

    @classmethod
    def setUpClass(cls):
        base = os.path.join(PROBES, cls.folder)
        cls.vuln, cls.safe = (scan(os.path.join(base, side), ScanOptions()) for side in ("vulnerable", "safe"))

    def test_every_expected_finding(self):
        found = {(f.file.replace(os.sep, "/"), f.line, f.rule.id) for f in self.vuln.findings}
        expected = set()
        for rel, full in self.files("vulnerable"):
            with open(full, encoding="utf-8") as fh:
                expected |= {(rel, n, m.group(1).strip()) for n, line in enumerate(fh, 1) for m in [EXPECT.search(line)] if m}
        self.assertEqual(len(expected), 17)
        self.assertEqual(expected - found, set())

    def test_safe_twins_have_no_secret(self):
        self.assertEqual([f.file for f in self.safe.findings if f.rule.id.startswith("SAST-SECRET")], [])


class PythonRecursiveGroups(unittest.TestCase):
    """Six functions calling each other in a ring, the sink in the last: found, with each member
    summarised about once more than the ring needs (four fixed rounds took 13 runs)."""

    def test_worklist(self):
        from opensast.analyzers.python_analyzer import PythonProject
        ring = "\n".join(f"def f{i}(v, n):\n    if n:\n        return f{i % 6 + 1}(v, n - 1)\n" for i in range(1, 6))
        src = ("import os\nfrom flask import Flask, request\napp = Flask(__name__)\n" + ring +
               "def f6(v, n):\n    if n:\n        return f1(v, n - 1)\n    os.system(v)\n"
               "@app.route('/r')\ndef r():\n    f1(request.args.get('c'), 10)\n")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.py")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(src)
            p = PythonProject()
            p.add_file(path, src)
            found = p.analyze()
        self.assertTrue(any(f.rule.id == "SAST-CMDI-001" for f in found))
        self.assertLessEqual(p.cg.summary_runs, 12, p.cg.summary_runs)


class NoRegexEngine(unittest.TestCase):
    """The regex taint engine is retired: a language without a parser-based engine is not analysed,
    and the scan says so. No input makes the pattern rules or the secret scan take quadratic time."""

    def scan_file(self, name, text, **kw):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write(text)
            return scan(d, ScanOptions(**kw))

    def test_unsupported_language_is_reported_as_not_analysed(self):
        r = self.scan_file("main.rs", 'fn main() { let password = "Zq81kfLw02mXv7Tb"; Command::new("sh").arg(q.cmd); }\n')
        self.assertEqual({f.rule.id for f in r.findings}, {"SAST-SECRET-001"})
        self.assertEqual([(e["kind"], "no engine for Rust" in e["error"]) for e in r.errors], [("skipped", True)])

    def test_pattern_engine_is_gone(self):
        from opensast.engine import parse_engines
        with self.assertRaises(ValueError):
            parse_engines(["go=pattern"])

    def test_long_runs_are_linear(self):
        import time
        for name in ("a.txt", "a.js", "a.java", "a.json"):
            t = time.monotonic()
            self.scan_file(name, "x = " + "a" * 60000 + "\n")
            self.assertLess(time.monotonic() - t, 10, name)      # minutes before 24 December 2026


if __name__ == "__main__":
    unittest.main()
