"""Functions passed as arguments (docs/NEXT_RUN.md, cross-function plan phase 4), the Ruby and
Kotlin tree-sitter engines (phase 5), and the Python engine's worklist inside recursive groups.

Every `expect:` comment in a probe's vulnerable folder must be reported on its line, and the
safe twins must have no injection finding."""
import os
import re
import tempfile
import unittest

from opensast import rules
from opensast.engine import TREE_SITTER_LANGS, ScanOptions, scan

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


@unittest.skipUnless("ruby" in TREE_SITTER_LANGS, "tree-sitter-ruby is not installed")
class Ruby(_Twins, unittest.TestCase):
    folder = "ruby"

    def test_flow_into_a_model_class_method(self):
        f = next(f for f in self.vuln.findings if os.path.basename(f.file) == "report.rb")
        self.assertEqual(os.path.basename(f.trace[0].file), "users_controller.rb")

    def test_pattern_engine_still_selectable(self):
        r = scan(os.path.join(PROBES, "ruby", "vulnerable"), ScanOptions(scan_secrets=False, engines={"ruby": "pattern"}))
        self.assertFalse(any(os.path.basename(f.file) == "report.rb" and f.rule.id == "SAST-SQLI-001" for f in r.findings),
                         "the regex engine follows nothing across files")


@unittest.skipUnless("kotlin" in TREE_SITTER_LANGS, "tree-sitter-kotlin is not installed")
class Kotlin(_Twins, unittest.TestCase):
    folder = "kotlin"

    def test_property_is_the_java_getter(self):
        f = next(f for f in self.vuln.findings if f.line == 30)
        self.assertIn("getQueryString", f.message + " ".join(s.message for s in f.trace))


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


if __name__ == "__main__":
    unittest.main()
