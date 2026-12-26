"""Findings that were wrong on real projects (docs/PRECISION.md), each with a vulnerable twin.

``tests/probes/patterns/vulnerable``: every ``expect: RULE`` is reported on its line at MEDIUM or higher.
``tests/probes/patterns/safe``: nothing is reported at MEDIUM or higher."""
import os
import re
import shutil
import tempfile
import unittest

from opensast.engine import ScanOptions, scan
from opensast.models import Severity

HERE = os.path.join(os.path.dirname(__file__), "probes", "patterns")
EXPECT = re.compile(r"expect(-next)?:\s*(SAST-[A-Z]+-\d+)")


def expected(folder):
    out = set()
    for base, _dirs, names in os.walk(folder):
        for name in names:
            path = os.path.join(base, name)
            with open(path, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    for m in EXPECT.finditer(line):
                        out.add((os.path.relpath(path, folder).replace(os.sep, "/"), n + bool(m.group(1)), m.group(2)))
    return out


def scan_files(files):
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            path = os.path.join(d, *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        return scan(d, ScanOptions()).findings


class PatternNoise(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vulnerable = scan(os.path.join(HERE, "vulnerable"), ScanOptions()).findings
        cls.safe = scan(os.path.join(HERE, "safe"), ScanOptions()).findings

    def found(self, findings, name, rule):
        return sorted((f.line, f.potential.name) for f in findings if f.rule.id == rule and f.file.endswith(name))

    def test_vulnerable_twins_are_reported(self):
        got = {(f.file, f.line, f.rule.id) for f in self.vulnerable if f.severity >= Severity.MEDIUM}
        missing = sorted(expected(os.path.join(HERE, "vulnerable")) - got)
        self.assertFalse(missing, "\n".join(map(str, missing)))

    def test_safe_twins_are_quiet(self):
        noisy = [f"{f.file}:{f.line} {f.rule.id} {f.potential.name} {f.message}" for f in self.safe
                 if f.severity >= Severity.MEDIUM]
        self.assertFalse(noisy, "\n".join(noisy))

    def test_line_endings_do_not_matter(self):
        """Git checks text out with CRLF on Windows, so a file must give the same findings either way."""
        found = []
        for end in (b"\n", b"\r\n"):
            with tempfile.TemporaryDirectory() as d:
                copy = os.path.join(d, "patterns")
                shutil.copytree(HERE, copy)
                for folder, _, names in os.walk(copy):
                    for name in names:
                        path = os.path.join(folder, name)
                        with open(path, "rb") as fh:
                            data = fh.read()
                        with open(path, "wb") as fh:
                            fh.write(data.replace(b"\r\n", b"\n").replace(b"\n", end))
                found.append(sorted((f.file, f.line, f.rule.id, f.potential.name) for f in scan(copy, ScanOptions()).findings))
        self.assertTrue(found[0])
        self.assertEqual(found[0], found[1])

    def test_c_copies(self):
        """Program input stays HIGH, an unknown source is MEDIUM, constants and numbers are quiet."""
        self.assertEqual(self.found(self.vulnerable, "copy.c", "SAST-MEM-001"),
                         [(6, "HIGH"), (7, "HIGH"), (8, "MEDIUM"), (9, "MEDIUM"), (10, "MEDIUM")])
        self.assertEqual(self.found(self.safe, "copy.c", "SAST-MEM-001"), [])

    def test_own_unserialize_method(self):
        self.assertEqual([n for n, _ in self.found(self.vulnerable, "unserialize.php", "SAST-DESER-002")], [3])
        self.assertEqual(self.found(self.safe, "unserialize.php", "SAST-DESER-002"), [])

    def test_the_lock_file_decides(self):
        """express is locked to the vulnerable version, lodash to the fixed one."""
        hits = {f.extra["package"] for f in self.vulnerable
                if f.rule.id == "SAST-DEP-001" and f.file.endswith("package.json")}
        self.assertEqual(hits, {"express"})
        self.assertEqual({f.potential.name for f in self.vulnerable if f.rule.id == "SAST-DEP-001" and
                          f.file.endswith("package.json")}, {"HIGH"})
        self.assertFalse([f for f in self.safe if f.rule.id == "SAST-DEP-002"])   # nor "pin this": a lock file does

    def test_a_lock_file_outside_the_scan_is_not_read(self):
        """Scanning ``app`` must not look at ``package-lock.json`` one level up, nor in ``app2``."""
        from opensast.analyzers.deps import _locked
        with tempfile.TemporaryDirectory() as d:
            for name in ("app", "app2"):
                os.makedirs(os.path.join(d, name, "web"))
            for folder in (d, os.path.join(d, "app2")):
                with open(os.path.join(folder, "yarn.lock"), "w", encoding="utf-8") as fh:
                    fh.write('lodash@^4.17.11:\n  version "4.17.21"\n')
            app = os.path.join(d, "app")
            self.assertEqual(_locked(os.path.join(app, "web"), app, "npm", {}), {})
            self.assertEqual(_locked(os.path.join(d, "app2"), app, "npm", {}), {})
            self.assertEqual(_locked(os.path.join(app, "web"), d, "npm", {}), {"lodash": ["4.17.21"]})

    def test_development_dependencies_are_medium(self):
        lock = ('{"packages": {"node_modules/semver": {"version": "6.3.0"%s},\n "node_modules/ejs": {"version": "3.1.0", '
                '"dev": true}}}')
        for dev, want in ((', "dev": true', "MEDIUM"), ("", "HIGH")):
            got = {f.extra["package"]: f.potential.name for f in scan_files({"package-lock.json": lock % dev})
                   if f.rule.id == "SAST-DEP-001"}
            self.assertEqual(got, {"semver": want, "ejs": "CRITICAL"})

    def test_a_private_key_needs_a_body(self):
        head, tail = "-----BEGIN PRIVATE " + "KEY-----", "-----END PRIVATE " + "KEY-----"
        body = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCwvYB9KRmfkaiV"
        files = {"a.py": f'KEY = """{head}\n{body}\n{tail}"""\n', "b.py": f'KEY = "{head}\\n{body}\\n{tail}"\n',
                 "c.py": f'assert text.startswith("{head}")\n', "d.html": f'<textarea placeholder="{head}"></textarea>\n',
                 "tests/test_e.py": f'KEY = """{head}\n{body}\n{tail}"""\n'}
        got = {(f.file, f.potential.name) for f in scan_files(files) if f.rule.id == "SAST-SECRET-003"}
        self.assertEqual({name for name, _ in got}, {"a.py", "b.py", "tests/test_e.py"})
        self.assertEqual(len({severity for _, severity in got}), 1, got)      # a key in a test is still a key

    def test_test_code_is_low(self):
        """The same weakness is LOW in a test and unchanged in a file that only sounds like one."""
        code = "import subprocess\nfrom flask import request\ndef f():\n    subprocess.run(request.args['c'], shell=True)\n"
        got = {f.file: f.potential.name for f in scan_files({"tests/helper.py": code, "app/test_app.py": code,
                                                             "app/latest.py": code, "contests/run.py": code})
               if f.rule.id == "SAST-CMDI-001"}
        self.assertEqual({k: v == "LOW" for k, v in got.items()},
                         {"tests/helper.py": True, "app/test_app.py": True, "app/latest.py": False,
                          "contests/run.py": False})

    def test_long_conditions_stay_fast(self):
        """Every half of ``a || b || c ...`` is looked at once; twice would double the time with each further half."""
        import time
        js = "function f(x) { if (" + " || ".join(f'x === "v{i}"' for i in range(60)) + ") return 1; return 0; }\n"
        cs = "class A { int F(string x) { if (" + " || ".join(f'x == "v{i}"' for i in range(60)) + ") return 1; return 0; } }\n"
        start = time.time()
        scan_files({"a.js": js, "A.cs": cs})
        self.assertLess(time.time() - start, 20)

    def test_example_code_is_medium(self):
        code = "import subprocess\nfrom flask import request\ndef f():\n    subprocess.run(request.args['c'], shell=True)\n"
        got = {f.file: f.potential.name for f in scan_files({"examples/run.py": code, "app/run.py": code})
               if f.rule.id == "SAST-CMDI-001"}
        self.assertEqual(got, {"examples/run.py": "MEDIUM", "app/run.py": "CRITICAL"})

    def test_optional_tls_is_medium(self):
        go = ('package a\nimport "crypto/tls"\nfunc f(c Config) *tls.Config {\n%s\treturn &tls.Config{'
              'InsecureSkipVerify: true}\n%s}\n')
        got = {f.file: f.potential.name for f in scan_files({
            "a.go": go % ("\tif c.SkipTLSVerify {\n", "\t}\n\treturn nil\n"), "b.go": go % ("", "")})
               if f.rule.id == "SAST-CRYPTO-004"}
        self.assertEqual(got, {"a.go": "MEDIUM", "b.go": "HIGH"})


if __name__ == "__main__":
    unittest.main()
