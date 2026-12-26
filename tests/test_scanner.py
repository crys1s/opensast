"""End-to-end and unit tests. Run with:  python -m unittest discover -s tests -v"""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast.analyzers.lexer import LexConfig, prepare
from opensast.analyzers.secrets import is_credential_name
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.reporters import render_sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULN = os.path.join(ROOT, "samples", "vulnerable")
SAFE = os.path.join(ROOT, "samples", "safe")


def keys(result):
    return {(f.file, f.rule.id, f.line) for f in result.findings}


class VulnerableSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(VULN, ScanOptions(local_sources=True))
        cls.found = keys(cls.result)

    def assertFound(self, *expected):
        missing = [e for e in expected if e not in self.found]
        self.assertFalse(missing, f"expected findings not reported: {missing}")

    def test_python_taint(self):
        self.assertFound(
            ("python/app.py", "SAST-SQLI-001", 25),
            ("python/app.py", "SAST-CMDI-001", 41),
            ("python/app.py", "SAST-PATH-001", 47),     # route parameter source
            ("python/app.py", "SAST-CODE-001", 54),
            ("python/app.py", "SAST-DESER-001", 60),
            ("python/app.py", "SAST-DESER-001", 61),
            ("python/app.py", "SAST-SSRF-001", 68),
            ("python/app.py", "SAST-XSS-001", 74),
            ("python/app.py", "SAST-SSTI-001", 79),
            ("python/app.py", "SAST-REDIR-001", 84),
            ("python/cli_tool.py", "SAST-PATH-001", 13),  # sys.argv, local source
        )

    def test_python_interprocedural(self):
        # request.args -> query -> find_user(sql) in another module -> conn.execute(sql)
        self.assertFound(("python/db_helpers.py", "SAST-SQLI-001", 7))
        # request.args -> run_report(name) -> build_cmd(name) returns tainted -> os.system
        self.assertFound(("python/db_helpers.py", "SAST-CMDI-001", 17))
        f = next(f for f in self.result.findings if f.file == "python/db_helpers.py" and f.line == 7)
        files = [s.file for s in f.trace]
        self.assertEqual(files[0], "python/app.py")
        self.assertEqual(files[-1], "python/db_helpers.py")

    def test_python_patterns(self):
        self.assertFound(
            ("python/app.py", "SAST-SECRET-001", 16),
            ("python/app.py", "SAST-SECRET-002", 17),
            ("python/app.py", "SAST-CRYPTO-004", 68),
            ("python/app.py", "SAST-CRYPTO-003", 94),
            ("python/app.py", "SAST-CRYPTO-001", 95),
            ("python/app.py", "SAST-CONF-001", 99),
            ("python/cli_tool.py", "SAST-CRYPTO-002", 7),
            ("python/cli_tool.py", "SAST-TEMP-001", 11),
        )

    def test_pattern_finding_dropped_when_taint_explains_it(self):
        self.assertNotIn(("python/app.py", "SAST-SQLI-002", 25), self.found)
        self.assertNotIn(("python/app.py", "SAST-CMDI-002", 41), self.found)

    def test_javascript(self):
        self.assertFound(
            ("js/server.js", "SAST-SQLI-001", 15), ("js/server.js", "SAST-CMDI-001", 20),
            ("js/server.js", "SAST-PATH-001", 25), ("js/server.js", "SAST-XSS-001", 29),
            ("js/server.js", "SAST-SSRF-001", 34), ("js/server.js", "SAST-REDIR-001", 39),
            ("js/server.js", "SAST-CODE-001", 43), ("js/server.js", "SAST-CRYPTO-001", 53),
            ("js/server.js", "SAST-CRYPTO-003", 57), ("js/server.js", "SAST-CRYPTO-004", 61),
            ("js/server.js", "SAST-SECRET-002", 11), ("js/client.ts", "SAST-XSS-001", 4),
        )
        self.assertNotIn(("js/server.js", "SAST-SQLI-001", 48), self.found)  # parseInt + placeholder
        self.assertNotIn(("js/client.ts", "SAST-XSS-001", 6), self.found)   # textContent is safe

    def test_java(self):
        self.assertFound(
            ("java/UserController.java", "SAST-SQLI-001", 18),   # @RequestParam source
            ("java/UserController.java", "SAST-PATH-001", 31),
            ("java/UserController.java", "SAST-CMDI-001", 33),
            ("java/UserController.java", "SAST-XSS-001", 34),
            ("java/UserController.java", "SAST-REDIR-001", 35),
            ("java/UserController.java", "SAST-DESER-002", 39),
            ("java/UserController.java", "SAST-CRYPTO-001", 44),
            ("java/UserController.java", "SAST-CRYPTO-002", 45),
        )
        self.assertNotIn(("java/UserController.java", "SAST-SQLI-001", 26), self.found)

    def test_php(self):
        self.assertFound(
            ("php/index.php", "SAST-SQLI-001", 5), ("php/index.php", "SAST-CMDI-001", 8),
            ("php/index.php", "SAST-INCL-001", 11), ("php/index.php", "SAST-XSS-001", 13),
            ("php/index.php", "SAST-DESER-001", 16), ("php/index.php", "SAST-CODE-001", 23),
            ("php/index.php", "SAST-REDIR-001", 24),
        )
        self.assertNotIn(("php/index.php", "SAST-XSS-001", 14), self.found)  # htmlspecialchars

    def test_go(self):
        self.assertFound(
            ("go/main.go", "SAST-SQLI-001", 17), ("go/main.go", "SAST-CMDI-001", 29),
            ("go/main.go", "SAST-PATH-001", 31), ("go/main.go", "SAST-SSRF-001", 38),
            ("go/main.go", "SAST-CRYPTO-004", 45),
        )
        self.assertNotIn(("go/main.go", "SAST-SQLI-001", 24), self.found)  # bound parameter

    def test_ruby(self):
        self.assertFound(
            ("ruby/users_controller.rb", "SAST-SQLI-001", 5), ("ruby/users_controller.rb", "SAST-CMDI-001", 11),
            ("ruby/users_controller.rb", "SAST-DESER-001", 16), ("ruby/users_controller.rb", "SAST-PATH-001", 21),
        )
        self.assertNotIn(("ruby/users_controller.rb", "SAST-SQLI-001", 6), self.found)  # hash conditions

    def test_c(self):
        self.assertFound(
            ("c/input.c", "SAST-MEM-003", 8), ("c/input.c", "SAST-MEM-002", 10),
            ("c/input.c", "SAST-CMDI-001", 12),   # argv -> sprintf(cmd, ...) -> system(cmd)
        )
        self.assertNotIn(("c/input.c", "SAST-MEM-002", 13), self.found)  # literal format

    def test_csharp(self):
        self.assertFound(
            ("csharp/HomeController.cs", "SAST-SQLI-001", 11), ("csharp/HomeController.cs", "SAST-CMDI-001", 18),
            ("csharp/HomeController.cs", "SAST-DESER-002", 25),
        )

    def test_secrets_in_config(self):
        self.assertFound(
            ("config/.env", "SAST-SECRET-001", 1), ("config/.env", "SAST-SECRET-002", 2),
            ("config/settings.yml", "SAST-SECRET-002", 2), ("config/settings.yml", "SAST-SECRET-001", 4),
            ("config/deploy_key.pem", "SAST-SECRET-003", 1),
        )
        self.assertNotIn(("config/.env", "SAST-SECRET-001", 4), self.found)          # ${API_KEY}
        self.assertNotIn(("config/settings.yml", "SAST-SECRET-001", 6), self.found)  # placeholder

    def test_secrets_are_masked(self):
        report = render_sarif(self.result) + json.dumps([f.to_dict() for f in self.result.findings])
        for secret in ("AKIAIOSFODNN7EXAMPLE", "s3cr3t-Pa55w0rd-2024", "hunter2pass",
                       "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB", "Pr0d-DB-p@ss!"):
            self.assertNotIn(secret, report)


class FalsePositives(unittest.TestCase):
    def test_safe_samples_are_clean(self):
        result = scan(SAFE, ScanOptions(local_sources=True))
        self.assertEqual([], [(f.file, f.line, f.rule.id) for f in result.findings])
        # one blanket nosec; SafeDao's sast-ignore no longer suppresses anything, since the Java
        # engine knows Integer.parseInt() returns a number
        self.assertEqual(result.suppressed, 1)

    def test_local_sources_off_by_default(self):
        result = scan(os.path.join(VULN, "python", "cli_tool.py"))
        self.assertNotIn("SAST-PATH-001", {f.rule.id for f in result.findings})

    def test_credential_name_heuristic(self):
        for name in ("DB_PASSWORD", "dbPassword", "api-key", "GITHUB_TOKEN", "client_secret"):
            self.assertTrue(is_credential_name(name), name)
        for name in ("pwdmodule.o", "tokenizer", "getpass", "secretary"):
            self.assertFalse(is_credential_name(name), name)


class Reporting(unittest.TestCase):
    def test_sarif_matches_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        with open(os.path.join(ROOT, "tests", "data", "sarif-schema-2.1.0.json"), encoding="utf-8") as fh:
            schema = json.load(fh)
        doc = json.loads(render_sarif(scan(VULN)))
        jsonschema.Draft4Validator(schema).validate(doc)
        run = doc["runs"][0]
        self.assertTrue(any("codeFlows" in r for r in run["results"]))
        rule = run["tool"]["driver"]["rules"][0]
        self.assertIn("security-severity", rule["properties"])
        self.assertTrue(any(t.startswith("external/cwe/cwe-") for t in rule["properties"]["tags"]))

    def test_cli_exit_codes_and_baseline(self):
        tmp = tempfile.mkdtemp()
        try:
            target = os.path.join(tmp, "src")
            shutil.copytree(os.path.join(VULN, "python"), target)
            base = os.path.join(tmp, "baseline.json")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", target, "-f", "json", "--fail-on", "medium"]), 1)
                self.assertEqual(main(["scan", target, "--fail-on", "never"]), 0)
                self.assertEqual(main(["scan", target, "--write-baseline", base]), 0)
                # with every current finding baselined, the build passes...
                self.assertEqual(main(["scan", target, "--baseline", base, "--fail-on", "medium"]), 0)
            # ...until a new vulnerability is introduced
            with open(os.path.join(target, "new.py"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write("from flask import request\nimport os\n\ndef f():\n    os.system(request.args['c'])\n")
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", target, "--baseline", base, "-f", "json", "--fail-on", "medium"]), 1)
            new = json.loads(buf.getvalue())["findings"]
            self.assertEqual({f["file"] for f in new}, {"new.py"})
        finally:
            shutil.rmtree(tmp)


class Lexer(unittest.TestCase):
    def test_masking_preserves_offsets(self):
        src = 'let a = "eval(x)"; // req.query\nlet b = `hi ${req.query.x}`; /* exec( */'
        code, masked = prepare(src, LexConfig(("//",), True, "\"'`", __import__("re").compile(r"\$\{[^}]*\}")))
        self.assertEqual(len(src), len(code))
        self.assertEqual(len(src), len(masked))
        self.assertIn('"eval(x)"', code)
        self.assertNotIn("eval", masked)
        self.assertNotIn("req.query\n", code)          # comment removed
        self.assertIn("${req.query.x}", masked)        # interpolation kept
        self.assertNotIn("exec", masked)


if __name__ == "__main__":
    unittest.main()
