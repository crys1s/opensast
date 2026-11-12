"""Tests for v0.3: CWE/OWASP mapping and coverage, new languages, dependency and config checks."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from opensast import coverage, rules
from opensast.analyzers import config_analyzer, deps
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.reporters import render_sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CWE_SAMPLES = os.path.join(ROOT, "samples", "cwe")
VULN_CONFIG = os.path.join(ROOT, "samples", "vulnerable", "config")

# coverage column -> sample directory under samples/cwe
COLUMNS = {
    "python": "python", "c/c++": "c", "java": "java", "csharp": "csharp", "aspx": "aspx", "vb.net": "vb",
    "javascript": "javascript", "typescript": "typescript", "go": "go", "php": "php", "ruby": "ruby", "rust": "rust",
}


def run_cli(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(list(argv))
    return code, buf.getvalue()


class MendCoverage(unittest.TestCase):
    """Every CWE the Mend list requires for a language is actually reported on that language's sample."""

    def test_every_required_cwe_is_detected(self):
        for column, directory in COLUMNS.items():
            with self.subTest(language=column):
                result = scan(os.path.join(CWE_SAMPLES, directory), ScanOptions())
                found = {c for f in result.findings for c in f.rule.all_cwes}
                missing = coverage.required(column) - found
                self.assertFalse(missing, f"{column}: required CWEs not detected: {sorted(missing)}")
                self.assertEqual(result.errors, [])

    def test_static_report_matches(self):
        rep = coverage.report()
        for column in COLUMNS:
            self.assertIn(column, rep["columns"])
            self.assertEqual(rep["columns"][column]["missing"], [], column)

    def test_markdown_renders(self):
        md = coverage.render_markdown()
        self.assertIn("| CWE", md)
        self.assertIn("rust", md.lower())


class OwaspMapping(unittest.TestCase):
    def test_every_rule_has_cwe_and_known_owasp(self):
        for r in rules._RULES:
            self.assertTrue(r.cwe_id.startswith("CWE-"), r.id)
            code = rules.owasp_code(r)
            if code:
                self.assertRegex(code, r"^A(0[1-9]|10)$", r.id)

    def test_all_ten_categories_have_rules(self):
        codes = {rules.owasp_code(r) for r in rules._RULES}
        for i in range(1, 11):
            self.assertIn(f"A{i:02d}", codes)

    def test_by_cwe_index(self):
        self.assertIn("SAST-SQLI-001", [r.id for r in rules.by_cwe()[89]])
        self.assertIn(242, rules.get("SAST-CODE-001").all_cwes)


class CliFilters(unittest.TestCase):
    def test_owasp_command(self):
        code, out = run_cli("owasp", "-f", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data), 10)

    def test_cwe_command(self):
        code, out = run_cli("cwe", "--language", "rust")
        self.assertEqual(code, 0)
        self.assertIn("CWE-89", out)
        code, out = run_cli("cwe", "-f", "json")
        self.assertIn("columns", json.loads(out))

    def test_rules_filters(self):
        _, out = run_cli("rules", "--cwe", "89")
        self.assertIn("SAST-SQLI-001", out)
        self.assertNotIn("SAST-XSS-001", out)
        _, out = run_cli("rules", "--owasp", "A08")
        self.assertIn("SAST-INTEG-001", out)
        self.assertNotIn("SAST-SQLI-001", out)

    def test_scan_filters(self):
        target = os.path.join(CWE_SAMPLES, "go")
        _, out = run_cli("scan", target, "-f", "json", "--cwe", "89", "--fail-on", "never")
        ids = {f["rule_id"] for f in json.loads(out)["findings"]}
        self.assertEqual(ids, {"SAST-SQLI-001"})
        _, out = run_cli("scan", target, "-f", "json", "--owasp", "A02", "--fail-on", "never")
        found = json.loads(out)["findings"]
        self.assertTrue(found)
        self.assertTrue(all(f["owasp"].startswith("A02") for f in found))

    def test_text_shows_owasp(self):
        _, out = run_cli("scan", os.path.join(CWE_SAMPLES, "rust"), "--fail-on", "never")
        self.assertIn("OWASP A03", out)
        self.assertIn("OWASP Top 10:", out)


class Sarif(unittest.TestCase):
    def test_owasp_and_cwe_tags(self):
        result = scan(os.path.join(CWE_SAMPLES, "php"), ScanOptions())
        doc = json.loads(render_sarif(result))
        tags = {t for r in doc["runs"][0]["tool"]["driver"]["rules"] for t in r["properties"]["tags"]}
        self.assertIn("external/cwe/cwe-89", tags)
        self.assertIn("external/owasp/owasp-a03", tags)


class ConfigChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(VULN_CONFIG, ScanOptions())
        cls.found = {(f.file, f.rule.id, f.line) for f in cls.result.findings}

    def test_dockerfile(self):
        for e in [("Dockerfile", "SAST-INTEG-001", 2), ("Dockerfile", "SAST-INTEG-001", 3),
                  ("Dockerfile", "SAST-AUTHZ-002", 4), ("Dockerfile", "SAST-PRIV-001", 5), ("Dockerfile", "SAST-DEP-002", 1)]:
            self.assertIn(e, self.found)
        # an explicit USER root is reported once, not also as "no USER instruction"
        self.assertNotIn(("Dockerfile", "SAST-PRIV-001", 1), self.found)

    def test_workflow(self):
        wf = ".github/workflows/ci.yml"
        for e in [(wf, "SAST-PRIV-001", 3), (wf, "SAST-INTEG-003", 10), (wf, "SAST-INTEG-003", 11), (wf, "SAST-CMDI-001", 12)]:
            self.assertIn(e, self.found)

    def test_html(self):
        self.assertIn(("index.html", "SAST-INTEG-002", 3), self.found)
        self.assertIn(("index.html", "SAST-WEB-002", 5), self.found)

    def test_safe_dockerfile(self):
        text = "FROM python:3.12-slim@sha256:" + "a" * 64 + "\nRUN pip install -r requirements.txt\nUSER app\n"
        self.assertEqual(config_analyzer.analyze("Dockerfile", text), [])

    def test_kind_and_backup(self):
        self.assertEqual(config_analyzer.kind_of("x/.github/workflows/a.yml"), "workflow")
        self.assertEqual(config_analyzer.kind_of("Dockerfile.prod"), "dockerfile")
        self.assertTrue(config_analyzer.is_backup_file("app/config.php.bak"))
        self.assertFalse(config_analyzer.is_backup_file("app/config.php"))

    def test_backup_file_reported(self):
        result = scan(os.path.join(CWE_SAMPLES, "php"), ScanOptions())
        self.assertIn(("config.php.bak", "SAST-CONF-006"), {(f.file, f.rule.id) for f in result.findings})


class Dependencies(unittest.TestCase):
    def test_version_compare(self):
        self.assertTrue(deps.version_lt("2.14.1", "2.17.1"))
        self.assertFalse(deps.version_lt("2.17.1", "2.17.1"))
        self.assertTrue(deps.version_lt("1.9", "1.10"))
        self.assertTrue(deps.version_lt("2.0-beta9", "2.0"))

    def test_requirements(self):
        found = {(f.rule.id, f.line) for f in deps.analyze("requirements.txt", "pyyaml==5.3\nrequests\n")}
        self.assertEqual(found, {("SAST-DEP-001", 1), ("SAST-DEP-002", 2)})

    def test_parsers(self):
        cases = {
            "package.json": '{"dependencies": {"lodash": "4.17.15"}}',
            "go.mod": "module x\n\nrequire github.com/gin-gonic/gin v1.6.0\n",
            "Gemfile.lock": "GEM\n  specs:\n    rails (5.2.0)\n",
            "Cargo.lock": '[[package]]\nname = "serde"\nversion = "1.0.0"\n',
            "pom.xml": "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
                       "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
        }
        for name, text in cases.items():
            with self.subTest(manifest=name):
                self.assertTrue(deps.is_manifest(name))
                self.assertTrue(deps.parse(name, text), name)
        log4j = deps.analyze("pom.xml", cases["pom.xml"])
        self.assertIn("SAST-DEP-001", {f.rule.id for f in log4j})

    def test_osv_is_opt_in_and_mockable(self):
        calls = []

        def fake(url, body):
            calls.append(json.loads(body))
            return json.dumps({"results": [{"vulns": [{"id": "GHSA-test-0000"}]}]}).encode()

        old = deps.transport
        deps.transport = fake
        try:
            self.assertFalse(any("GHSA-test" in f.message for f in deps.analyze("requirements.txt", "flask==2.3.3\n")))
            self.assertEqual(calls, [])
            out = deps.analyze("requirements.txt", "flask==2.3.3\n", use_osv=True)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["queries"][0]["package"], {"ecosystem": "PyPI", "name": "flask"})
            self.assertTrue(any("GHSA-test-0000" in f.message for f in out))
        finally:
            deps.transport = old


class NewLanguages(unittest.TestCase):
    def scan_snippet(self, name, text):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            return {(f.rule.id, f.line) for f in scan(d, ScanOptions()).findings}
        finally:
            shutil.rmtree(d)

    def test_rust_safe_code_is_quiet(self):
        found = self.scan_snippet("ok.rs", 'async fn h(q: web::Query<P>) -> HttpResponse {\n'
                                  '    let rows = sqlx::query("SELECT * FROM t WHERE id = $1").bind(&q.id).fetch_all(&pool).await;\n'
                                  '    HttpResponse::Ok().finish()\n}\n')
        self.assertEqual(found, set())

    def test_aspx_inline_code(self):
        found = self.scan_snippet("p.aspx", '<%@ Page Language="C#" %>\n<script runat="server">\n'
                                  'void Page_Load() {\n  Response.Write(Request.QueryString["q"]);\n}\n</script>\n')
        self.assertIn(("SAST-XSS-001", 4), found)

    def test_vb_case_insensitive(self):
        found = self.scan_snippet("a.vb", 'Sub Run()\n    Dim h = Request.QueryString("h")\n'
                                  '    PROCESS.START("cmd.exe", "/c ping " & h)\nEnd Sub\n')
        self.assertIn("SAST-CMDI-001", {r for r, _ in found})

    def test_index_argument_offset(self):
        # an argument picked by position must be evaluated at its own offset, and commas inside
        # string literals must not split arguments
        found = self.scan_snippet("a.js", 'app.get("/", (req, res) => {\n'
                                  '  client.search("dc=a,dc=b", { filter: `(cn=${req.query.cn})` });\n});\n')
        self.assertIn(("SAST-LDAP-001", 2), found)


if __name__ == "__main__":
    unittest.main()
