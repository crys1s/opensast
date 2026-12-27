"""Checks the project wrote itself (opensast/analyzers/checks.py): a helper that answers yes or no, a helper that throws,
a fixed list, path.relative(), a hand-written HTML escape. Each vulnerable twin has a check that only looks like one."""
import unittest

from opensast.analyzers.checks import ALL_SAFE, NAME_ONLY, regex_proves
from tests.test_callbacks import _Twins


class ProjectChecks(_Twins, unittest.TestCase):
    folder = "checks"


class Values(_Twins, unittest.TestCase):
    """Values nobody outside chose: a temporary file's name, a record looked up by id, quoted or constant SQL parts, a JSON
    reply, a signed URL, text a script only prints."""
    folder = "values"

    def test_safe_twins_are_quiet(self):
        rules = {f.rule.id for f in self.vuln.findings}
        noisy = sorted(f"{f.file}:{f.line} {f.rule.id}" for f in self.safe.findings if f.rule.id in rules)
        self.assertEqual(noisy, [])


class Round4(_Twins, unittest.TestCase):
    """What the fourth set of unseen projects taught: the path of a stored upload, a name cleaned with a pattern, the match of an
    anchored pattern, SQLAlchemy's query objects, injected parameters, a fixed catalogue."""
    folder = "round4"

    def test_safe_twins_are_quiet(self):
        rules = {f.rule.id for f in self.vuln.findings}
        noisy = sorted(f"{f.file}:{f.line} {f.rule.id}" for f in self.safe.findings if f.rule.id in rules)
        self.assertEqual(noisy, [])


class Round5(_Twins, unittest.TestCase):
    """A dependency behind a name (CurrentUser = Annotated[...]), a statement that goes through a helper, the place of an uploaded
    file, res.attachment()."""
    folder = "round5"

    def test_one_part_of_the_url_is_rated_medium(self):
        def impact(scan): return [f.potential.name for f in scan.findings if f.file == "segment.py" and f.rule.id == "SAST-PATH-001"]
        self.assertEqual((["MEDIUM"], ["HIGH"]), (impact(self.safe), impact(self.vuln)))

    def test_safe_twins_are_quiet(self):
        rules = {f.rule.id for f in self.vuln.findings}
        noisy = sorted(f"{f.file}:{f.line} {f.rule.id}" for f in self.safe.findings if f.rule.id in rules and f.file != "segment.py")
        self.assertEqual(noisy, [])


class Round6(_Twins, unittest.TestCase):
    """A record or list item picked by an id, replies that are not pages, helpers that answer themselves, a request body as a
    stream."""
    folder = "round6"


class WanderingFlows(unittest.TestCase):
    """A flow that comes back out of several functions is doubtful; a chain of calls downwards is not."""

    def settled(self, *messages):
        from opensast import engine, rules
        from opensast.models import Finding, TraceStep
        rule = rules.get("SAST-PATH-001")
        f = Finding(rule, "a.py", 1, 1, "x", "x", rule.severity, engine.Confidence.HIGH,
                    trace=[TraceStep("a.py", 1, 1, m) for m in messages])
        engine._doubt_wandering_flows(f)
        return f.confidence.name, f.extra.get("tier")

    def test_returns_count_and_calls_do_not(self):
        there, back = "passed as 'x' to f()", "returned from f()"
        self.assertEqual(("HIGH", None), self.settled(*[there] * 6, back))
        self.assertEqual(("HIGH", None), self.settled(back, there))
        self.assertEqual(("LOW", None), self.settled(*[there, back] * 3))
        self.assertEqual(("LOW", "coverage"), self.settled(there, back, back, back, back))


class ToolServers(_Twins, unittest.TestCase):
    """Arguments of an MCP tool call: commands, code and queries built from them count, reading the file they name does not."""
    folder = "mcp"


class Components(_Twins, unittest.TestCase):
    """Vue, Svelte and JSP files; a finding in the markup is on the markup's own line."""
    folder = "components"


class RunsThings(unittest.TestCase):
    """``executor.execute(request)`` sends an HTTP request when the project has no database library."""
    CODE = ("from mcp.server.fastmcp import FastMCP\n%s\nmcp = FastMCP('x')\n\n\n@mcp.tool()\ndef find(sql: str):\n"
            "    %s.execute('SELECT ' + sql)\n")

    def rules_in(self, extra, receiver):
        import os
        import tempfile
        from opensast.engine import ScanOptions, scan
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "server.py"), "w", encoding="utf-8") as fh:
                fh.write(self.CODE % (extra, receiver))
            return {f.rule.id for f in scan(d, ScanOptions(scan_secrets=False)).findings}

    def test_executor_without_a_database(self):
        self.assertNotIn("SAST-SQLI-001", self.rules_in("import httpx", "executor"))

    def test_a_database_in_the_project_or_a_cursor_still_counts(self):
        self.assertIn("SAST-SQLI-001", self.rules_in("import psycopg", "executor"))
        self.assertIn("SAST-SQLI-001", self.rules_in("import httpx", "cursor"))


class LargeTables(unittest.TestCase):
    """A generated table of 20,000 numbers was tracked element by element, which took longer than five minutes."""

    def test_scan_ends(self):
        import os
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "table.js"), "w", encoding="utf-8") as fh:
                rows = ",\n".join(",".join(str(i * j % 251) for i in range(100)) for j in range(200))
                fh.write("function f(x) {\nvar t = [" + rows + "];\n" + "if (x) { t[x] = 1; }\n" * 60 + "return t; }\n"
                         "document.body.innerHTML = location.hash;\n")
            code = ("import sys; from opensast.engine import scan, ScanOptions; r = scan(sys.argv[1], ScanOptions());"
                    " sys.exit(not any(f.rule.id == 'SAST-XSS-001' for f in r.findings))")
            subprocess.run([sys.executable, "-c", code, d], check=True, timeout=40)


class ItsOwnParent(unittest.TestCase):
    """A class whose parent's name leads back to itself used to be followed forever (a 14,000-file Rails app)."""

    def test_scan_ends(self):
        import os
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "user.rb"), "w", encoding="utf-8") as fh:
                fh.write("module Api\n  class User < User\n    LIMIT = 5\n    def run(x)\n      self.class.limit\n      User.size\n"
                         "      @@seen = x\n      User.other\n    end\n  end\nend\n")
            code = "import sys; from opensast.engine import scan, ScanOptions; scan(sys.argv[1], ScanOptions())"
            subprocess.run([sys.executable, "-c", code, d], check=True, timeout=60)


class RegexProves(unittest.TestCase):
    def test_whole_value(self):
        self.assertEqual(regex_proves(r"^[a-z0-9_]+$"), ALL_SAFE)
        self.assertEqual(regex_proves(r"^(sh|py|txt)$"), ALL_SAFE)
        self.assertEqual(regex_proves(r"[a-z0-9_]+", whole=True), ALL_SAFE)
        self.assertEqual(regex_proves(r"^[A-Za-z0-9][A-Za-z0-9._-]*$"), NAME_ONLY)

    def test_proves_nothing(self):
        for p in (r"[a-z]+", r"^[a-z]+", r"[a-z]+$", r"^a|b$", r"^.*$", r"^[^a]+$", r"^[a-z]+\$", r"^(", r"^[.a-z]+$"):
            self.assertEqual(regex_proves(p), frozenset(), p)


if __name__ == "__main__":
    unittest.main()
