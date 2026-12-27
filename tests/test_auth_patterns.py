"""Authentication, session, CSRF, SAML and mass-assignment checks (analyzers/auth_patterns.py,
rules_auth.py) on probes: every ``expect:`` line under tests/probes/auth/vulnerable is reported on
that line in a default scan, and nothing else of the rules the probes test; the safe twins under
tests/probes/auth/safe have none of those rules. Coverage-tier checks and the coverage-tier
parameter sources are checked on small inline snippets."""
import os
import re
import shutil
import tempfile
import textwrap
import unittest

from opensast import rules
from opensast.analyzers import auth_patterns
from opensast.engine import ScanOptions, scan

PROBES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probes", "auth")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")


def expected(folder):
    want = set()
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                m = EXPECT.search(line)
                want |= {(name, n, r) for r in (m.group(1).replace(",", " ").split() if m else [])}
    return want


def found(folder, rule_ids, **opts):
    res = scan(folder, ScanOptions(scan_secrets=False, **opts))
    assert not [e for e in res.errors if e["kind"] == "error"], res.errors
    return {(os.path.basename(f.file), f.line, f.rule.id) for f in res.findings if f.rule.id in rule_ids}


class Probes(unittest.TestCase):
    def test_vulnerable_probes_are_reported(self):
        want = expected(os.path.join(PROBES, "vulnerable"))
        rule_ids = {r for _f, _l, r in want}
        got = found(os.path.join(PROBES, "vulnerable"), rule_ids)
        self.assertEqual(sorted(want - got), [], "missed")
        self.assertEqual(sorted(got - want), [], "reported beyond the expect: lines")

    def test_safe_probes_are_clean(self):
        rule_ids = {r for _f, _l, r in expected(os.path.join(PROBES, "vulnerable"))}
        self.assertEqual(sorted(found(os.path.join(PROBES, "safe"), rule_ids)), [])

    def test_new_rules_are_in_the_catalogue(self):
        for rid in ("SAST-SESS-002", "SAST-SESS-003", "SAST-SAML-001", "SAST-SAML-002", "SAST-SAML-003",
                    "SAST-SAML-004", "SAST-JWT-006", "SAST-AUTH-004"):
            r = rules.get(rid)
            self.assertTrue(r.checklist, rid)
            self.assertTrue(r.owasp2025, rid)


class CoverageTier(unittest.TestCase):
    def scan(self, files, profile):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for name, src in files.items():
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(src))
        res = scan(d, ScanOptions(scan_secrets=False, profile=profile))
        return {(f.rule.id, f.line, f.extra.get("tier", "default")) for f in res.findings}

    def test_heuristics_run_only_in_the_coverage_pass(self):
        files = {"views.py": """\
            def logout(request):
                resp = redirect("/")
                resp.delete_cookie("sessionid")
                return resp
            """}
        self.assertNotIn("SAST-SESS-003", {r for r, _l, _t in self.scan(files, "default")})
        self.assertIn(("SAST-SESS-003", 1, "coverage"), self.scan(files, "coverage"))

    def test_parameters_and_string_built_sql_in_the_coverage_pass(self):
        files = {"Dao.java": """\
            public class Dao {
                public void find(java.sql.Statement st, String name) throws Exception {
                    st.executeQuery("SELECT * FROM u WHERE n = '" + name + "'");
                }
            }
            """, "dao.py": """\
            def find(cur):
                name = lookup()
                q = "SELECT * FROM u WHERE n = '%s'" % name
                cur.execute(q)
            """}
        default = self.scan(files, "default")
        self.assertFalse({r for r, _l, _t in default} & {"SAST-SQLI-001", "SAST-SQLI-002"})
        cov = self.scan(files, "coverage")
        self.assertIn(("SAST-SQLI-001", 3, "coverage"), cov)       # Java: the parameter as a source
        files["Dao.php"] = "<?php\nfunction drop($db, $id) { $db->query('DELETE FROM items WHERE id = ' . $id); }\n"
        self.assertNotIn("SAST-SQLI-002", {r for r, _l, _t in self.scan(files, "default")})
        self.assertIn("SAST-SQLI-002", {r for r, l, _t in self.scan({"Dao.php": files["Dao.php"]}, "coverage")})
        self.assertIn(("SAST-SQLI-002", 4, "coverage"), cov)       # Python: SQL built from a non-constant value

    def test_constant_sql_is_not_string_built(self):
        files = {"dao.py": """\
            def count(cur):
                q = "SELECT COUNT(*) FROM u WHERE age > " + "3"
                cur.execute(q)
                cur.execute("SELECT * FROM t WHERE a = %s" % ())
            """}
        self.assertNotIn("SAST-SQLI-002", {r for r, _l, _t in self.scan(files, "coverage")})


class TriageChecklists(unittest.TestCase):
    """AI triage asks CWE-specific questions for the auth, session, CSRF and access-control rules."""
    WANT = {
        "SAST-AUTHZ-001": "cwe-352", "SAST-CSRF-001": "cwe-352", "SAST-CSRF-002": "cwe-352", "SAST-OAUTH-001": "cwe-352",
        "SAST-INTEG-004": "cwe-915", "SAST-JWT-001": "cwe-347", "SAST-SAML-001": "cwe-347",
        "SAST-AUTH-001": "cwe-287", "SAST-JWT-005": "cwe-287", "SAST-AUTH-004": "cwe-287",
        "SAST-JWT-004": "cwe-613", "SAST-SESS-003": "cwe-613", "SAST-SESS-002": "cwe-1275",
        "SAST-CONF-004": "cwe-614", "SAST-CONF-007": "cwe-1004", "SAST-ACL-003": "cwe-639",
        "SAST-ACL-001": "cwe-862", "SAST-ACL-002": "cwe-862", "SAST-ACL-004": "cwe-285", "SAST-AUTHZ-003": "cwe-284",
        "SAST-RATE-001": "cwe-307", "SAST-JWT-002": "cwe-321", "SAST-AUTH-002": "cwe-521", "SAST-SAML-002": "cwe-295",
        "SAST-SESS-001": "cwe-330", "SAST-WEB-001": "cwe-346", "SAST-RESET-001": "cwe-640",
        "SAST-AUTHZ-004": "cwe-863", "SAST-CRYPTO-013": "cwe-916", "SAST-AUTH-003": "cwe-384",
    }

    def test_rules_get_their_checklist(self):
        from opensast.triage import prompts
        got = {rid: prompts.checklist_for(rules.get(rid)) for rid in self.WANT}
        self.assertEqual(got, self.WANT)

    def test_checklists_are_well_formed(self):
        from opensast.triage import prompts
        for cid in set(self.WANT.values()):
            c = prompts.checklists()[cid]
            self.assertTrue(c["title"], cid)
            self.assertEqual(c["cwe"], int(cid[4:]), cid)
            ids = [q for q, _t in c["questions"]]
            self.assertGreaterEqual(len(ids), 2, cid)
            self.assertEqual(len(ids), len(set(ids)), cid)
            self.assertTrue(all(t.endswith("?") for _q, t in c["questions"]), cid)


class Units(unittest.TestCase):
    def test_long_sessions_scale(self):
        hits = auth_patterns.long_sessions("settings.py", "SESSION_COOKIE_AGE = 60 * 60 * 24 * 90\n")
        self.assertEqual([h.rule for h in hits], ["SAST-JWT-004"])
        self.assertEqual(auth_patterns.long_sessions("settings.py", "SESSION_COOKIE_AGE = 60 * 60 * 24 * 7\n"), [])


if __name__ == "__main__":
    unittest.main()
