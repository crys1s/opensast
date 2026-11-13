"""--profile coverage (docs/COVERAGE_PLAN.md, Phase 1): the default scan plus what a broader pass
finds, tagged tier=coverage at low confidence; the default profile is unchanged."""
import os
import tempfile
import unittest
from dataclasses import replace

from opensast import rules
from opensast.engine import ScanOptions, _triage, scan
from opensast.models import Confidence, Finding
from opensast.reporters import markdown
from opensast.reporters.common import split_tier

APP = '''import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/run")
def run():
    os.system("ls " + request.args["d"])
    os.system("backup " + os.getenv("BACKUP_DIR"))
    return "ok"
'''


class CoverageProfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        with open(os.path.join(cls.tmp, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(APP)
        cls.default = scan(cls.tmp, ScanOptions(scan_secrets=False))
        cls.coverage = scan(cls.tmp, ScanOptions(scan_secrets=False, profile="coverage"))

    def cmdi(self, result):
        return {f.line: f for f in result.findings if f.rule.id == "SAST-CMDI-001"}

    def test_default_profile_reports_only_the_request_flow(self):
        self.assertEqual(set(self.cmdi(self.default)), {7})
        self.assertFalse(any(f.extra.get("tier") for f in self.default.findings))

    def test_coverage_profile_adds_the_environment_flow_at_low_confidence(self):
        found = self.cmdi(self.coverage)
        self.assertEqual(set(found), {7, 8})
        self.assertNotIn("tier", found[7].extra)
        self.assertEqual(found[8].extra["tier"], "coverage")
        self.assertEqual(found[8].confidence, Confidence.LOW)

    def test_min_confidence_drops_the_coverage_tier(self):
        res = scan(self.tmp, ScanOptions(scan_secrets=False, profile="coverage", min_confidence=Confidence.MEDIUM))
        self.assertFalse(any(f.extra.get("tier") for f in res.findings))

    def test_coverage_tier_never_counts_for_fail_on(self):
        from opensast.triage import counts_for_fail_on
        found = self.cmdi(self.coverage)
        self.assertTrue(counts_for_fail_on(found[7]))
        self.assertFalse(counts_for_fail_on(found[8]))
        confirmed = replace(found[8], triage={"verdict": "true_positive"})
        self.assertFalse(counts_for_fail_on(confirmed))

    def test_coverage_tier_rules_need_the_profile(self):
        rule = replace(rules.get("SAST-CMDI-001"), tier="coverage")
        mk = lambda: [Finding(rule, "a.py", 1, 1, "m", "s", rule.severity, Confidence.MEDIUM)]
        self.assertEqual(_triage(mk(), {}, ScanOptions()), [])
        self.assertEqual(len(_triage(mk(), {}, ScanOptions(coverage_rules=True))), 1)

    def test_reports_list_unconfirmed_coverage_findings_separately(self):
        main, extra = split_tier(self.coverage.findings)
        self.assertEqual([f.line for f in extra if f.rule.id == "SAST-CMDI-001"], [8])
        md = markdown.render(self.coverage)
        head, tail = md.split("## Coverage tier", 1)
        title = rules.get("SAST-CMDI-001").name
        self.assertIn(f"{title} — line 7", head)
        self.assertNotIn(f"{title} — line 8", head)
        self.assertIn(f"{title} — line 8", tail)
        extra[0].triage = {"verdict": "true_positive"}
        self.assertEqual(split_tier(self.coverage.findings)[1], extra[1:])


EXPRESS = '''const express = require("express");
const session = require("express-session");
%s
const app = express();
app.use(session({ secret: process.env.S, resave: false, saveUninitialized: false }));
%s
app.post("/transfer", (req, res) => {
  db.transfer(req.session.user, req.body.to, req.body.amount);
  res.send("ok");
});
'''

SPRING = '''package x;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpSession;
@RestController
public class Transfer {
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.csrf().disable().formLogin().and().build();
  }
  @PostMapping("/transfer")
  public String transfer(HttpSession session, @RequestParam String to) { return to; }
}
'''


class RouteCsrf(unittest.TestCase):
    def csrf(self, files, profile="coverage"):
        tmp = tempfile.mkdtemp()
        for name, text in files.items():
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        res = scan(tmp, ScanOptions(scan_secrets=False, profile=profile))
        return [(f.file, f.line) for f in res.findings if f.rule.id == "SAST-CSRF-002"]

    def test_express_session_app_without_csrf_middleware(self):
        self.assertEqual(self.csrf({"app.js": EXPRESS % ("", "")}), [("app.js", 7)])

    def test_only_the_coverage_profile_reports_it(self):
        self.assertEqual(self.csrf({"app.js": EXPRESS % ("", "")}, profile="default"), [])

    def test_csrf_middleware_or_token_auth_is_quiet(self):
        guarded = EXPRESS % ('const { doubleCsrf } = require("csrf-csrf");', "app.use(doubleCsrfProtection);")
        self.assertEqual(self.csrf({"app.js": guarded}), [])
        tokens = EXPRESS.replace('const session = require("express-session");', "") \
            .replace("app.use(session({ secret: process.env.S, resave: false, saveUninitialized: false }));", "") \
            .replace("req.session.user", "req.user")
        self.assertEqual(self.csrf({"app.js": tokens % ("", "")}), [])

    def test_spring_security_with_csrf_disabled(self):
        found = self.csrf({"Transfer.java": SPRING})
        self.assertEqual(len(found), 1)
        self.assertEqual(self.csrf({"Transfer.java": SPRING.replace("csrf().disable().", "")}), [])


if __name__ == "__main__":
    unittest.main()
