"""Triage validation rules added for the AI agent blueprint (docs/AI_AGENT_PROGRESS.md), offline:

* evidence must sit at the file and line it is cited at (``misplaced_evidence``);
* a true or false positive must answer its checklist's critical questions (``critical_unknown``);
* after escalation both assessments are kept, and a weak reversal goes to a human
  (``model_disagreement``);
* a budget stop is ``status: not_investigated``, never presented as reviewed;
* coverage-tier findings keep a share of the triage slots;
* a scripted strong model is told the first-pass verdict and asked to challenge it.
Nothing here reaches a network: the model is the scripted transport from test_triage.
"""
import unittest

from opensast import triage
from opensast.engine import ScanOptions, scan
from opensast.models import Confidence, Finding, Severity
from opensast import rules
from opensast.triage import prompts, verdict
from opensast.triage.prefilter import prefilter as select_groups

from test_triage import FLASK_APP, Base, bundle_of, first_text, opts, sink_quote, verdict_tool


def parsed(v="true_positive", conf=0.95, quote="os.system(cmd)", line=10, file="app.py", checklist=None):
    return {"verdict": v, "confidence": conf, "evidence": [{"file": file, "line": line, "quote": quote}],
            "checklist": checklist or {}, "reason": "r"}


LINES = ["import os", "", "", "", "", "", "", "def run():", "    cmd = request.args.get('cmd')", "    os.system(cmd)"]


class Located(unittest.TestCase):
    def test_quote_at_its_line_or_within_tolerance(self):
        self.assertTrue(verdict.located("os.system(cmd)", LINES, 10))
        self.assertTrue(verdict.located("os.system(cmd)", LINES, 8))           # 2 lines off: tolerated
        self.assertFalse(verdict.located("os.system(cmd)", LINES, 3))          # 7 lines off: not this line
        self.assertFalse(verdict.located("os.system(cmd)", None, 10))          # file outside the repository
        self.assertTrue(verdict.located("10  os.system(cmd)", LINES, 10))      # tool line numbers are ignored

    def test_misplaced_quote_is_downgraded(self):
        corpus = verdict.Corpus("\n".join(LINES))
        v = verdict.check(parsed(line=2), corpus, 0.7, lines_of=lambda p: LINES)
        self.assertEqual((v["verdict"], v["downgrade"]), ("needs_human", "misplaced_evidence"))
        ok = verdict.check(parsed(line=10), corpus, 0.7, lines_of=lambda p: LINES)
        self.assertEqual(ok["verdict"], "true_positive")


class Critical(unittest.TestCase):
    def test_marked_questions_load(self):
        self.assertEqual(prompts.critical_for("cwe-89"), ["parameterised"])
        self.assertIn("(critical)", prompts.render_checklists())
        self.assertNotEqual(prompts.checklist_version("cwe-89"), prompts.checklist_version("cwe-78"))

    def test_unknown_critical_answer_is_not_an_unqualified_verdict(self):
        corpus = verdict.Corpus("os.system(cmd)")
        for checklist in ({}, {"shell": "unknown"}):
            v = verdict.check(parsed(checklist=checklist), corpus, 0.7, critical=["shell"])
            self.assertEqual(v["downgrade"], "critical_unknown", checklist)
        v = verdict.check(parsed(checklist={"shell": "yes"}), corpus, 0.7, critical=["shell"])
        self.assertEqual(v["verdict"], "true_positive")
        # needs_human may leave a critical question unknown: that is what it is for
        v = verdict.check(parsed(v="needs_human", checklist={}), corpus, 0.7, critical=["shell"])
        self.assertNotIn("downgrade", v)


class Reconcile(unittest.TestCase):
    def test_weak_reversal_goes_to_a_human_and_keeps_both(self):
        v = verdict.reconcile(parsed("true_positive", 0.9), parsed("false_positive", 0.75))
        self.assertEqual((v["verdict"], v["downgrade"]), ("needs_human", "model_disagreement"))
        self.assertTrue(v["reversed"])
        self.assertEqual(v["first_pass"]["verdict"], "true_positive")

    def test_confident_reversal_stands(self):
        v = verdict.reconcile(parsed("true_positive", 0.9), parsed("false_positive", 0.92))
        self.assertEqual(v["verdict"], "false_positive")
        self.assertTrue(v["reversed"])

    def test_agreement_is_not_a_reversal(self):
        v = verdict.reconcile(dict(parsed("needs_human", 0.4), downgrade="low_confidence"), parsed("true_positive"))
        self.assertEqual(v["verdict"], "true_positive")
        self.assertNotIn("reversed", v)
        self.assertEqual(v["first_pass"]["downgrade"], "low_confidence")


def finding(i, tier=None, sev=Severity.HIGH):
    f = Finding(rule=rules.get("SAST-SQLI-001"), file=f"f{i}.py", line=i + 1, column=1, message="m", severity=sev,
                confidence=Confidence.LOW if tier else Confidence.HIGH, snippet=f"q{i}")
    if tier:
        f.extra["tier"] = tier
    return f


class CoverageShare(unittest.TestCase):
    def test_coverage_findings_keep_a_quarter_of_the_slots(self):
        fs = [finding(i) for i in range(10)] + [finding(100 + i, "coverage") for i in range(5)]
        take, over, _ = select_groups(fs, 8)
        tiers = [g.rep.extra.get("tier") for g in take]
        self.assertEqual(len(take), 8)
        self.assertEqual(tiers.count("coverage"), 2)
        self.assertEqual(len(over), 7)

    def test_under_the_limit_nothing_changes(self):
        fs = [finding(i) for i in range(3)] + [finding(100, "coverage")]
        take, over, _ = select_groups(fs, 8)
        self.assertEqual((len(take), len(over)), (4, 0))


class EndToEnd(Base):
    def scan_app(self, body=FLASK_APP):
        result = scan(self.project({"app.py": body}), ScanOptions())
        self.assertTrue(result.findings, "the sample must have a finding")
        return result

    def test_misplaced_evidence_from_the_model(self):
        def wrong_line(request):
            f, line, q = sink_quote(request)
            return f, line - 9, q
        self.fake(verdict_tool(quote_from=wrong_line))
        result = self.scan_app()
        triage.run(result, opts(escalate=("never",)))
        t = result.findings[0].triage
        self.assertEqual((t["verdict"], t["downgrade"]), ("needs_human", "misplaced_evidence"))
        self.assertEqual(t["status"], "investigated")

    def test_unanswered_critical_question_from_the_model(self):
        self.fake(verdict_tool(checklist=lambda request: {}))
        result = self.scan_app()
        triage.run(result, opts(escalate=("never",)))
        self.assertEqual(result.findings[0].triage["downgrade"], "critical_unknown")

    def test_budget_stop_is_not_investigated(self):
        self.fake(verdict_tool(in_tokens=2_000_000))
        root = self.project({"a.py": FLASK_APP, "b.py": FLASK_APP.replace("cmd", "c")})
        result = scan(root, ScanOptions())
        summary = triage.run(result, opts(budget_usd=0.5, escalate=("never",)))
        stopped = [f.triage for f in result.findings if f.triage and f.triage.get("downgrade") == "budget"]
        self.assertTrue(stopped)
        self.assertTrue(all(t["status"] == "not_investigated" for t in stopped))
        self.assertEqual(summary.not_investigated, len(stopped))

    def test_strong_model_is_asked_to_challenge_the_first_pass(self):
        def handler(request, n):
            if n == 1:      # the fast model: unsure
                return verdict_tool(v="true_positive", confidence=0.4)(request, n)
            return verdict_tool(v="true_positive", confidence=0.95)(request, n)
        fake = self.fake(handler)
        result = self.scan_app()
        summary = triage.run(result, opts(escalate=("unsure",)))
        t = result.findings[0].triage
        self.assertTrue(t["escalated"])
        self.assertEqual(t["verdict"], "true_positive")
        self.assertEqual(t["first_pass"]["downgrade"], "low_confidence")
        self.assertIn("Do not adopt this answer", first_text(fake.requests[1]))
        self.assertEqual(summary.reversed, 0)
        self.assertEqual(bundle_of(fake.requests[1])["rule"]["checklist"], "cwe-78")


if __name__ == "__main__":
    unittest.main()
