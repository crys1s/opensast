"""Cross-function and cross-file taint (docs/NEXT_RUN.md, plan 1.6 and Part 3): every `expect:` comment in
tests/probes/interproc/vulnerable must be reported on its line, and the safe twins must be quiet.

The Java chain runs through nine classes written caller-first, so fixed summary rounds (at most six)
could not carry the sink back to the servlet; the worklist summarises callees first."""
import os
import re
import unittest

from opensast import rules
from opensast.analyzers.java_taint import JavaProject
from opensast.engine import ScanOptions, scan

HERE = os.path.join(os.path.dirname(__file__), "probes", "interproc")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")
INJECTION = set(rules.TAINT_RULE_FOR.values())


class InterprocProbes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = scan(os.path.join(HERE, "vulnerable"), ScanOptions(scan_secrets=False))
        cls.safe = scan(os.path.join(HERE, "safe"), ScanOptions(scan_secrets=False))

    def test_every_expected_finding(self):
        found = {(os.path.basename(f.file), f.line, f.rule.id) for f in self.vuln.findings}
        missing = []
        folder = os.path.join(HERE, "vulnerable")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    m = EXPECT.search(line)
                    for rule in (m.group(1).replace(",", " ").split() if m else []):
                        if (name, n, rule) not in found:
                            missing.append(f"{name}:{n} {rule}")
        self.assertFalse(missing, "not reported: " + ", ".join(missing))

    def test_chain_trace_reaches_the_servlet(self):
        f = next(f for f in self.vuln.findings if os.path.basename(f.file) == "C9.java")
        self.assertEqual(os.path.basename(f.trace[0].file), "Entry.java", "the trace starts at the request")
        self.assertGreaterEqual(len(f.trace), 10)

    def test_safe_twins_are_quiet(self):
        noisy = sorted(f"{os.path.basename(f.file)}:{f.line} {f.rule.id}" for f in self.safe.findings
                       if f.rule.id in INJECTION)
        self.assertFalse(noisy, "false positives: " + ", ".join(noisy))


class StaticsAcrossEntryPoints(unittest.TestCase):
    """A static field written by one entry point and read by another that it never calls: no
    caller supplies the value, so only the coverage pass's project-wide store reports it."""

    def test_coverage_tier_only(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "A.cs"), "w", encoding="utf-8") as fh:
                fh.write("using Microsoft.AspNetCore.Mvc; using System.Diagnostics;\n"
                         "public static class Shared { public static string Cmd; }\n"
                         "public class SetController : Controller { public void Set(string c) { Shared.Cmd = c; } }\n"
                         "public class Job { public void Run() { Process.Start(Shared.Cmd); } }\n")
            default = scan(d, ScanOptions(scan_secrets=False))
            broad = scan(d, ScanOptions(scan_secrets=False, profile="coverage"))
        self.assertFalse([f for f in default.findings if f.rule.id == "SAST-CMDI-001"])
        hits = [f for f in broad.findings if f.rule.id == "SAST-CMDI-001"]
        self.assertEqual([(f.line, f.extra.get("tier")) for f in hits], [(4, "coverage")])


class Worklist(unittest.TestCase):
    def test_callee_first_order(self):
        class M:
            pass
        a, b, c, d = M(), M(), M(), M()
        calls = {id(a): [id(b)], id(b): [id(c)], id(c): [id(a)], id(d): [id(c)]}   # a -> b -> c -> a, d -> c
        order = JavaProject._callee_first([a, b, c, d], calls)
        self.assertEqual(sorted(order), sorted(map(id, (a, b, c, d))))
        self.assertLess(order.index(id(c)), order.index(id(d)), "a callee before its caller")
        self.assertEqual(order[-1], id(d))

    def test_each_method_summarised_about_once_on_a_chain(self):
        p = JavaProject()
        folder = os.path.join(HERE, "vulnerable")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                p.add_file(name, fh.read())
        p.finish_loading()
        p.compute_summaries()
        called = sum(1 for m in p.methods() if id(m) in p.called)
        # the chain needs no re-runs; the two-method recursion adds a few
        self.assertLessEqual(p.summary_runs, called + 4, f"{p.summary_runs} runs for {called} methods")


if __name__ == "__main__":
    unittest.main()
