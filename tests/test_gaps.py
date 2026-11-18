"""`opensast compare --triage-gaps`: the agent checks Semgrep-only findings and the engine checks the agent."""
import glob
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast import compare as cmp
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.reporters import json_report
from opensast.triage import bedrock, gaps, proposals
from opensast.triage.config import TriageOptions

try:
    from tests.test_triage import verdict_tool
except ImportError:                                    # unittest discover -s tests
    from test_triage import verdict_tool

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

APP = '''import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    os.system(cmd)
    return "ok"
'''


def response(content, stop="end_turn"):
    return {"output": {"message": {"role": "assistant", "content": content}}, "stopReason": stop,
            "usage": {"inputTokens": 100, "outputTokens": 50, "cacheReadInputTokens": 0, "cacheWriteInputTokens": 0}}


def submit(inp):
    return response([{"toolUse": {"toolUseId": "t1", "name": "submit_gap", "input": inp}}], stop="tool_use")


class Fake:
    def __init__(self, handler):
        self.handler, self.requests, self.lock = handler, [], threading.Lock()

    def __call__(self, request, provider=None, region=None, profile=None):
        request = json.loads(json.dumps(request))
        with self.lock:
            self.requests.append(request)
        return self.handler(request)


def first_text(request) -> str:
    return request["messages"][0]["content"][0]["text"]


def answer(request, quote="os.system(cmd)"):
    """True positive for the os.system finding, false positive for anything else."""
    t = first_text(request)
    if "semgrep.os-system" in t:
        return submit({"verdict": "true_positive", "confidence": 0.95, "reason": "request.args reaches os.system",
                       "evidence": [{"file": "app.py", "line": 10, "quote": quote}],
                       "why_missed": "missing_sink",
                       "source": {"file": "app.py", "line": 9, "quote": 'cmd = request.args.get("cmd")',
                                  "callee": "request.args.get"},
                       "sink": {"file": "app.py", "line": 10, "quote": quote, "callee": "os.system",
                                "kind": "cmd", "arg": 0},
                       "engine_change": "model os.system as a cmd sink"})
    return submit({"verdict": "false_positive", "confidence": 0.9, "reason": "a constant string is returned",
                   "evidence": [{"file": "app.py", "line": 11, "quote": 'return "ok"'}]})


def packs_without(name: str) -> str:
    d = tempfile.mkdtemp(prefix="opensast-packs-")
    for f in glob.glob(os.path.join(ROOT, "opensast", "packs", "python", "*.toml")):
        with open(f, encoding="utf-8") as fh:
            body = fh.read().replace(f'"{name}", ', "")
        with open(os.path.join(d, os.path.basename(f)), "w", encoding="utf-8") as fh:
            fh.write(body)
    return d


SEMGREP = {"results": [
    {"check_id": "semgrep.os-system", "path": "app.py", "start": {"line": 10}, "end": {"line": 10},
     "extra": {"severity": "ERROR", "message": "command injection", "metadata": {"cwe": ["CWE-78"]}}},
    {"check_id": "semgrep.noise", "path": "app.py", "start": {"line": 11}, "end": {"line": 11},
     "extra": {"severity": "WARNING", "message": "something", "metadata": {"cwe": ["CWE-200"]}}},
]}


class GapTriage(unittest.TestCase):
    def setUp(self):
        bedrock.transport = None
        bedrock.model_lookup = lambda m, r, p: "ok"
        self.root = tempfile.mkdtemp(prefix="opensast-gaps-")
        with open(os.path.join(self.root, "app.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(APP)
        self.packs = packs_without("os.system")
        # the pattern rule for os.system is off too, so the engine misses the injection entirely
        self.scan_opts = ScanOptions(models=[self.packs], builtin_models=False, disabled_rules={"SAST-CMDI-002"})
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.packs, True)

    def tearDown(self):
        bedrock.transport = None
        bedrock.model_lookup = None

    def delta(self):
        result = scan(self.root, self.scan_opts)
        self.assertFalse([f for f in result.findings if f.trace], "the sink was removed from the packs")
        report = json.loads(json_report.render(result))
        sem = os.path.join(self.root, "semgrep.json")
        with open(sem, "w", encoding="utf-8") as fh:
            json.dump(SEMGREP, fh)
        d = cmp.compare(report, cmp.load_semgrep(sem, self.root))
        self.assertEqual(d["counts"]["semgrep_only"], 2)
        return result, d

    def opts(self, **kw):
        o = TriageOptions(findings=False, cache=None, concurrency=1, escalate=("never",), gap_min_severity="INFO")
        for k, v in kw.items():
            setattr(o, k, v)
        return o

    def test_true_positive_is_confirmed_by_the_engine(self):
        result, d = self.delta()
        fake = Fake(answer)
        bedrock.transport = fake
        rep = gaps.run(result, self.opts(), d["semgrep_only"], 50, self.scan_opts)
        self.assertEqual(rep.counts(), {"true_positive": 1, "false_positive": 1})
        tp = next(r for r in rep.reviews if r["verdict"] == "true_positive")
        self.assertEqual(tp["why_missed"], "missing_sink")
        self.assertTrue(tp.get("engine_confirmed"), tp.get("engine_check"))
        self.assertEqual(rep.engine_confirmed, 1)
        e = next(x for x in proposals.load(proposals.paths(self.root)[0]) if x.name == "os.system")
        self.assertEqual((e.section, e.kind, e.status, e.proposed_by), ("sinks", "cmd", "confirmed", "ai-gap-triage"))
        self.assertFalse(os.path.exists(proposals.paths(self.root)[1]), "nothing reaches local.toml without a human")
        self.assertIn("Semgrep's message is a claim to check", json.dumps(fake.requests[0]["system"]))
        md = gaps.render_markdown(rep.to_dict(), d)
        for needle in ("## Missing sink", "app.py:10", f"opensast packs approve {e.id}", "confirmed: with proposal",
                       "## Semgrep false positives", "- [ ] Add a vulnerable and a safe probe"):
            self.assertIn(needle, md)

    def test_unverified_quote_needs_a_human(self):
        result, d = self.delta()
        bedrock.transport = Fake(lambda r: answer(r, quote="subprocess.call(cmd, shell=True)"))
        rep = gaps.run(result, self.opts(), d["semgrep_only"][:1], 50, self.scan_opts)
        r = rep.reviews[0]
        self.assertEqual((r["verdict"], r["downgrade"]), ("needs_human", "unverified_evidence"))
        self.assertEqual(rep.proposals, 0)

    def test_cache_and_cap(self):
        result, d = self.delta()
        fake = Fake(answer)
        bedrock.transport = fake
        o = self.opts(cache=os.path.join(self.root, "c.sqlite"))
        rep = gaps.run(result, o, d["semgrep_only"], 1, self.scan_opts)
        self.assertEqual((len(rep.reviews), rep.not_reviewed, len(fake.requests)), (1, 1, 1))
        result, d = self.delta()
        rep = gaps.run(result, o, d["semgrep_only"], 1, self.scan_opts)
        self.assertEqual((rep.cached, len(fake.requests)), (1, 1))

    def test_cli_dry_run_and_work_list(self):
        rep_path = os.path.join(self.root, "report.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.root, "-f", "json", "-o", rep_path, "--fail-on", "NEVER", "--progress", "off"])
        sem = os.path.join(self.root, "semgrep.json")
        with open(sem, "w", encoding="utf-8") as fh:
            json.dump({"results": SEMGREP["results"][1:]}, fh)      # with the default packs only the noise is new
        fake = Fake(lambda r: self.fail("a dry run must not call the model"))
        bedrock.transport = fake
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(main(["compare", rep_path, "--semgrep", sem, "--triage-gaps", "--ai-dry-run",
                                   "--gap-min-severity", "INFO"]), 0)
        self.assertIn("--- would send for g-", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.root, "delta.md")))
        bedrock.transport = Fake(answer)
        md = os.path.join(self.root, "work.md")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["compare", rep_path, "--semgrep", sem, "--triage-gaps", "--triage-cache", "", "--gap-min-severity", "INFO",
                                   "--improvements", md, "-f", "json"]), 0)
        self.assertEqual(json.loads(out.getvalue())["gap_triage"]["verdicts"], {"false_positive": 1})
        with open(md, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("No Semgrep-only finding was confirmed as a true positive", text)
        self.assertIn("semgrep.noise", text)

    def test_triage_delta_triages_both_sides(self):
        rep_path = os.path.join(self.root, "report.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.root, "-f", "json", "-o", rep_path, "--fail-on", "NEVER", "--progress", "off"])
        sem = os.path.join(self.root, "semgrep.json")
        with open(sem, "w", encoding="utf-8") as fh:
            json.dump({"results": SEMGREP["results"][1:]}, fh)     # os.system is OpenSAST-only, not triaged
        triage = verdict_tool("true_positive")

        def handler(request):
            tools = [t["toolSpec"]["name"] for t in request.get("toolConfig", {}).get("tools", [])]
            return triage(request, 1) if "submit_verdict" in tools else answer(request)

        bedrock.transport = Fake(handler)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["compare", rep_path, "--semgrep", sem, "--triage-delta", "--triage-cache", "", "--gap-min-severity", "INFO",
                                   "-f", "json"]), 0, err.getvalue())
        d = json.loads(out.getvalue())
        self.assertEqual(d["counts"]["opensast_only_by_verdict"], {"true_positive": 1}, err.getvalue())
        self.assertEqual([r["rule"] for r in d["confirmed_opensast_only"]], ["SAST-CMDI-001"])
        self.assertEqual(d["opensast_triage"]["true_positive"], 1)
        self.assertEqual(d["gap_triage"]["verdicts"], {"false_positive": 1})
        with open(os.path.join(self.root, "report.semgrep.html"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn('<label for="tab-confirmed">OpenSAST found, Semgrep did not (1)</label>', page)
        self.assertIn("Gap triage: false positive", page)
        self.assertIn("Gap triage reviewed 1 of 1", page)
        self.assertIn("AI: true positive", page, "the new verdicts are on the findings too")
        with open(os.path.join(self.root, "delta.md"), encoding="utf-8") as fh:
            self.assertIn("semgrep.noise", fh.read())

    def test_default_floors(self):
        """By default gap triage reviews Semgrep ERROR only."""
        result, d = self.delta()
        fake = Fake(answer)
        bedrock.transport = fake
        rep = gaps.run(result, self.opts(gap_min_severity=TriageOptions().gap_min_severity), d["semgrep_only"], 50,
                       self.scan_opts)
        self.assertEqual((rep.candidates, rep.below_severity, rep.min_severity), (1, 1, "ERROR"))
        self.assertEqual(rep.counts(), {"true_positive": 1}, "the WARNING finding is not sent")
        self.assertIn("1 below ERROR not sent", rep.line())
        self.assertIn("| Below ERROR, not sent (--gap-min-severity) | 1 |", gaps.render_markdown(rep.to_dict(), d))
        self.assertEqual(len(fake.requests), 1)


if __name__ == "__main__":
    unittest.main()
