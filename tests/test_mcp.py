"""opensast mcp: the protocol through a real process, and the rules of the tools."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from opensast import cli                                                   # noqa: E402
from opensast.engine import ScanOptions, scan                              # noqa: E402
from opensast.mcp import protocol, server, verdicts                        # noqa: E402

META = {"io.modelcontextprotocol/protocolVersion": protocol.MODERN, "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"}}
KEY = "AKIA" + "Q3EGRZ7XTB5MWJ2N"
APP = f'''import sqlite3
from flask import Flask, request
app = Flask(__name__)
AWS_KEY = "{KEY}"

def run(sql):
    return sqlite3.connect("x").execute(sql)

@app.route("/user")
def user():
    name = request.args["name"]
    return run("SELECT * FROM u WHERE n = '" + name + "'")

@app.route("/item")
def item():
    number = int(request.args["n"])
    return run("SELECT * FROM i WHERE n = " + str(number))
'''


def project(files):
    d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory()
    for name, text in files.items():
        p = os.path.join(d.name, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    return d


class Client:
    """A strict client: one JSON object per line on standard output, nothing else."""

    def __init__(self, root):
        self.p = subprocess.Popen([sys.executable, "-m", "opensast", "mcp", root], cwd=ROOT, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.n = 0

    def send(self, msg):
        self.p.stdin.write((msg if isinstance(msg, str) else json.dumps(msg)).encode("utf-8") + b"\n")
        self.p.stdin.flush()

    def read(self):
        return json.loads(self.p.stdout.readline().decode("utf-8"))

    def ask(self, method, params=None):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, **({"params": params} if params is not None else {})})
        while True:
            r = self.read()
            if r.get("id") == self.n:
                return r

    def close(self):
        self.p.stdin.close()
        code = self.p.wait(20)
        rest = self.p.stdout.read()
        self.p.stdout.close()
        self.p.stderr.close()
        return code, rest


class Protocol(unittest.TestCase):
    def setUp(self):
        self.d = project({"app.py": APP})
        self.addCleanup(self.d.cleanup)
        self.c = Client(self.d.name)
        self.addCleanup(lambda: self.c.p.poll() is None and self.c.close())

    def test_the_older_generation(self):
        c = self.c
        r = c.ask("tools/list")                                    # before the opening, and without a version
        self.assertEqual(-32602, r["error"]["code"])
        for asked, got in (("2024-11-05", "2024-11-05"), ("2025-06-18", "2025-06-18"), ("1999-01-01", protocol.LEGACY[0])):
            r = c.ask("initialize", {"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
            self.assertEqual(got, r["protocolVersion"])
            self.assertEqual("opensast", r["serverInfo"]["name"])
            self.assertIn("tools", r["capabilities"])
        c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual({}, c.ask("ping")["result"])
        r = c.ask("tools/list")["result"]
        self.assertNotIn("resultType", r)
        self.assertIn("scan", [t["name"] for t in r["tools"]])
        r = c.ask("tools/call", {"name": "scan", "arguments": {}})["result"]
        self.assertFalse(r["isError"])
        self.assertEqual("finished", json.loads(r["content"][0]["text"])["status"])
        self.assertIn("record_verdict", c.ask("prompts/get", {"name": "triage", "arguments": {"count": "3"}})["result"]["messages"][0]["content"]["text"])
        self.assertEqual(-32601, c.ask("resources/list")["error"]["code"])
        self.assertEqual((0, b""), c.close())

    def test_the_newer_generation(self):
        c = self.c
        r = c.ask("server/discover", {"_meta": META})["result"]
        self.assertEqual(protocol.MODERN, r["supportedVersions"][0])
        self.assertEqual("complete", r["resultType"])
        r = c.ask("tools/list", {"_meta": META})["result"]
        self.assertTrue(r["ttlMs"] > 0 and r["cacheScope"] == "public")
        r = c.ask("tools/list", {"_meta": dict(META, **{"io.modelcontextprotocol/protocolVersion": "1900-01-01"})})["error"]
        self.assertEqual((-32022, "1900-01-01"), (r["code"], r["data"]["requested"]))
        self.assertIn(protocol.MODERN, r["data"]["supported"])
        r = c.ask("tools/list", {"_meta": {k: v for k, v in META.items() if not k.endswith("Capabilities")}})
        self.assertEqual(-32602, r["error"]["code"])
        r = c.ask("tools/call", {"_meta": META, "name": "scan", "arguments": {}})["result"]
        self.assertEqual(("complete", False), (r["resultType"], r["isError"]))

    def test_broken_input_does_not_end_it(self):
        c = self.c
        for bad, code in (("{nonsense", -32700), ("[]", -32600), ("7", -32600), ('{"id":1,"method":"ping"}', -32600),
                          ('{"jsonrpc":"2.0","id":{},"method":"ping"}', -32600), ('{"jsonrpc":"2.0","id":5,"method":"ping","params":3}', -32602)):
            c.send(bad)
            self.assertEqual(code, c.read()["error"]["code"], bad)
        c.send("")
        self.assertEqual({}, c.ask("ping")["result"])
        r = c.ask("tools/call", {"_meta": META, "name": "rm", "arguments": {}})
        self.assertEqual(-32602, r["error"]["code"])
        r = c.ask("tools/call", {"_meta": META, "name": "list_findings", "arguments": {"severity": "HIGH"}})["result"]
        self.assertTrue(r["isError"])                              # a misspelt filter is said, not ignored
        self.assertIn("min_impact", r["content"][0]["text"])

    def test_plain_schemas(self):
        """Some clients refuse unions, references and objects without named properties."""
        def walk(x):
            self.assertIsInstance(x.get("type"), str)
            self.assertFalse(set(x) - {"type", "properties", "required", "items", "enum", "description"}, x)
            if x["type"] == "object":
                self.assertTrue(x.get("properties") is not None)
                [walk(v) for v in x["properties"].values()]
            if x["type"] == "array":
                walk(x["items"])
        for t in self.c.ask("tools/list", {"_meta": META})["result"]["tools"]:
            self.assertRegex(t["name"], r"^[a-z_]{1,40}$")
            walk(t["inputSchema"])


class Streams(unittest.TestCase):
    """The loop itself, with a tool that takes as long as the test wants."""

    def run_with(self, lines, tool):
        r, w = os.pipe()
        source = os.fdopen(r, "rb")
        out = io.BytesIO()
        s = protocol.Server("x", "1", "", {"t": ({"name": "t", "inputSchema": {"type": "object", "properties": {}}}, tool)})
        t = threading.Thread(target=s.run, args=(source, out))
        t.start()
        with os.fdopen(w, "wb") as fh:
            for line in lines:
                if callable(line):
                    line()
                else:
                    fh.write(json.dumps(line).encode() + b"\n")
                    fh.flush()
        t.join(10)
        source.close()
        time.sleep(0.05)
        return [json.loads(x) for x in out.getvalue().splitlines()]

    def test_ping_and_cancel_while_a_call_runs(self):
        started, go = threading.Event(), threading.Event()

        def slow(args, call):
            started.set()
            call.cancelled.wait(10)
            go.set()
            return "late"
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"_meta": META, "name": "t"}}
        got = self.run_with([call, lambda: started.wait(10), {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                             {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}, lambda: go.wait(10)], slow)
        self.assertEqual([2], [m.get("id") for m in got])          # the ping is answered, the cancelled call is not

    def test_progress_only_when_asked(self):
        def tool(args, call):
            call.progress(1, "a")
            call.progress(1, "again")                              # must grow
            call.progress(2, "b")
            return "ok"
        done = lambda: time.sleep(0.2)                             # noqa: E731
        for token, n in ((None, 0), ("p", 2)):
            meta = dict(META, **({"progressToken": token} if token else {}))
            got = self.run_with([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"_meta": meta, "name": "t"}}, done], tool)
            self.assertEqual(n, sum(m.get("method") == "notifications/progress" for m in got))


class ToolsBase(unittest.TestCase):
    FILES = {"app.py": APP}

    def setUp(self):
        self.d = project(self.FILES)
        self.addCleanup(self.d.cleanup)
        self.s = server.build(self.d.name)

    def call(self, tool, **args):
        r = self.s._run_tool({"name": tool, "arguments": args}, protocol.Call(lambda *_: None))
        text = r["content"][0]["text"]
        if r["isError"]:
            raise protocol.ToolError(text)
        return json.loads(text) if text.startswith("{") else text

    def sqli(self):
        self.call("scan")
        return self.call("list_findings", rule="CWE-89")["findings"]


class Tools(ToolsBase):
    def test_from_scan_to_a_verdict_in_the_report(self):
        found = self.sqli()
        self.assertEqual(1, len(found), found)
        fid = found[0]["id"]
        f = self.call("get_finding", finding_id=fid)
        self.assertTrue(any("request.args" in h.get("code", "") for h in f["trace"]))
        critical = [q["id"] for q in f["questions"] if q.get("critical")]
        args = {"finding_id": fid, "verdict": "true_positive", "confidence": "0.9", "reason": "The name reaches the query as text.",
                "evidence": [{"file": "app.py", "line": 12, "quote": "\"SELECT * FROM u WHERE n = '\" + name"}],
                "checklist": [{"id": q["id"], "answer": "no"} for q in f["questions"]]}
        if critical:
            r = self.call("record_verdict", **dict(args, checklist=[]))
            self.assertEqual(("needs_human", "true_positive"), (r["recorded"], r["changed_from"]))
        self.assertEqual("true_positive", self.call("record_verdict", **args)["recorded"])
        self.assertEqual("true_positive", self.call("list_findings", rule="CWE-89")["findings"][0]["verdict"])
        self.assertEqual(0, self.call("list_findings", rule="CWE-89", without_verdict=True)["total"])
        r = scan(self.d.name, ScanOptions())
        before = [(x.rule.id, x.severity) for x in r.findings]
        s = verdicts.apply(r)
        self.assertEqual((1, 1), (s.true_positive, s.findings))
        self.assertEqual(before, [(x.rule.id, x.severity) for x in r.findings])     # a verdict changes no rating
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["scan", self.d.name, "--agent-verdicts", "--triage-show", "true", "--fail-on", "NEVER", "-f", "json"])
        self.assertEqual(["true_positive"], [x["triage"]["verdict"] for x in json.loads(out.getvalue())["findings"]])
        with open(os.path.join(self.d.name, "app.py"), "a", encoding="utf-8") as fh:       # below: the verdict stays
            fh.write("\nX = 1\n")
        self.assertEqual(1, verdicts.apply(scan(self.d.name, ScanOptions())).findings)
        with open(os.path.join(self.d.name, "app.py"), "w", encoding="utf-8") as fh:       # beside the flow: it is asked again
            fh.write(APP.replace('name = request.args["name"]', 'name = request.args["name"]\n    log(name)'))
        s = verdicts.apply(scan(self.d.name, ScanOptions()))
        self.assertEqual((0, 1), (s.findings, s.not_sent))

    def test_a_verdict_needs_real_evidence(self):
        fid = self.sqli()[0]["id"]
        base = {"finding_id": fid, "verdict": "false_positive", "confidence": 0.95, "reason": "safe"}
        qs = [{"id": q["id"], "answer": "yes"} for q in self.call("get_finding", finding_id=fid)["questions"]]
        for evidence in ([], [{"file": "app.py", "line": 11, "quote": "name = escape(request.args)"}],      # invented
                         [{"file": "app.py", "line": 1, "quote": "number = int(request.args[\"n\"])"}],     # not at that line
                         [{"file": "../other.py", "line": 1, "quote": "x = int(y)"}]):
            r = self.call("record_verdict", **dict(base, evidence=evidence, checklist=qs))
            self.assertEqual("needs_human", r["recorded"], evidence)
        with self.assertRaises(protocol.ToolError):
            self.call("record_verdict", **dict(base, verdict="safe"))
        with self.assertRaises(protocol.ToolError):
            self.call("record_verdict", **dict(base, same_for=["f-000000000000"]))

    def test_secrets_stay_here(self):
        self.call("scan")
        every = self.call("list_findings", min_impact="LOW", limit=50)
        secret = [f for f in every["findings"] if "SECRET" in f["rule"]]
        self.assertTrue(secret, every)
        texts = [json.dumps(every), json.dumps(self.call("get_finding", finding_id=secret[0]["id"])), self.call("read_code", path="app.py")]
        for t in texts:
            self.assertNotIn(KEY, t)

    def test_nothing_outside_the_project(self):
        for path in ("../x.py", "..\\x.py", "/etc/passwd", "C:\\Windows\\win.ini", ".env", os.path.abspath(__file__)):
            with self.assertRaises(protocol.ToolError, msg=path):
                self.call("read_code", path=path)
            with self.assertRaises(protocol.ToolError, msg=path):
                self.call("scan", files=[path])
        self.assertIn("sqlite3", self.call("read_code", path=os.path.join(self.d.name, "app.py")))      # absolute, but inside
        with self.assertRaises(protocol.ToolError) as e:
            home = server.build(os.path.expanduser("~"))
            r = home._run_tool({"name": "scan"}, protocol.Call(lambda *_: None))
            raise protocol.ToolError(r["content"][0]["text"]) if r["isError"] else AssertionError("scanned the home folder")
        self.assertIn("opensast mcp FOLDER", str(e.exception))

    def test_questions_about_code(self):
        with self.assertRaises(protocol.ToolError):
            self.call("list_findings")                             # nothing scanned yet
        self.call("scan", files=["app.py"])
        self.assertIn("app.py:12", self.call("code_facts", name="run", ask="callers"))
        self.assertEqual(2, self.call("list_routes")["total"])
        self.assertIsInstance(self.call("compare_actions"), (str, dict))
        self.assertIsInstance(self.call("find_checks", finding_id=self.sqli()[0]["id"]), str)

    def test_a_slow_scan_goes_on_in_the_background(self):
        go, real = threading.Event(), server.scan
        server.scan = lambda *a: (go.wait(20), real(*a))[1]
        try:
            r = self.call("scan", wait_seconds=0)
            self.assertEqual("running", r["status"])
            self.assertEqual(r["scan_id"], self.call("scan", wait_seconds=0)["scan_id"])       # asked again: the same scan
            with self.assertRaises(protocol.ToolError):
                self.call("list_findings", scan_id=r["scan_id"])
            go.set()
            self.assertEqual("finished", self.call("scan_status", scan_id=r["scan_id"], wait_seconds=30)["status"])
        finally:
            go.set()
            server.scan = real

    def test_no_network_even_when_the_project_asks(self):
        with open(os.path.join(self.d.name, ".opensast.toml"), "w", encoding="utf-8") as fh:
            fh.write('[scan]\nverify-secrets = true\nosv = true\ndisable = ["SAST-SQLI-001"]\n')
        seen, real = [], server.scan
        server.scan = lambda root, o: (seen.append(o), real(root, o))[1]
        got = []
        run = protocol.Server.run
        protocol.Server.run = lambda s: got.append(s) or 0
        try:
            cli.main(["mcp", self.d.name])
            self.s = got[0]
            self.assertEqual([], self.sqli())                      # its settings apply, as for opensast scan
        finally:
            server.scan, protocol.Server.run = real, run
        self.assertEqual((False, False), (seen[0].verify_secrets, seen[0].osv))


class Changes(ToolsBase):
    FILES = {"db.py": "import sqlite3\ndef run(sql):\n    return sqlite3.connect('x').execute(sql)\n",
             "old.py": "from flask import Flask, request\nfrom db import run\napp = Flask(__name__)\n@app.route('/o')\ndef old():\n"
                       "    return run('SELECT ' + request.args['o'])\n"}

    def test_only_what_changed(self):
        git = ["git", "-C", self.d.name, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
            subprocess.run(git + cmd, check=True, capture_output=True)
        self.assertEqual({}, self.call("scan", changed_since="HEAD")["findings_by_impact"])
        with open(os.path.join(self.d.name, "new.py"), "w", encoding="utf-8") as fh:
            fh.write(self.FILES["old.py"].replace("'/o'", "'/n'").replace("old", "new"))
        self.call("scan", changed_since="HEAD")
        at = [f["at"] for f in self.call("list_findings", rule="CWE-89")["findings"]]
        self.assertEqual(1, len(at), at)                           # new file, sink in an old one
        self.assertTrue(any(h.get("file") == "new.py" for h in
                            self.call("get_finding", finding_id=self.call("list_findings", rule="CWE-89")["findings"][0]["id"])["trace"]))
        for bad in ("--output=x", "nope", "a b"):
            with self.assertRaises(protocol.ToolError):
                self.call("scan", changed_since=bad)


if __name__ == "__main__":
    unittest.main()
