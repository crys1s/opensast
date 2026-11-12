"""The Python probes from the 0.3.0 gap analysis, by row number. Phase 2 of the rollout plan
ships only when all of them pass with the default engine; each was a failing case in 0.4.

The non-Python probes (4.3 and 4.5: taint in, and across functions of, other languages)
belong to the tree-sitter phase and are not here yet.
"""
import os
import shutil
import tempfile
import unittest

from opensast.engine import ScanOptions, scan


class Probes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def findings(self, files, rule):
        for rel, text in files.items():
            with open(os.path.join(self.dir, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        result = scan(self.dir, ScanOptions(scan_secrets=False))     # the default engine
        return sorted((f.file, f.line) for f in result.findings if f.rule.id == rule)

    def test_3_2_method_called_on_an_object(self):
        """Call graph: `r = Runner(); r.run(x)` resolves to Runner.run."""
        self.assertEqual(self.findings({
            "runner.py": "import subprocess\n"
                         "class Runner:\n"
                         "    def run(self, cmd):\n"
                         "        subprocess.call(cmd, shell=True)\n",
            "app.py": "from flask import request\n"
                      "from runner import Runner\n"
                      "def view():\n"
                      "    r = Runner()\n"
                      "    r.run(request.args['cmd'])\n"}, "SAST-CMDI-001"), [("runner.py", 4)])

    def test_3_6_value_stored_on_self_and_used_in_another_method(self):
        """Field sensitivity: self.v set in one method reaches a sink in another."""
        self.assertEqual(self.findings({
            "app.py": "import os\n"
                      "from flask import request\n"
                      "class Job:\n"
                      "    def __init__(self, v):\n"
                      "        self.v = v\n"
                      "    def go(self):\n"
                      "        os.system(self.v)\n"
                      "def view():\n"
                      "    Job(request.args['v']).go()\n"}, "SAST-CMDI-001"), [("app.py", 7)])

    def test_4_4_source_read_inside_a_helper_and_returned(self):
        """Summaries: a helper that returns request data is a source at its call site."""
        self.assertEqual(self.findings({
            "app.py": "import sqlite3\n"
                      "from flask import request\n"
                      "def q():\n"
                      "    return request.args['name']\n"
                      "def view():\n"
                      "    db = sqlite3.connect('a.db')\n"
                      "    db.execute(\"SELECT * FROM u WHERE n = '\" + q() + \"'\")\n"}, "SAST-SQLI-001"),
            [("app.py", 7)])

    def test_6_1_requests_response_named_req_is_not_user_input(self):
        """Framework sources: a local `req` holding an outbound response is not the request."""
        self.assertEqual(self.findings({
            "app.py": "import os\n"
                      "import requests\n"
                      "from flask import Flask\n"
                      "def sync():\n"
                      "    req = requests.get('https://api.example.com/job')\n"
                      "    os.system(req.json()['cmd'])\n"
                      "def view(req):\n"
                      "    os.system(req.args['cmd'])\n"}, "SAST-CMDI-001"), [("app.py", 8)])


    def test_6_1_a_req_parameter_outside_web_code_is_not_user_input(self):
        """Framework sources: a variable named `req` is the request only in web code."""
        self.assertEqual(self.findings({
            "client.py": "import os\n"
                         "def retry(req):\n"
                         "    os.system('curl ' + req.headers['Location'])\n",
            "web.py": "import os\n"
                      "from flask import Flask\n"
                      "def view(req):\n"
                      "    os.system('curl ' + req.headers['Location'])\n"}, "SAST-CMDI-001"), [("web.py", 4)])


if __name__ == "__main__":
    unittest.main()
