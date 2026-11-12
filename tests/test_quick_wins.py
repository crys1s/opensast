"""Regression tests for the misses the benchmark found (phase 1 of the rollout plan)."""
import os
import shutil
import tempfile
import unittest

from opensast.engine import ScanOptions, scan


class QuickWins(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def found(self, files):
        for rel, text in files.items():
            path = os.path.join(self.dir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        return {(f.file, f.rule.id, f.line) for f in scan(self.dir, ScanOptions(scan_secrets=False)).findings}

    # -- Java: fully qualified names and declared receiver types --------------------------

    def test_java_fully_qualified_file_and_random(self):
        got = self.found({"T.java": (
            "class T {\n"
            "  void doPost(HttpServletRequest request) throws Exception {\n"
            "    String name = request.getParameter(\"f\");\n"
            "    java.io.FileInputStream fis = new java.io.FileInputStream(new java.io.File(name));\n"
            "    float r = new java.util.Random().nextFloat();\n"
            "  }\n}\n")})
        self.assertIn(("T.java", "SAST-PATH-001", 4), got)
        self.assertIn(("T.java", "SAST-CRYPTO-003", 5), got)

    def test_java_xpath_and_ldap_on_any_receiver_name(self):
        got = self.found({"T.java": (
            "class T {\n"
            "  void doGet(HttpServletRequest request) throws Exception {\n"
            "    String p = request.getParameter(\"q\");\n"
            "    javax.xml.xpath.XPath xp = javax.xml.xpath.XPathFactory.newInstance().newXPath();\n"
            "    String r = xp.evaluate(\"/u[@n='\" + p + \"']\", doc);\n"
            "    javax.naming.directory.DirContext dc = new InitialDirContext(env);\n"
            "    dc.search(\"ou=users\", \"(uid=\" + p + \")\", ctls);\n"
            "  }\n}\n")})
        self.assertIn(("T.java", "SAST-XPATH-001", 5), got)
        self.assertIn(("T.java", "SAST-LDAP-001", 7), got)

    def test_java_qualified_names_inside_strings_are_left_alone(self):
        got = self.found({"T.java": 'class T { String s = "new java.util.Random()"; }\n'})
        self.assertNotIn("SAST-CRYPTO-003", {r for _, r, _ in got})

    # -- Python ------------------------------------------------------------------------

    def test_weak_random_stored_in_cookie_or_session(self):
        got = self.found({"app.py": (
            "import random\nfrom flask import session, make_response\n\n"
            "def remember():\n"
            "    value = str(random.random())[2:]\n"
            "    session['rememberMe'] = value\n\n"
            "def safe():\n"
            "    value = str(random.SystemRandom().random())[2:]\n"
            "    session['rememberMe'] = value\n\n"
            "def unrelated():\n"
            "    jitter = random.uniform(0, 1)\n"
            "    return jitter\n")})
        self.assertIn(("app.py", "SAST-CRYPTO-003", 5), got)
        self.assertNotIn(("app.py", "SAST-CRYPTO-003", 9), got)
        self.assertNotIn(("app.py", "SAST-CRYPTO-003", 13), got)

    def test_http_server_handler_attributes_are_sources(self):
        got = self.found({"srv.py": (
            "import http.server, subprocess\n\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        host = self.path.split('=')[1]\n"
            "        subprocess.run('nslookup ' + host, shell=True)\n\n"
            "    def helper(self):\n"
            "        subprocess.run('ls ' + self.path, shell=True)\n")})
        self.assertIn(("srv.py", "SAST-CMDI-001", 6), got)
        self.assertNotIn(("srv.py", "SAST-CMDI-001", 9), got)

    def test_aiohttp_post_into_imported_class_method(self):
        got = self.found({
            "views.py": ("from dao.student import Student\n\n"
                         "async def add(request):\n"
                         "    data = await request.post()\n"
                         "    await Student.create(conn, data['name'])\n"),
            "dao/student.py": ("class Student:\n"
                               "    @staticmethod\n"
                               "    async def create(conn, name):\n"
                               "        q = \"INSERT INTO s (name) VALUES ('%(name)s')\" % {'name': name}\n"
                               "        await conn.execute(q)\n"),
        })
        self.assertIn(("dao/student.py", "SAST-SQLI-001", 5), got)

    def test_requests_session_named_req_is_not_a_source(self):
        got = self.found({"c.py": ("import requests, os\n\n"
                                   "def f():\n"
                                   "    req = requests.Session()\n"
                                   "    r = req.post('https://x')\n"
                                   "    os.system('echo ' + r.text)\n")})
        self.assertNotIn(("c.py", "SAST-CMDI-001", 6), got)

    # -- templates ----------------------------------------------------------------------

    def test_template_escaping_disabled(self):
        got = self.found({
            "app.py": ("import jinja2\nimport aiohttp_jinja2\n\n"
                       "aiohttp_jinja2.setup(app, loader=jinja2.PackageLoader('x'), autoescape=False)\n"
                       "env = jinja2.Environment(loader=loader)\n"
                       "ok = jinja2.Environment(loader=loader, autoescape=jinja2.select_autoescape())\n"),
            "templates/page.html": "<h3>{{ query|safe }}</h3>\n<p>{{ name }}</p>\n",
            "templates/block.jinja2": "{% autoescape false %}{{ x }}{% endautoescape %}\n",
        })
        self.assertIn(("app.py", "SAST-XSS-002", 4), got)
        self.assertIn(("app.py", "SAST-XSS-002", 5), got)
        self.assertNotIn(("app.py", "SAST-XSS-002", 6), got)
        self.assertIn(("templates/page.html", "SAST-XSS-002", 1), got)
        self.assertNotIn(("templates/page.html", "SAST-XSS-002", 2), got)
        self.assertIn(("templates/block.jinja2", "SAST-XSS-002", 1), got)


if __name__ == "__main__":
    unittest.main()
