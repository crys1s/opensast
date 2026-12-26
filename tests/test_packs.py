"""Model packs (opensast/packs): the TOML format, its validation, --models, and the framework
models added in phase 3 (Flask views returning HTML, session stores, ldap3)."""
import glob
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast import packs
from opensast.cli import main
from opensast.engine import ScanOptions, scan
from opensast.packs import toml_lite

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIPPED = sorted(glob.glob(os.path.join(ROOT, "opensast", "packs", "python", "*.toml")))


class Reader(unittest.TestCase):
    @unittest.skipIf(sys.version_info < (3, 11), "tomllib is Python 3.11+")
    def test_fallback_reader_agrees_with_tomllib_on_every_shipped_pack(self):
        import tomllib
        self.assertGreater(len(SHIPPED), 5)
        for path in SHIPPED:
            with open(path, "rb") as fh:
                want = tomllib.load(fh)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(toml_lite.loads(fh.read()), want, os.path.basename(path))

    def test_fallback_reader_subset(self):
        got = toml_lite.loads('# c\n[pack]\nname = "x" # trailing\n"quoted key" = \'lit\\eral\'\n'
                              'n = 1_000\nf = 1.5\nb = true\n\n[[sink]]\nnames = [\n  "a",  # one\n  "b",\n]\n'
                              '[[sink]]\ns = "tab\\tq\\"\\u00e9"\n[a.b]\nk = []\n')
        self.assertEqual(got, {"pack": {"name": "x", "quoted key": "lit\\eral", "n": 1000, "f": 1.5, "b": True},
                               "sink": [{"names": ["a", "b"]}, {"s": 'tab\tq"\u00e9'}], "a": {"b": {"k": []}}})

    def test_fallback_reader_rejects_what_it_does_not_support(self):
        for text, msg in (('a = """x"""', "multi-line"), ("a = {b = 1}", "inline tables"), ("a = 1979-05-27", "after the value"),
                          ("[t]\n[t]", "defined twice"), ('a = 1\na = 2', "defined twice"), ('a = "x', "unterminated")):
            with self.assertRaises(toml_lite.TOMLError, msg=text) as cm:
                toml_lite.loads(text)
            self.assertIn(msg, str(cm.exception))


class Validation(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def pack(self, body, name="p.toml"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('[pack]\nname = "mine"\n' + body)
        return path

    def error(self, body):
        with self.assertRaises(packs.ModelError) as cm:
            packs.load([self.pack(body)], builtin=False)
        return str(cm.exception)

    def test_mistakes_name_the_file_and_entry(self):
        cases = {
            '[[sink]]\nname = "x"\ncategory = "sqli"\n': "unknown category 'sqli'",
            '[[sink]]\nname = "x"\ncategory = "sql"\nargs = 0\n': "argument positions",
            '[[sink]]\nname = "x"\ncategory = "sql"\ncondition = "maybe"\n': "unknown condition",
            '[[sink]]\nname = "x"\ncategory = "sql"\nreceiver = "("\n': "regular expression",
            '[[sink]]\ncategory = "sql"\n': "give 'name'",
            '[[sink]]\nname = "x"\ncategory = "sql"\nkwarg = ["q"]\n': "unknown key(s) kwarg",
            '[[source]]\ncall = "get_input"\n': "'label' is required",
            '[[sanitizer]]\nname = "x"\n': "'safe_for'",
            '[[sanitizer]]\nname = "x"\nsafe_for = ["sql"]\nnumeric = true\n': "only applies",
            '[routes]\nreturns_html = true\n': "needs web_modules",
            '[sinks]\n': "unknown section(s) sinks",
        }
        for body, msg in cases.items():
            err = self.error(body)
            self.assertIn("p.toml", err)
            self.assertIn(msg, err, body)
        self.assertIn("[[sink]] #2", self.error('[[sink]]\nname = "a"\ncategory = "sql"\n[[sink]]\nname = "b"\ncategory = "bad"\n'))

    def test_pack_needs_a_name(self):
        path = os.path.join(self.dir, "x.toml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('[[sink]]\nname = "a"\ncategory = "sql"\n')
        with self.assertRaises(packs.ModelError) as cm:
            packs.load([path], builtin=False)
        self.assertIn("[pack] table with a name", str(cm.exception))

    def test_invalid_toml_and_missing_path(self):
        with self.assertRaises(packs.ModelError) as cm:
            packs.load([self.pack("[[sink]\n")], builtin=False)
        self.assertIn("not valid TOML", str(cm.exception))
        with self.assertRaises(packs.ModelError):
            packs.load([os.path.join(self.dir, "nope")], builtin=False)

    def test_builtin_packs_load_and_cover_the_frameworks(self):
        m = packs.default()
        names = {p.split(" (")[0] for p in m.packs}
        self.assertLessEqual({"python-stdlib", "flask", "django", "ldap", "templates"}, names)
        self.assertIn("flask", m.HTML_ROUTE_MODULES)
        self.assertEqual({s.target for s in m.STORE_SINKS}, {"session"})
        self.assertGreater(len(m.SINKS), 200)


class ProjectPacks(unittest.TestCase):
    """--models: teaching the engine about a project's own helpers."""

    APP = ("import os\n"
           "from flask import Flask, request\n"
           "from myapp.util import clean, run_job\n"
           "app = Flask(__name__)\n"
           "@app.route('/a')\n"
           "def a():\n"
           "    os.system('echo ' + clean(request.args['x']))\n"
           "    run_job(request.args['y'])\n")
    UTIL = ("def clean(s):\n"
            "    return ''.join(c for c in s if c.isalnum())\n"
            "def run_job(spec):\n"
            "    queue.push(spec)\n")
    PACK = ('[pack]\nname = "myapp"\n\n'
            '[[sanitizer]]\nname = "myapp.util.clean"\nsafe_for = ["cmd"]\n\n'
            '[[sink]]\nname = "myapp.util.run_job"\ncategory = "cmd"\nlabel = "job runner (shell)"\n')

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.dir, "src", "myapp"))
        for rel, text in {"src/app.py": self.APP, "src/myapp/__init__.py": "", "src/myapp/util.py": self.UTIL,
                          "packs/myapp.toml": self.PACK}.items():
            os.makedirs(os.path.dirname(os.path.join(self.dir, rel)), exist_ok=True)
            with open(os.path.join(self.dir, rel), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def cmdi(self, **kw):
        r = scan(os.path.join(self.dir, "src"), ScanOptions(scan_secrets=False, **kw))
        return sorted((f.file, f.line, f.message.split(" flows into ")[1]) for f in r.findings if f.rule.id == "SAST-CMDI-001")

    def test_without_the_pack(self):
        # the engine follows clean() and sees the value still reach os.system; run_job is unknown
        self.assertEqual(self.cmdi(), [("app.py", 7, "os.system(). On the way it goes through clean() (line 7); the engine could "
                                         "not confirm that this makes it safe.")])

    def test_with_the_pack(self):
        self.assertEqual(self.cmdi(models=[os.path.join(self.dir, "packs")]),
                         [("app.py", 8, "job runner (shell); the engine recognised no check or sanitiser on the way.")])

    def test_cli_and_packs_command(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(["packs", "--models", os.path.join(self.dir, "packs")])
        self.assertEqual(code, 0)
        self.assertIn("myapp (myapp.toml)", out.getvalue())
        bad = os.path.join(self.dir, "bad.toml")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write('[pack]\nname = "b"\n[[sink]]\nname = "x"\ncategory = "nope"\n')
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(main(["scan", self.dir, "--models", bad]), 2)
        self.assertIn("unknown category 'nope'", err.getvalue())

    def test_no_builtin_models(self):
        self.assertEqual(self.cmdi(models=[os.path.join(self.dir, "packs")], builtin_models=False), [])


class Frameworks(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def found(self, text, rule):
        with open(os.path.join(self.dir, "app.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        r = scan(self.dir, ScanOptions(scan_secrets=False))
        return sorted(f.line for f in r.findings if f.rule.id == rule)

    FLASK = ("import os, subprocess\n"
             "from flask import Flask, request, make_response, jsonify, send_from_directory\n"
             "app = Flask(__name__)\n")

    def test_flask_view_returning_html(self):
        self.assertEqual(self.found(self.FLASK +
            "@app.route('/a')\n"
            "def a():\n"
            "    out = ''\n"
            "    out += 'Hello ' + request.args['n']\n"
            "    return out\n"                                             # 8 built up, then returned
            "@app.route('/b')\n"
            "def b():\n"
            "    return 'Hi {0}'.format(request.args['n']), 200\n"        # 11 (body, status)
            "@app.route('/c')\n"
            "def c():\n"
            "    return {'name': request.args['n']}\n"                    # JSON
            "@app.route('/d')\n"
            "def d():\n"
            "    return make_response('ok')\n"                            # response object
            "@app.route('/e')\n"
            "def e():\n"
            "    return send_from_directory('static', request.args['f'])\n"
            "@app.route('/f')\n"
            "def f():\n"
            "    return subprocess.check_output(['ping', request.args['h']])\n"   # command output
            "def not_a_view(x):\n"
            "    return 'Hello ' + request.args['n']\n", "SAST-XSS-001"), [8, 11])

    def test_view_returning_html_needs_a_framework_that_does_that(self):
        self.assertEqual(self.found("from fastapi import FastAPI, Request\napp = FastAPI()\n"
                                    "@app.get('/a')\n"
                                    "def a(request: Request):\n"
                                    "    out = 'Hello ' + request.query_params['n']\n"
                                    "    return out\n", "SAST-XSS-001"), [])           # FastAPI sends JSON

    def test_session_key_and_value(self):
        self.assertEqual(self.found(self.FLASK + "from flask import session\n" +
            "@app.route('/a')\n"
            "def a():\n"
            "    session['user'] = request.form['user']\n"                # 7 value
            "    session[request.args['k']] = 'x'\n"                      # 8 key
            "    session['theme'] = 'dark'\n"
            "    user = User.query.filter_by(name=request.form['user']).first()\n"
            "    session['uid'] = user.id\n"                              # derived through a lookup
            "    name = request.form['user']\n"
            "    if name in KNOWN_USERS:\n"                               # allow-listed by a server-side collection
            "        session['as'] = name\n", "SAST-TRUST-001"), [7, 8])

    def test_django_session(self):
        self.assertEqual(self.found("from django.http import HttpResponse\n"
                                    "def view(request):\n"
                                    "    request.session['next'] = request.GET['next']\n"
                                    "    return HttpResponse('ok')\n", "SAST-TRUST-001"), [3])

    def test_ldap3_search_filter(self):
        self.assertEqual(self.found(
            "import re, ldap3\n"
            "from ldap3.utils.conv import escape_filter_chars\n"
            "from flask import request\n"
            "def find():\n"
            "    conn = ldap3.Connection(ldap3.Server('ldap://x'))\n"
            "    uid = request.args['uid']\n"
            "    conn.search('ou=users', f'(uid={uid})')\n"                       # 7
            "    conn.search('ou=users', f'(uid={escape_filter_chars(uid)})')\n"
            "    conn.search(search_base='ou=users', search_filter='(uid=' + uid + ')')\n"   # 9
            "    re.search(uid, 'text')\n"
            "    conn.search(uid, '(objectclass=*)')\n", "SAST-LDAP-001"), [7, 9])

    def test_search_without_ldap3_is_not_ldap(self):
        self.assertEqual(self.found("from flask import request\n"
                                    "def find(conn):\n"
                                    "    conn.search('base', request.args['q'])\n", "SAST-LDAP-001"), [])


if __name__ == "__main__":
    unittest.main()
