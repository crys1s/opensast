"""Engine v2, part two: the call graph, object fields and sources returned from helpers.

Each case is a tiny project scanned with both engines. ``self.both(files)`` returns the
(file, line) of every SQL- or command-injection taint finding from v1 and from v2, so every
test states what v2 gains and that the safe twin of each case stays quiet.
"""
import os
import shutil
import tempfile
import unittest

from opensast.analyzers.python_analyzer import PythonProject
from opensast.engine import ScanOptions, scan

RULES = {"SAST-SQLI-001", "SAST-CMDI-001"}
WEB = ("import os\n"
       "from flask import request\n")


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, files):
        for rel, text in files.items():
            path = os.path.join(self.dir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)

    def run_engine(self, engine):
        result = scan(self.dir, ScanOptions(scan_secrets=False, engines={"python": engine}))
        self.assertEqual([e for e in result.errors if e.get("kind") == "error"], [], engine)
        return result

    def both(self, files):
        self.write(files)
        return tuple(sorted((f.file, f.line) for f in self.run_engine(e).findings if f.rule.id in RULES)
                     for e in ("v1", "v2"))

    def graph(self, files):
        self.write(files)
        project = PythonProject(engine="v2")
        for rel in sorted(files):
            project.add_file(rel, files[rel])
        project.analyze()
        return project.cg.describe()


class SourcesFromHelpers(Case):
    def test_helper_that_returns_request_data(self):
        v1, v2 = self.both({
            "web.py": "from flask import request\n"
                      "def param(name):\n"
                      "    return request.args.get(name)\n"
                      "def constant(name):\n"
                      "    return 'ls'\n",
            "app.py": "import os\n"
                      "from web import param, constant\n"
                      "def view():\n"
                      "    os.system(param('cmd'))\n"
                      "    os.system(constant('cmd'))\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 4)]))

    def test_trace_starts_at_the_source_inside_the_helper(self):
        self.write({"web.py": "from flask import request\ndef param(name):\n    return request.args.get(name)\n",
                    "app.py": "import os\nfrom web import param\ndef view():\n    os.system(param('cmd'))\n"})
        f = next(f for f in self.run_engine("v2").findings if f.rule.id == "SAST-CMDI-001")
        self.assertEqual([(t.file, t.line) for t in f.trace], [("web.py", 3), ("app.py", 4), ("app.py", 4)])
        self.assertIn("returned from param()", f.trace[1].message)
        self.assertIn("web.py:3", f.message)

    def test_source_two_helpers_away(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "def raw():\n"
                      "    return request.form['q']\n"
                      "def cleaned():\n"
                      "    return raw().strip()\n"
                      "def view():\n"
                      "    os.system(cleaned())\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 8)]))

    def test_sanitised_helper_result_stays_safe(self):
        v1, v2 = self.both({
            "app.py": WEB + "import shlex\n"
                      "def quoted():\n"
                      "    return shlex.quote(request.args['q'])\n"
                      "def view():\n"
                      "    os.system('echo ' + quoted())\n"})
        self.assertEqual((v1, v2), ([], []))


class Instances(Case):
    WRAPPER = ("from flask import request\n"
               "class Wrapper:\n"
               "    def __init__(self, req):\n"
               "        self.req = req\n"
               "    def form(self, name):\n"
               "        return request.form.get(name)\n"
               "    def safe(self, name):\n"
               "        return 'bar'\n")

    def test_method_on_a_constructed_object(self):
        v1, v2 = self.both({
            "pkg/__init__.py": "", "pkg/web.py": self.WRAPPER,
            "app.py": "import os\n"
                      "import pkg.web\n"
                      "from pkg.web import Wrapper\n"
                      "from flask import request\n"
                      "def a():\n"
                      "    w = Wrapper(request)\n"
                      "    os.system(w.form('cmd'))\n"
                      "    os.system(w.safe('cmd'))\n"
                      "def b():\n"
                      "    w = pkg.web.Wrapper(request)\n"
                      "    os.system(w.form('cmd'))\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 7), ("app.py", 11)]))

    def test_parameter_typed_by_annotation(self):
        v1, v2 = self.both({
            "web.py": self.WRAPPER,
            "app.py": "import os\n"
                      "from web import Wrapper\n"
                      "def view(w: Wrapper, other):\n"
                      "    os.system(w.form('cmd'))\n"
                      "    os.system(other.form('cmd'))\n"})        # unknown class: not resolved
        self.assertEqual((v1, v2), ([], [("app.py", 4)]))

    def test_inherited_method(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Base:\n"
                      "    def run(self, cmd):\n"
                      "        os.system(cmd)\n"
                      "class Child(Base):\n"
                      "    pass\n"
                      "def view():\n"
                      "    Child().run(request.args['c'])\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 5)]))

    def test_same_method_name_on_two_classes_is_not_confused(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Shell:\n"
                      "    def run(self, cmd):\n"
                      "        os.system(cmd)\n"
                      "class Printer:\n"
                      "    def run(self, text):\n"
                      "        print(text)\n"
                      "def view():\n"
                      "    Printer().run(request.args['c'])\n"})
        self.assertEqual((v1, v2), ([], []))

    def test_object_returned_by_a_factory(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Shell:\n"
                      "    def run(self, cmd):\n"
                      "        os.system(cmd)\n"
                      "def make_shell():\n"
                      "    return Shell()\n"
                      "def typed() -> 'Shell':\n"
                      "    return registry['shell']\n"
                      "registry = {}\n"
                      "def view():\n"
                      "    make_shell().run(request.args['a'])\n"
                      "    s = typed()\n"
                      "    s.run(request.args['b'])\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 5)]))
        f = [f for f in self.run_engine("v2").findings if f.rule.id == "SAST-CMDI-001"]
        self.assertEqual(len(f), 1)                      # one sink line; both calls lead to it

    def test_call_graph_edges(self):
        edges = self.graph({
            "db.py": "class Base:\n"
                     "    def run(self, sql):\n"
                     "        return sql\n"
                     "class Repo(Base):\n"
                     "    def __init__(self, table):\n"
                     "        self.table = table\n"
                     "    def all(self):\n"
                     "        return self.run(self.table)\n",
            "app.py": "import db\n"
                      "def helper():\n"
                      "    return db.Repo('t').all()\n"
                      "def view():\n"
                      "    r = db.Repo('u')\n"
                      "    return helper(), r.run('x')\n"})
        self.assertEqual(edges, [
            "app.py:helper -> db.py:Repo.__init__",
            "app.py:helper -> db.py:Repo.all",
            "app.py:view -> app.py:helper",
            "app.py:view -> db.py:Base.run",
            "app.py:view -> db.py:Repo.__init__",
            "db.py:Repo.all -> db.py:Base.run",
        ])


class Fields(Case):
    REPO = ("class Repo:\n"
            "    def __init__(self, conn, table, note):\n"
            "        self.conn = conn\n"
            "        self.table = table\n"
            "        self.size = len(note)\n"
            "    def all(self):\n"
            "        return self.conn.execute('SELECT * FROM ' + self.table)\n"
            "    def count(self):\n"
            "        return self.conn.execute('SELECT count(*) FROM users')\n")

    def app(self, body):
        return {"db.py": self.REPO, "app.py": "from flask import request\nfrom db import Repo\n" + body}

    def test_constructor_argument_reaches_a_sink_in_another_method(self):
        v1, v2 = self.both(self.app("def view(conn):\n"
                                    "    r = Repo(conn, request.args['t'], 'n')\n"
                                    "    r.all()\n"))
        self.assertEqual((v1, v2), ([], [("db.py", 7)]))

    def test_receiver_can_be_a_temporary(self):
        v1, v2 = self.both(self.app("def view(conn):\n"
                                    "    Repo(conn, request.args['t'], 'n').all()\n"))
        self.assertEqual((v1, v2), ([], [("db.py", 7)]))

    def test_method_that_does_not_read_the_tainted_field_is_safe(self):
        v1, v2 = self.both(self.app("def view(conn):\n"
                                    "    Repo(conn, request.args['t'], 'n').count()\n"))
        self.assertEqual((v1, v2), ([], []))

    def test_argument_that_is_not_kept_does_not_taint_the_object(self):
        v1, v2 = self.both(self.app("def view(conn):\n"
                                    "    Repo(conn, 'users', request.args['n']).all()\n"))
        self.assertEqual((v1, v2), ([], []))

    def test_field_assigned_from_outside(self):
        v1, v2 = self.both(self.app("def view(conn):\n"
                                    "    r = Repo(conn, 'users', 'n')\n"
                                    "    r.all()\n"
                                    "    r.table = request.args['t']\n"
                                    "    r.all()\n"))
        self.assertEqual((v1, v2), ([], [("db.py", 7)]))

    def test_object_state_set_by_one_method_and_used_by_another(self):
        files = {"app.py": WEB +
                 "class Job:\n"
                 "    def __init__(self):\n"
                 "        self.cmd = 'ls'\n"
                 "    def load(self):\n"
                 "        self.cmd = request.args['cmd']\n"
                 "    def run(self):\n"
                 "        os.system(self.cmd)\n"
                 "def view():\n"
                 "    j = Job()\n"
                 "    %s"
                 "    j.run()\n"}
        clean = {k: v % "" for k, v in files.items()}
        loaded = {k: v % "j.load()\n" for k, v in files.items()}
        self.assertEqual(self.both(clean), ([], []))
        self.assertEqual(self.both(loaded), ([], [("app.py", 9)]))

    def test_alias_keeps_the_fields(self):
        v1, v2 = self.both(self.app("def view(conn):\n"
                                    "    r = Repo(conn, request.args['t'], 'n')\n"
                                    "    same = r\n"
                                    "    same.all()\n"))
        self.assertEqual((v1, v2), ([], [("db.py", 7)]))

    def test_method_calling_another_method_on_self(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Job:\n"
                      "    def handle(self):\n"
                      "        self.cmd = request.args['cmd']\n"
                      "        self.finish()\n"
                      "    def finish(self):\n"
                      "        self.run()\n"
                      "    def run(self):\n"
                      "        os.system(self.cmd)\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 10)]))

    def test_field_holding_another_object(self):
        v1, v2 = self.both({
            "db.py": self.REPO,
            "app.py": "from flask import request\n"
                      "from db import Repo\n"
                      "class Service:\n"
                      "    def __init__(self, conn):\n"
                      "        self.repo = Repo(conn, 'users', 'n')\n"
                      "    def export(self, table):\n"
                      "        self.repo.table = table\n"
                      "        return self.repo.all()\n"
                      "def view(conn):\n"
                      "    Service(conn).export(request.args['t'])\n"})
        self.assertEqual((v1, v2), ([], [("db.py", 7)]))

    def test_super_init_stores_the_field(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Base:\n"
                      "    def __init__(self, cmd):\n"
                      "        self.cmd = cmd\n"
                      "    def run(self):\n"
                      "        os.system(self.cmd)\n"
                      "class Child(Base):\n"
                      "    def __init__(self, cmd, label):\n"
                      "        super().__init__(cmd)\n"
                      "        self.label = label\n"
                      "def a():\n"
                      "    Child(request.args['c'], 'x').run()\n"
                      "def b():\n"
                      "    Child('ls', request.args['c']).run()\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 7)]))

    def test_object_with_a_tainted_field_passed_whole_is_still_tainted(self):
        # v1 treats Query(tainted) as tainted; v2 knows which field holds it and must not lose the flow
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Query:\n"
                      "    def __init__(self, text):\n"
                      "        self.text = text\n"
                      "def view(conn):\n"
                      "    conn.execute(str(Query(request.args['q'])))\n"})
        self.assertEqual((v1, v2), ([("app.py", 7)], [("app.py", 7)]))

    def test_value_handed_to_a_base_class_outside_the_project(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "class Command(str):\n"
                      "    def __init__(self, text):\n"
                      "        super().__init__(text)\n"
                      "def view():\n"
                      "    os.system(Command(request.args['c']))\n"})
        self.assertEqual((v1, v2), ([("app.py", 7)], [("app.py", 7)]))


class Depth(Case):
    def test_chain_of_five_helpers(self):
        chain = "".join(f"def l{i}(x):\n    return l{i + 1}(x)\n" for i in range(1, 5))
        v1, v2 = self.both({
            "app.py": WEB + chain +
                      "def l5(x):\n"
                      "    os.system(x)\n"
                      "def view():\n"
                      "    l1(request.args['q'])\n"})
        self.assertEqual((v1, v2), ([], [("app.py", 12)]))     # v1 stops after three rounds of summaries

    def test_mutual_recursion_terminates_and_flows(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "def even(n, x):\n"
                      "    return odd(n - 1, x) if n else x\n"
                      "def odd(n, x):\n"
                      "    return even(n - 1, x)\n"
                      "def view():\n"
                      "    os.system(even(3, request.args['q']))\n"})
        self.assertEqual(v2, [("app.py", 8)])
        self.assertEqual(v1, v2)

    def test_self_recursion(self):
        v1, v2 = self.both({
            "app.py": WEB +
                      "def walk(node, cmd):\n"
                      "    if node:\n"
                      "        walk(node.next, cmd)\n"
                      "    os.system(cmd)\n"
                      "def view():\n"
                      "    walk(None, request.args['q'])\n"})
        self.assertEqual((v1, v2), ([("app.py", 6)], [("app.py", 6)]))

    def test_dotted_module_path(self):
        v1, v2 = self.both({
            "pkg/__init__.py": "", "pkg/sub/__init__.py": "",
            "pkg/sub/shell.py": "import os\ndef run(cmd):\n    os.system(cmd)\n",
            "app.py": "import pkg.sub.shell\n"
                      "from flask import request\n"
                      "def view():\n"
                      "    pkg.sub.shell.run(request.args['c'])\n"})
        self.assertEqual((v1, v2), ([], [("pkg/sub/shell.py", 3)]))

    def test_standard_library_name_is_not_mistaken_for_a_project_module(self):
        v1, v2 = self.both({
            "path.py": "import os\ndef join(a, b):\n    os.system(a + b)\n",
            "app.py": "import os.path\n"
                      "from flask import request\n"
                      "def view():\n"
                      "    return os.path.join('/srv', request.args['f'])\n"})
        self.assertEqual((v1, v2), ([], []))


if __name__ == "__main__":
    unittest.main()
