"""Engine v2: constant propagation, infeasible branches, checks that sanitise, and per-key
containers. Most cases are shapes OWASP Benchmark Python uses to plant false positives.

``self.both(body)`` scans a Flask view with both engines and returns the lines of command-
injection findings (relative to the view) for v1 and for v2.
"""
import os
import shutil
import sys
import tempfile
import unittest

from opensast.engine import ScanOptions, scan

HEADER = ("import os\n"
          "import pathlib\n"
          "from flask import Flask, request\n"
          "app = Flask(__name__)\n\n"
          "@app.route('/a')\n"
          "def view():\n"
          "    param = request.args['p']\n")


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def both(self, body: str, rule: str = "SAST-CMDI-001"):
        with open(os.path.join(self.dir, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(HEADER + body)
        offset = HEADER.count("\n")
        out = []
        for engine in ("v1", "v2"):
            result = scan(self.dir, ScanOptions(scan_secrets=False, engines={"python": engine}))
            self.assertEqual([e for e in result.errors if e.get("kind") == "error"], [], engine)
            out.append(sorted(f.line - offset for f in result.findings if f.rule.id == rule))
        return tuple(out)


class InfeasibleBranches(Case):
    def test_arithmetic_condition_that_is_never_true(self):
        self.assertEqual(self.both("    num = 86\n"
                                   "    if 7 * 42 - num > 200:\n"
                                   "        bar = 'safe'\n"
                                   "    else:\n"
                                   "        bar = param\n"
                                   "    os.system(bar)\n"
                                   "    num = 106\n"
                                   "    if 7 * 42 - num > 200:\n"
                                   "        bar = 'safe'\n"
                                   "    else:\n"
                                   "        bar = param\n"
                                   "    os.system(bar)\n"),
                         ([6, 12], [12]))        # 294 - 86 > 200 is true (safe); 294 - 106 is not

    def test_conditional_expression(self):
        self.assertEqual(self.both("    num = 106\n"
                                   "    bar = 'safe' if 7 * 18 + num > 200 else param\n"
                                   "    os.system(bar)\n"
                                   "    bar = 'safe' if 7 * 18 + num < 200 else param\n"
                                   "    os.system(bar)\n"),
                         ([3, 5], [5]))

    def test_substring_test_on_a_constant(self):
        self.assertEqual(self.both("    test = 'This should never happen'\n"
                                   "    if 'should' not in test:\n"
                                   "        bar = param\n"
                                   "    else:\n"
                                   "        bar = 'safe'\n"
                                   "    os.system(bar)\n"),
                         ([6], []))

    @unittest.skipIf(sys.version_info < (3, 10), "match statements need Python 3.10")
    def test_match_on_a_constant(self):
        self.assertEqual(self.both("    guess = 'ABC'[1]\n"
                                   "    match guess:\n"
                                   "        case 'A':\n"
                                   "            bar = param\n"
                                   "        case 'B':\n"
                                   "            bar = 'bob'\n"
                                   "        case 'C' | 'D':\n"
                                   "            bar = param\n"
                                   "        case _:\n"
                                   "            bar = param\n"
                                   "    os.system(bar)\n"
                                   "    match 'ABC'[0]:\n"
                                   "        case 'A':\n"
                                   "            bar = param\n"
                                   "        case _:\n"
                                   "            bar = 'bob'\n"
                                   "    os.system(bar)\n"),
                         ([11, 17], [17]))

    def test_unknown_condition_keeps_both_sides(self):
        self.assertEqual(self.both("    if os.environ.get('X'):\n"
                                   "        bar = param\n"
                                   "    else:\n"
                                   "        bar = 'safe'\n"
                                   "    os.system(bar)\n"),
                         ([5], [5]))

    def test_variable_that_changes_in_a_loop_is_not_a_constant(self):
        self.assertEqual(self.both("    n = 0\n"
                                   "    bar = 'safe'\n"
                                   "    for _ in range(3):\n"
                                   "        if n == 2:\n"
                                   "            bar = param\n"
                                   "        n = n + 1\n"
                                   "    os.system(bar)\n"),
                         ([7], [7]))

    def test_sink_in_dead_branch_is_not_reported(self):
        self.assertEqual(self.both("    debug = False\n"
                                   "    if debug:\n"
                                   "        os.system(param)\n"),
                         ([3], []))


class Checks(Case):
    def test_dot_dot_check_with_early_return(self):
        self.assertEqual(self.both("    if '../' in param:\n"
                                   "        return 'no'\n"
                                   "    return open(f'files/{param}').read()\n", rule="SAST-PATH-001"),
                         ([3], []))

    def test_check_without_return_does_not_sanitise(self):
        self.assertEqual(self.both("    if '../' in param:\n"
                                   "        print('suspicious')\n"
                                   "    return open(f'files/{param}').read()\n", rule="SAST-PATH-001"),
                         ([3], [3]))

    def test_dot_dot_check_does_not_make_a_command_safe(self):
        self.assertEqual(self.both("    if '../' in param:\n"
                                   "        return 'no'\n"
                                   "    os.system(param)\n"),
                         ([3], [3]))

    def test_containment_check_after_resolve(self):
        self.assertEqual(self.both("    base = pathlib.Path('files')\n"
                                   "    p = (base / param).resolve()\n"
                                   "    if not str(p).startswith(str(base)):\n"
                                   "        return 'no'\n"
                                   "    return p.read_text()\n", rule="SAST-PATH-001"),
                         ([5], []))

    def test_containment_check_without_resolve_is_not_enough(self):
        self.assertEqual(self.both("    base = pathlib.Path('files')\n"
                                   "    p = base / param\n"
                                   "    if not str(p).startswith(str(base)):\n"
                                   "        return 'no'\n"
                                   "    return p.read_text()\n", rule="SAST-PATH-001"),
                         ([5], [5]))

    def test_allow_list(self):
        self.assertEqual(self.both("    if param in ('ls', 'pwd'):\n"
                                   "        os.system(param)\n"
                                   "    if param == 'whoami':\n"
                                   "        os.system(param)\n"
                                   "    os.system(param)\n"),
                         ([2, 4, 5], [5]))

    def test_character_class_check(self):
        self.assertEqual(self.both("    if not param.isalnum():\n"
                                   "        return 'no'\n"
                                   "    os.system('echo ' + param)\n"),
                         ([3], []))

    def test_apostrophe_check_protects_xpath_only(self):
        body = ("    import lxml.etree\n"
                "    if \"'\" in param:\n"
                "        return 'no'\n"
                "    root = lxml.etree.parse('e.xml')\n"
                "    root.xpath(f\"/E[@id='{param}']\")\n"
                "    os.system(param)\n")
        self.assertEqual(self.both(body, rule="SAST-XPATH-001"), ([5], []))
        self.assertEqual(self.both(body), ([6], [6]))


    def test_allowed_host_check_on_a_parsed_url(self):
        body = ("    from urllib.parse import urlparse\n"
                "    from flask import redirect\n"
                "    url = urlparse(param)\n"
                "    if url.netloc not in ['example.com'] or url.scheme != 'https':\n"
                "        return 'no'\n"
                "    return redirect(param)\n")
        self.assertEqual(self.both(body, rule="SAST-REDIR-001"), ([6], []))

    def test_or_condition_without_the_host_check_does_not_sanitise(self):
        body = ("    from urllib.parse import urlparse\n"
                "    from flask import redirect\n"
                "    url = urlparse(param)\n"
                "    if url.scheme != 'https' or not param:\n"
                "        return 'no'\n"
                "    return redirect(param)\n")
        self.assertEqual(self.both(body, rule="SAST-REDIR-001"), ([6], [6]))

    def test_escaping_the_quote_protects_xpath(self):
        body = ("    import lxml.etree\n"
                "    root = lxml.etree.parse('e.xml')\n"
                "    safe = param.replace(\"'\", '&apos;')\n"
                "    other = param.replace('a', 'b')\n"
                "    root.xpath(\"/E[@id='\" + safe + \"']\")\n"
                "    root.xpath(\"/E[@id='\" + other + \"']\")\n")
        self.assertEqual(self.both(body, rule="SAST-XPATH-001"), ([5, 6], [6]))


class Containers(Case):
    def test_dict_reads_the_safe_key(self):
        self.assertEqual(self.both("    m = {}\n"
                                   "    m['a'] = 'safe'\n"
                                   "    m['b'] = param\n"
                                   "    os.system(m['a'])\n"
                                   "    os.system(m['b'])\n"
                                   "    os.system(m.get('a'))\n"
                                   "    os.system(m.get('b', 'x'))\n"
                                   "    os.system(' '.join(m.values()))\n"),
                         ([4, 5, 6, 7, 8], [5, 7, 8]))

    def test_dict_display(self):
        self.assertEqual(self.both("    m = {'a': 'safe', 'b': param}\n"
                                   "    os.system(m['a'])\n"
                                   "    os.system(m['b'])\n"),
                         ([2, 3], [3]))

    def test_unknown_key_reads_everything(self):
        self.assertEqual(self.both("    m = {'a': 'safe', 'b': param}\n"
                                   "    k = os.environ['K']\n"
                                   "    os.system(m[k])\n"),
                         ([3], [3]))

    def test_store_under_an_unknown_key_taints_every_key(self):
        self.assertEqual(self.both("    m = {'a': 'safe'}\n"
                                   "    m[os.environ['K']] = param\n"
                                   "    os.system(m['a'])\n"),
                         ([3], [3]))

    def test_list_append_and_pop(self):
        self.assertEqual(self.both("    lst = []\n"
                                   "    lst.append('safe')\n"
                                   "    lst.append(param)\n"
                                   "    lst.append('moresafe')\n"
                                   "    lst.pop(0)\n"
                                   "    os.system(lst[0])\n"
                                   "    os.system(lst[1])\n"
                                   "    os.system(lst[-1])\n"),
                         ([], [6]))               # v1 never sees append() put data in the list

    def test_list_mutated_in_an_unknown_way_is_tainted_as_a_whole(self):
        self.assertEqual(self.both("    lst = ['safe', 'also safe']\n"
                                   "    lst.extend([param])\n"
                                   "    lst.sort()\n"
                                   "    os.system(lst[0])\n"),
                         ([], [4]))

    def test_configparser_option(self):
        self.assertEqual(self.both("    import configparser\n"
                                   "    conf = configparser.ConfigParser()\n"
                                   "    conf.add_section('s')\n"
                                   "    conf.set('s', 'keyA', 'a-Value')\n"
                                   "    conf.set('s', 'keyB', param)\n"
                                   "    os.system(conf.get('s', 'keyA'))\n"
                                   "    os.system(conf.get('s', 'keyB'))\n"),
                         ([], [7]))

    def test_header_tuple_in_make_response_is_not_the_body(self):
        body = ("    from flask import make_response\n"
                "    r1 = make_response(('ok', {'X-Value': param}))\n"
                "    r2 = make_response((param, {'X-Value': 'ok'}))\n"
                "    return r1, r2\n")
        self.assertEqual(self.both(body, rule="SAST-XSS-001"), ([2, 3], [3]))


class OutboundResponses(Case):
    """Probe 6.1: a requests response stored in a variable named `req` is not user input."""

    def test_response_named_req(self):
        self.assertEqual(self.both("    import requests\n"
                                   "    req = requests.get('https://api.example.com/cmd')\n"
                                   "    os.system(req.json()['cmd'])\n"
                                   "    os.system(req.text)\n"
                                   "    with requests.Session() as session:\n"
                                   "        req = session.get('https://x')\n"
                                   "        os.system(req.text)\n"
                                   "    os.system(param)\n"),
                         ([3, 4, 7, 8], [8]))

    def test_a_local_named_request_shadows_flask_request(self):
        # Assigning `request` anywhere in a function makes it local everywhere in it (Python
        # scoping), so this whole function never reads flask.request.
        with open(os.path.join(self.dir, "app.py"), "w", encoding="utf-8") as fh:
            fh.write("import os, requests\nfrom flask import request\n"
                     "def poll(session: requests.Session):\n"
                     "    request = session.get('https://x')\n"
                     "    os.system(request.text)\n")
        for engine, want in (("v1", [5]), ("v2", [])):
            result = scan(self.dir, ScanOptions(scan_secrets=False, engines={"python": engine}))
            self.assertEqual([f.line for f in result.findings if f.rule.id == "SAST-CMDI-001"], want, engine)

    def test_the_real_request_is_still_a_source(self):
        self.assertEqual(self.both("    req = request\n"
                                   "    os.system(req.args['x'])\n"),
                         ([2], [2]))


if __name__ == "__main__":
    unittest.main()
