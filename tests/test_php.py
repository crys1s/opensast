"""PHP engine on tree-sitter (``--engine php=treesitter``): the PHP packs, superglobals,
functions and classes, PHP's checks and conversions, quoting context, and how it slots into
a scan. Pack tests run everywhere; the rest need the optional extra
(pip install 'opensast[php]')."""
import os
import re
import shutil
import tempfile
import textwrap
import unittest

from opensast import packs
from opensast import rules
from opensast.engine import ScanOptions, parse_engines, scan
from opensast.packs import php_model

try:
    import tree_sitter  # noqa: F401
    import tree_sitter_php  # noqa: F401
    HAVE_TS = True
except ImportError:
    HAVE_TS = False
needs_ts = unittest.skipUnless(HAVE_TS, "needs the php extra: pip install 'opensast[php]'")


class Packs(unittest.TestCase):
    def test_builtin_php_packs_load(self):
        m = php_model.load()
        self.assertEqual(sorted(p.split(" ")[0] for p in m.packs), ["data", "laravel", "web"])
        self.assertIn(("<php>", "mysqli_query"), m.sinks)
        self.assertIn(("mysqli", "query"), m.sinks)
        self.assertIn("_GET", m.superglobals)
        self.assertTrue(m.superglobals["_SESSION"].local)
        self.assertIn("REQUEST_URI", m.superglobals["_SERVER"].keys)

    def test_bad_php_packs_are_rejected(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for body, msg in (('[[sink]]\nfunctions = ["f"]\ntypes = ["t"]\nmethods = ["m"]\ncategory = "sql"\n', "either"),
                          ('[[superglobal]]\nnames = ["_X"]\n', "names"),
                          ('[[sink]]\nfunctions = ["f"]\ncategory = "nope"\n', "unknown category")):
            path = os.path.join(d, "p.toml")
            with open(path, "w") as fh:
                fh.write('[pack]\nname = "p"\nlanguage = "php"\n' + body)
            with self.assertRaises(packs.ModelError) as cm:
                php_model.load([path], builtin=False)
            self.assertIn(msg, str(cm.exception))

    def test_engine_flag(self):
        self.assertEqual(parse_engines(["php=treesitter"]), {"php": "treesitter"})


@needs_ts
class Engine(unittest.TestCase):
    def scan(self, src, local=False, extra=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        files = {"a.php": src, **(extra or {})}
        for name, text in files.items():
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(text))
        res = scan(d, ScanOptions(engines={"php": "treesitter"}, scan_secrets=False, local_sources=local))
        self.assertEqual([e for e in res.errors if e["kind"] == "error"], [])
        return sorted((f.rule.id, f.line) for f in res.findings if f.rule.id.split("-")[-1] == "001")

    def test_a_record_looked_up_by_a_request_id_is_not_request_data(self):
        got = self.scan("""            <?php
            function show() {
                $folder = Folder::find($_GET['id']);
                for ($i = 0; $i < intval($folder->size); $i++) { echo 1; }
                $n = intval($_GET['n']);
                for ($j = 0; $j < $n; $j++) { echo 2; }
            }
            """)
        self.assertEqual([x for x in got if x[0] == "SAST-DOS-001"], [("SAST-DOS-001", 6)])

    def test_sinks_sanitisers_and_checks(self):
        got = self.scan("""\
            <?php
            $t = $_GET['UserData'];
            $conn = mysqli_connect('h', 'u', 'p');
            mysqli_query($conn, "SELECT * FROM u WHERE n='" . $t . "'");
            $conn->query("SELECT * FROM u WHERE id=" . intval($t));
            echo "Hello " . htmlspecialchars($t);
            echo "Hello $t";
            mysqli_query($conn, sprintf("SELECT * FROM u WHERE id=%d", $t));
            mysqli_query($conn, sprintf("SELECT * FROM u WHERE n='%s'", $t));
            system("ls " . $t);
            if (in_array($t, array('a', 'b'), true)) { system("ls " . $t); }
            if (preg_match('/^[a-zA-Z0-9]+$/', $t) == 1) { system("ls " . $t); }
            include($t . '.php');
            system("ls " . preg_replace('/[^a-z0-9]/i', '', $t));
            echo (int)$t;
            header("Location: " . $t);
            echo $_SERVER['DOCUMENT_ROOT'];
            system("ls " . filter_var($t, FILTER_VALIDATE_INT));
            $a = ['k' => $t, 'safe' => 'x'];
            echo $a['safe'];
            echo $a['k'];
            $t2 = $_POST['p']; $t2 += 0; echo $t2;
            ?>
            <p><?= $t ?></p>
            """)
        self.assertEqual(got, [("SAST-CMDI-001", 10), ("SAST-INCL-001", 13), ("SAST-REDIR-001", 16),
                               ("SAST-SQLI-001", 4), ("SAST-SQLI-001", 9), ("SAST-XSS-001", 7),
                               ("SAST-XSS-001", 21), ("SAST-XSS-001", 24)])

    def test_heredoc_and_nowdoc_output_contexts(self):
        # E3: heredocs interpolate like double-quoted strings (nowdocs do not), and the URL and
        # <script> contexts where an HTML escaper does not help apply inside them too
        got = self.scan("""\
            <?php
            $n = $_GET['n'];
            $safe = htmlspecialchars($_GET['n']);
            echo <<<EOT
            <p>Hello {$n}</p>
            EOT;
            echo <<<EOT
            <a href="{$safe}">link</a>
            EOT;
            echo <<<EOT
            <script>var z = {$safe};</script>
            EOT;
            echo <<<EOT
            <script>var s = '{$safe}';</script>
            EOT;
            echo <<<'EOT'
            <p>{$n}</p>
            EOT;
            echo <<<EOT
            <p>Hello {$safe}</p>
            EOT;
            """)
        self.assertEqual(got, [("SAST-XSS-001", 4), ("SAST-XSS-001", 7), ("SAST-XSS-001", 10)])

    def test_escaping_only_protects_inside_quotes(self):
        got = self.scan("""\
            <?php
            $e = mysql_real_escape_string($_GET['x']);
            mysql_query("SELECT * FROM u WHERE n='" . $e . "'");
            mysql_query("SELECT * FROM u WHERE id=" . $e);
            mysql_query(sprintf("SELECT * FROM u WHERE n='%s'", $e));
            $q = "SELECT * FROM u WHERE n=\\"$e\\"";
            mysql_query($q);
            header("Location: '" . $e . "'");
            """)
        self.assertEqual(got, [("SAST-REDIR-001", 8), ("SAST-SQLI-001", 4)])

    def test_functions_objects_and_out_parameters(self):
        files = {"lib/f.php": """\
            <?php
            function run($x) { return shell_exec("cat " . $x); }
            """}
        got = self.scan("""\
            <?php
            run($_GET['f']);
            class Input { private $input; public function getInput() { return $this->input; }
              public function __construct() { $this->input = $_GET['UserData']; } }
            $temp = new Input(); $v = $temp->getInput();
            mysql_query("SELECT " . $v);
            preg_match('/(.*)/', $_GET['m'], $m);
            system("ls " . $m[1]);
            $list = array(); $list[] = 'safe'; $list[] = $_GET['l']; $list[] = 'safe';
            system("ls " . $list[0]);
            system("ls " . $list[1]);
            """, extra=files)
        self.assertEqual(got, [("SAST-CMDI-001", 2), ("SAST-CMDI-001", 8), ("SAST-CMDI-001", 11),
                               ("SAST-SQLI-001", 6)])

    def test_local_sources_only_with_the_flag(self):
        src = """\
            <?php
            exec("cat /tmp/x", $out);
            mysql_query("SELECT " . $out[0]);
            mysql_query("SELECT " . $_SESSION['k']);
            """
        self.assertEqual(self.scan(src), [])
        self.assertEqual(self.scan(src, local=True), [("SAST-SQLI-001", 3), ("SAST-SQLI-001", 4)])


PROBES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probes", "php")
EXPECT = re.compile(r"expect:\s*([A-Z0-9\-, ]+)")


@unittest.skipUnless(HAVE_TS, "needs tree-sitter-php")
class Probes(unittest.TestCase):
    """For each topic under tests/probes/php (checks, include, session, ...): every ``expect:``
    line under <topic>/vulnerable is reported on that line, and nothing else of the rules the
    topic tests; <topic>/safe has none of them. Each folder is scanned as one project, so
    includes and session values between its files are followed."""

    def findings(self, folder, wanted_rules):
        res = scan(folder, ScanOptions(engines={"php": "treesitter"}, scan_secrets=False))
        self.assertEqual([e for e in res.errors if e["kind"] == "error"], [])
        return {(os.path.relpath(f.file if os.path.isabs(f.file) else os.path.join(folder, f.file), folder)
                 .replace(os.sep, "/"), f.line, f.rule.id) for f in res.findings if f.rule.id in wanted_rules}

    @staticmethod
    def expected(folder):
        want = set()
        for dirpath, _dirs, files in os.walk(folder):
            for name in sorted(files):
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, folder).replace(os.sep, "/")
                with open(path, encoding="utf-8") as fh:
                    for n, line in enumerate(fh, 1):
                        m = EXPECT.search(line)
                        want |= {(rel, n, r) for r in (m.group(1).replace(",", " ").split() if m else [])}
        return want

    def topics(self):
        out = sorted(t for t in os.listdir(PROBES) if os.path.isdir(os.path.join(PROBES, t, "vulnerable")))
        self.assertTrue(out)
        return out

    def test_vulnerable_probes_are_reported(self):
        for topic in self.topics():
            with self.subTest(topic=topic):
                folder = os.path.join(PROBES, topic, "vulnerable")
                want = self.expected(folder)
                self.assertTrue(want)
                self.assertEqual(self.findings(folder, {r for _f, _l, r in want}), want)

    def test_safe_probes_are_clean(self):
        for topic in self.topics():
            with self.subTest(topic=topic):
                tested = {r for _f, _l, r in self.expected(os.path.join(PROBES, topic, "vulnerable"))}
                self.assertEqual(self.findings(os.path.join(PROBES, topic, "safe"), tested), set())

    def test_a_finding_names_every_file_its_input_can_come_from(self):
        res = scan(os.path.join(PROBES, "include", "vulnerable"),
                   ScanOptions(engines={"php": "treesitter"}, scan_secrets=False))
        incl = [f for f in res.findings if f.rule.id == "SAST-INCL-001"]
        self.assertEqual(len(incl), 1)
        files = {os.path.basename(incl[0].trace[0].file)} | \
            {os.path.basename(p) for p in incl[0].to_dict().get("other_sources", [])}
        self.assertEqual(files, {"low.php", "medium.php"})

if __name__ == "__main__":
    unittest.main()
