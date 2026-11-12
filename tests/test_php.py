"""PHP engine on tree-sitter (``--engine php=treesitter``): the PHP packs, superglobals,
functions and classes, PHP's checks and conversions, quoting context, and how it slots into
a scan. Pack tests run everywhere; the rest need the optional extra
(pip install 'opensast[php]')."""
import os
import shutil
import tempfile
import textwrap
import unittest

from opensast import packs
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


if __name__ == "__main__":
    unittest.main()
