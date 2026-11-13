"""C# engine on tree-sitter (``--engine csharp=treesitter``): the C# packs, lowering, names,
properties, entry points, and how it slots into a scan. Pack tests run everywhere; the rest
need the optional extra (pip install 'opensast[csharp]')."""
import os
import shutil
import tempfile
import textwrap
import unittest

from opensast.engine import ScanOptions, parse_engines, scan
from opensast.packs import java_model

try:
    import tree_sitter  # noqa: F401
    import tree_sitter_c_sharp  # noqa: F401
    HAVE_TS = True
except ImportError:
    HAVE_TS = False
needs_ts = unittest.skipUnless(HAVE_TS, "needs the csharp extra: pip install 'opensast[csharp]'")


class Packs(unittest.TestCase):
    def test_builtin_csharp_packs_load(self):
        m = java_model.load(language="csharp")
        own = sorted(p.split(" ")[0] for p in m.packs if not p.startswith("codeql-"))   # CodeQL packs: THIRD_PARTY.md
        self.assertEqual(own, ["ado", "aspnet", "lang", "system"])
        self.assertEqual(sorted(p.split(" ")[0] for p in java_model.load(language="csharp", codeql=False).packs), own)
        self.assertIn(("System.Web.HttpRequest", "QueryString"), m.sources)
        self.assertIn(("System.Data.IDbCommand", "CommandText"), m.sinks)
        self.assertIn(("System.Console", "ReadLine"), m.local)

    def test_command_subtypes(self):
        anc = java_model.load(language="csharp").ancestors("MySql.Data.MySqlClient.MySqlCommand")
        self.assertIn("System.Data.IDbCommand", anc)

    def test_engine_flag(self):
        self.assertEqual(parse_engines(["csharp=treesitter"]), {"csharp": "treesitter"})


@needs_ts
class Engine(unittest.TestCase):
    def scan(self, files, local=False):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for name, src in files.items():
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(src))
        res = scan(d, ScanOptions(engines={"csharp": "treesitter"}, scan_secrets=False, local_sources=local))
        self.assertEqual([e for e in res.errors if e["kind"] == "error"], [])
        return {(f.rule.id, f.line) for f in res.findings if f.rule.id.endswith("-001") and f.file.endswith(".cs")}

    def test_mvc_controller(self):
        got = self.scan({"C.cs": """\
            using System.Data.SqlClient;
            using System.Web;
            using System.Web.Mvc;
            namespace App {
              public class UsersController : Controller {
                private const string Safe = "constant";
                public ActionResult Find(string name, int id) {
                  var conn = new SqlConnection("cs");
                  var cmd = new SqlCommand("SELECT * FROM u WHERE n='" + name + "'", conn);
                  var cmd2 = conn.CreateCommand();
                  cmd2.CommandText = $"SELECT * FROM u WHERE id={id}";
                  cmd2.CommandText = "SELECT * FROM u WHERE n='" + Helper.Clean(name) + "'";
                  var q = Request.QueryString["q"];
                  Response.Write("<b>" + q + "</b>");
                  Response.Write(HttpUtility.HtmlEncode(q));
                  System.Diagnostics.Process.Start("cmd.exe", "/c dir " + q);
                  var p = new System.Diagnostics.Process();
                  p.StartInfo.Arguments = q;
                  System.IO.File.ReadAllText("/data/" + q);
                  System.IO.File.ReadAllText("/data/" + System.IO.Path.GetFileName(q));
                  string s = 7 * 18 + 106 > 200 ? Safe : q;
                  Response.Write(s);
                  var list = new System.Collections.Generic.List<string>();
                  list.Add("safe"); list.Add(q); list.RemoveAt(0);
                  Response.Write(list[0]);
                  return Redirect(q);
                }
              }
              static class Helper { public static string Clean(string x) { return x.Trim(); } }
            }
            """})
        self.assertEqual(sorted(got), [("SAST-CMDI-001", 16), ("SAST-CMDI-001", 18), ("SAST-PATH-001", 19),
                                       ("SAST-REDIR-001", 26), ("SAST-SQLI-001", 9), ("SAST-SQLI-001", 12),
                                       ("SAST-XSS-001", 14), ("SAST-XSS-001", 25)])

    def test_locals_are_block_scoped(self):
        got = self.scan({"M.cs": """\
            using System; using System.IO; using System.Diagnostics;
            class M { static void Main(string[] args) {
              string t = null;
              var process = new Process();
              using (StreamReader reader = process.StandardOutput) { t = reader.ReadToEnd(); }
              MySqlDataReader reader = null;
              Process.Start("sh", t);
            } }
            """}, local=True)
        self.assertEqual(got, {("SAST-CMDI-001", 7)})

    def test_arguments_are_local_sources(self):
        files = {"M.cs": """\
            class M { public static void Main(string[] args) {
              string[] arr = new string[4];
              arr[3] = args[0];
              string v = null;
              foreach (string x in arr) { if (x != null) { v = x; } }
              System.Diagnostics.Process.Start("sh", "-c 'ls " + v + "'");
            } }
            """}
        self.assertEqual(self.scan(files), set())
        self.assertEqual(self.scan(files, local=True), {("SAST-CMDI-001", 6)})

    def test_object_state_and_duplicate_class_names(self):
        holder = """\
            namespace N {
              class Holder {
                string v;
                public Holder(string s) { v = s; }
                public string Get() { return v; }
              }
            }
            """
        got = self.scan({
            "a/Main.cs": """\
                namespace N { class Main1 { static void Main(string[] args) {
                  var h = new Holder(args[0]);
                  System.Diagnostics.Process.Start("sh", h.Get());
                } } }
                """,
            "a/Holder.cs": holder,
            "b/Holder.cs": holder.replace("return v;", 'return "constant";'),
        }, local=True)
        self.assertEqual(got, {("SAST-CMDI-001", 3)})


if __name__ == "__main__":
    unittest.main()
