"""scripts/import_codeql_models.py: CodeQL models-as-data -> OpenSAST Java/C# packs."""
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import import_codeql_models as imp  # noqa: E402
from opensast.packs import java_model  # noqa: E402

JAVA = """{
  "extensions": [
    {
      "addsTo": {"pack": "codeql/java-all", "extensible": "sinkModel"},
      "data": [
        // a comment, as CodeQL's JSON files allow
        ["com.acme.db", "Db", true, "raw", "(String)", "", "Argument[0]", "sql-injection", "manual"],
        ["com.acme.db", "Db", true, "raw", "(int,String)", "", "Argument[1]", "sql-injection", "manual"],
        ["com.acme.db", "Db", true, "Db", "(String)", "", "Argument[0..1]", "request-forgery", "manual"],
        ["com.acme.db", "Db", true, "close", "", "", "Argument[this]", "sql-injection", "manual"],
        ["com.acme.db", "Db", true, "gen", "", "", "Argument[0]", "sql-injection", "df-generated"],
        ["com.acme.db", "Db$Inner", true, "run", "", "", "Argument[0]", "sql-injection", "manual"],
        ["com.acme.db", "Db", true, "pw", "", "", "Argument[0]", "credentials-password", "manual"],
        ["java.sql", "Statement", true, "executeQuery", "", "", "Argument[0]", "sql-injection", "manual"],
      ]
    },
    {
      "addsTo": {"pack": "codeql/java-all", "extensible": "sourceModel"},
      "data": [
        ["com.acme.web", "Req", true, "param", "", "", "ReturnValue", "remote", "manual"],
        ["com.acme.web", "Req", true, "env", "", "", "ReturnValue", "environment", "manual"],
        ["com.acme.web", "Req", true, "onData", "", "", "Parameter[0]", "remote", "manual"]
      ]
    }
  ]
}
"""

CSHARP = """extensions:
  - addsTo:
      pack: codeql/csharp-all
      extensible: sinkModel
    data:
      - ["Acme.Data", "Cmd", False, "set_Text", "(System.String)", "", "Argument[0]", "sql-injection", "manual"]
      - ["Acme.Data", "Cmd<T>", False, "Cmd", "(System.String)", "", "Argument[0]", "sql-injection", "manual"]
"""


class CodeqlImport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        for lang, name, text in (("java", "acme.model.json", JAVA), ("csharp", "Acme.model.yml", CSHARP)):
            d = os.path.join(self.tmp, "codeql", lang, "ql", "lib", "ext")
            os.makedirs(d)
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write(text)

    def test_java_rows_map_merge_and_skip(self):
        sinks, sources, _props, skipped, _n = imp.convert(os.path.join(self.tmp, "codeql"), "java")
        self.assertEqual(sinks[("com.acme", "com.acme.db.Db", "sql")], {("raw", 0), ("raw", 1)})   # overloads merged
        self.assertEqual(sinks[("com.acme", "com.acme.db.Db", "ssrf")], {("<init>", 0), ("<init>", 1)})
        self.assertEqual(sources[("com.acme.web.Req", "param")], ("com.acme", "remote"))
        self.assertEqual(sources[("com.acme.web.Req", "env")], ("com.acme", "environment"))
        for key in ("sink input Argument[this]", "sinkModel: machine-generated", "sinkModel: nested type",
                    "sink kind credentials-password", "source output Parameter"):
            self.assertEqual(skipped[key], 1, key)

    def test_written_packs_load_and_skip_builtin_entries(self):
        out = os.path.join(self.tmp, "out")
        for lang in ("java", "csharp"):
            sinks, sources, props, _s, _n = imp.convert(os.path.join(self.tmp, "codeql"), lang)
            imp.write(out, lang, "abc123", sinks, sources, props, imp.existing(lang))
        java = java_model.load([os.path.join(out, "java")], builtin=False, language="java")
        self.assertEqual({s.args for s in java.sinks[("com.acme.db.Db", "raw")]}, {(0, 1)})
        self.assertNotIn(("java.sql.Statement", "executeQuery"), java.sinks)   # the built-in jdbc pack has it
        self.assertIn(("com.acme.web.Req", "env"), java.local)
        self.assertNotIn(("com.acme.web.Req", "param"), java.local)
        cs = java_model.load([os.path.join(out, "csharp")], builtin=False, language="csharp")
        self.assertIn(("Acme.Data.Cmd", "Text"), cs.sinks)                      # set_Text -> property Text
        self.assertIn(("Acme.Data.Cmd", "<init>"), cs.sinks)                    # Cmd<T> constructor
        with open(os.path.join(out, "java", "codeql-com-acme.toml"), encoding="utf-8") as fh:
            self.assertIn("abc123 (MIT licence", fh.read())


if __name__ == "__main__":
    unittest.main()
