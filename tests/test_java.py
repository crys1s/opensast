"""Java engine on tree-sitter (``--engine java=treesitter``, phase 4): the Java packs, lowering to
the IL, type-aware sources and sinks, project-method summaries, and how it slots into a scan.

The pack tests run everywhere; the rest need the optional extra (pip install 'opensast[java]')
and are skipped without it."""
import os
import shutil
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from opensast import packs
from opensast.engine import ScanOptions, parse_engines, scan
from opensast.packs import java_model

try:
    import tree_sitter  # noqa: F401
    import tree_sitter_java  # noqa: F401
    HAVE_TS = True
except ImportError:
    HAVE_TS = False
needs_ts = unittest.skipUnless(HAVE_TS, "needs the java extra: pip install 'opensast[java]'")

SERVLET_IMPORTS = """\
package org.x;
import java.io.IOException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
"""


def write(root, files):
    for name, text in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent(text))


def servlet(body, extra=""):
    """A servlet whose doPost body is ``body``, with ``param`` read from the request."""
    return SERVLET_IMPORTS + textwrap.dedent("""\
        public class T extends javax.servlet.http.HttpServlet {
          public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
            String param = request.getParameter("x");
        %s
          }
        %s
        }
        """) % (textwrap.indent(textwrap.dedent(body), "    "), textwrap.indent(textwrap.dedent(extra), "  "))


class Packs(unittest.TestCase):
    def test_builtin_java_packs_load(self):
        m = java_model.default()
        # OpenSAST's own packs; codeql-* and fsb-* are generated from CodeQL and find-sec-bugs (THIRD_PARTY.md)
        own = [p for p in m.packs if not p.startswith(("codeql-", "fsb-"))]
        self.assertEqual(len(own), 12)                                  # 9 + el-deser-templates, resources, xml
        no_codeql = java_model.load(codeql=False).packs
        self.assertFalse([p for p in no_codeql if p.startswith("codeql-")])
        self.assertGreater(len(m.packs), len(no_codeql))
        self.assertIn(("java.sql.Statement", "executeQuery"), m.sinks)
        self.assertIn(("javax.servlet.ServletRequest", "getParameter"), m.sources)
        self.assertIn("RequestParam", m.param_sources)

    def test_supertypes_come_from_the_packs(self):
        anc = java_model.default().ancestors("java.sql.CallableStatement")
        self.assertEqual(anc[:3], ["java.sql.CallableStatement", "java.sql.PreparedStatement", "java.sql.Statement"])

    def test_each_loader_skips_the_other_languages_packs(self):
        both = [packs.PACK_DIR, java_model.PACK_DIR]
        self.assertEqual(len(packs.load(both, builtin=False).packs), len(packs.load().packs))
        self.assertEqual(len(java_model.load(both, builtin=False).packs), len(java_model.load(codeql=False).packs))

    def test_a_bad_java_pack_is_rejected_with_its_location(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "bad.toml")
        with open(path, "w") as fh:
            fh.write('[pack]\nname = "bad"\nlanguage = "java"\n[[sink]]\ntypes = ["a.B"]\nmethods = ["m"]\n'
                     'category = "nope"\nargs = "all"\n')
        with self.assertRaises(packs.ModelError) as cm:
            java_model.load([path])
        self.assertIn("bad.toml", str(cm.exception))

    def test_value_checks_and_name_sinks_are_validated(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for body, msg in (('[[value_check]]\ntypes = ["a.B"]\nmethods = ["m"]\npattern = "x"\nrule = "SAST-NOPE-1"\n'
                           'message = "m"\n', "unknown rule"),
                          ('[[value_check]]\ntypes = ["a.B"]\nmethods = ["m"]\npattern = "("\nrule = "SAST-CRYPTO-001"\n'
                           'message = "m"\n', "regular expression"),
                          ('[[name_sink]]\npattern = "token"\ncategory = "nope"\n', "unknown category"),
                          ('[[source]]\ntypes = ["a.B"]\nmethods = ["m"]\nlabel = "x"\nonly_for = ["nope"]\n',
                           "unknown category")):
            path = os.path.join(d, "p.toml")
            with open(path, "w") as fh:
                fh.write('[pack]\nname = "p"\nlanguage = "java"\n' + body)
            with self.assertRaises(packs.ModelError) as cm:
                java_model.load([path], builtin=False)
            self.assertIn(msg, str(cm.exception))

    def test_engine_flag(self):
        self.assertEqual(parse_engines(["java=treesitter"]), {"java": "treesitter"})
        with self.assertRaises(ValueError):
            parse_engines(["java=v9"])


@needs_ts
class Lowering(unittest.TestCase):
    def method(self, body, name="m"):
        from opensast.ir.lower_java import parse_unit
        unit = parse_unit("A.java", "class A { void %s(String p) { %s } }" % (name, body))
        return unit.classes[0].methods[0].fn

    def test_switch_falls_through(self):
        fn = self.method("String b; switch (p.length()) { case 1: b = p; case 2: b = \"x\"; break; default: b = p; }")
        text = fn.dump() if hasattr(fn, "dump") else str(fn)
        self.assertIn("b", text)
        self.assertGreaterEqual(len(fn.blocks), 4)

    def test_declared_and_constructed_types_are_recorded(self):
        fn = self.method("java.util.List<String> l = new java.util.ArrayList<String>(); Object o = (String) p;")
        self.assertEqual(fn.decl_types["l"], "java.util.List")
        self.assertIn("java.util.ArrayList", fn.temp_types.values())

    def test_unparseable_code_is_reported_not_fatal(self):
        from opensast.ir.lower_java import parse_unit
        unit = parse_unit("A.java", "class A { void m( { }")
        self.assertTrue(unit.errors)


@needs_ts
class Engine(unittest.TestCase):
    def scan(self, files, engine="treesitter"):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        write(d, files)
        res = scan(d, ScanOptions(engines={"java": engine}, scan_secrets=False))
        self.assertEqual([e for e in res.errors if e["kind"] == "error"], [])
        return {(f.rule.id, f.line) for f in res.findings}

    def rules_at(self, files):
        return {}.fromkeys(sorted(self.scan(files))).keys()

    def test_typed_sinks_and_sanitisers(self):
        got = self.scan({"org/x/T.java": servlet("""\
            java.sql.Statement st = Db.statement();
            st.executeQuery("SELECT * FROM u WHERE n = '" + param + "'");
            response.getWriter().println("Hi " + org.owasp.esapi.ESAPI.encoder().encodeForHTML(param));
            response.getWriter().format(java.util.Locale.US, param, new Object[]{});
            request.getSession().setAttribute("userid", param);
            new java.io.File(new java.io.File("/d"), param);
            Runtime.getRuntime().exec(new String[] {"sh", "-c", "echo"});
            int n = Integer.parseInt(param);
            st.execute("SELECT " + n);
            """), "org/x/Db.java": "package org.x; class Db { static java.sql.Statement statement() { return null; } }"})
        self.assertEqual(sorted(got), [("SAST-PATH-001", 13), ("SAST-SQLI-001", 9), ("SAST-TRUST-001", 12),
                                       ("SAST-XSS-001", 11)])

    def test_constants_and_collections_decide_reachability(self):
        got = self.scan({"org/x/T.java": servlet("""\
            int num = 106;
            String a = (7 * 18) + num > 200 ? "safe" : param;
            Runtime.getRuntime().exec(a);
            java.util.List<String> l = new java.util.ArrayList<String>();
            l.add("safe"); l.add(param); l.add("moresafe");
            l.remove(0);
            Runtime.getRuntime().exec(l.get(1));
            Runtime.getRuntime().exec(l.get(0));
            java.util.HashMap<String, Object> map = new java.util.HashMap<String, Object>();
            map.put("keyA", "a_Value");
            map.put("keyB", param);
            Runtime.getRuntime().exec((String) map.get("keyA"));
            char c = "ABC".charAt(1);
            String b;
            switch (c) { case 'A': b = param; break; case 'B': b = "bob"; break; default: b = param; }
            Runtime.getRuntime().exec(b);
            if ("x".equals(param)) { Runtime.getRuntime().exec(param); }
            """)})
        self.assertEqual(sorted(got), [("SAST-CMDI-001", 15)])

    def test_project_methods_are_summarised_through_interfaces_and_helpers(self):
        got = self.scan({
            "org/x/T.java": servlet("""\
                String bar = new Test().doSomething(param);
                Thing t = ThingFactory.createThing();
                String viaIface = t.doSomething(param);
                String fixed = Helper.constant(param);
                java.sql.Statement st = null;
                st.execute(bar);
                st.execute(viaIface);
                st.execute(fixed);
                """, """\
                private class Test {
                  public String doSomething(String p) {
                    StringBuilder sb = new StringBuilder(p);
                    return sb.append("_safe").toString();
                  }
                }
                """),
            "org/x/Thing.java": "package org.x; public interface Thing { String doSomething(String i); }",
            "org/x/Thing1.java": "package org.x; public class Thing1 implements Thing { "
                                 "public String doSomething(String i) { return i == null ? \"\" : i; } }",
            "org/x/ThingFactory.java": "package org.x; public class ThingFactory { "
                                       "public static Thing createThing() { return new Thing1(); } }",
            "org/x/Helper.java": "package org.x; public class Helper { "
                                 "public static String constant(String p) { return \"bar\"; } }",
        })
        self.assertEqual(sorted(got), [("SAST-SQLI-001", 13), ("SAST-SQLI-001", 14)])

    def test_overloads_are_resolved_by_argument_type(self):
        got = self.scan({"org/x/T.java": servlet("""\
                String h = Hash.of(param);
                """), "org/x/Hash.java": """\
                package org.x;
                public class Hash {
                  public static String of(String s) { return "x"; }
                  public static String of(java.io.File f) throws java.io.IOException {
                    new java.io.FileInputStream(f);
                    return "y";
                  }
                }
                """})
        self.assertEqual(got, set())

    def test_spring_annotated_parameters_are_sources(self):
        got = self.scan({"org/x/C.java": """\
            package org.x;
            import org.springframework.web.bind.annotation.RequestParam;
            public class C {
              private java.sql.Connection connection;
              public void lookup(@RequestParam String name, String other) throws Exception {
                connection.createStatement().executeQuery("select * from t where n = '" + name + "'");
                connection.createStatement().executeQuery("select * from t where n = '" + other + "'");
              }
            }
            """})
        self.assertEqual(got, {("SAST-SQLI-001", 6)})

    def test_pattern_rules_still_run_beside_the_engine(self):
        files = {"org/x/T.java": servlet("""\
            java.util.Random r = new java.util.Random();
            String a = (7 * 18) + 106 > 200 ? "safe" : param;
            Runtime.getRuntime().exec(a);
            """)}
        got = {r for r, _ in self.scan(files)}
        self.assertIn("SAST-CRYPTO-003", got)     # java.util.Random: a pattern rule, kept
        self.assertNotIn("SAST-CMDI-001", got)    # the branch that runs is the safe one

    def test_algorithm_names_are_checked_wherever_their_value_is_known(self):
        files = {
            "res/app.properties": "hashAlg1=MD5\nhashAlg2=SHA-256\ncryptoAlg1=DES/ECB/PKCS5Padding\n"
                                  "cryptoAlg2=AES/GCM/NoPadding\n",
            "org/x/T.java": servlet("""\
                java.util.Properties props = new java.util.Properties();
                java.security.MessageDigest.getInstance(props.getProperty("hashAlg1", "SHA512"));
                java.security.MessageDigest.getInstance(props.getProperty("hashAlg2"));
                javax.crypto.Cipher.getInstance(props.getProperty("cryptoAlg1"), "SunJCE");
                javax.crypto.Cipher.getInstance(props.getProperty("cryptoAlg2"));
                javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                String m = 3 > 2 ? "SHA1" : "SHA-256";
                java.security.MessageDigest.getInstance(m);
                String n = 3 < 2 ? "SHA1" : "SHA-256";
                java.security.MessageDigest.getInstance(n);
                javax.crypto.KeyGenerator.getInstance("DESede");
                """)}
        got = {r for r in self.scan(files) if r[0] in ("SAST-CRYPTO-001", "SAST-CRYPTO-002")}
        self.assertEqual(sorted(got), [("SAST-CRYPTO-001", 9), ("SAST-CRYPTO-001", 15), ("SAST-CRYPTO-002", 11),
                                       ("SAST-CRYPTO-002", 18)])

    def test_a_property_defined_differently_in_two_files_is_unknown(self):
        got = self.scan({"a.properties": "alg=MD5\n", "b.properties": "alg=SHA-256\n",
                         "org/x/T.java": servlet('java.security.MessageDigest.getInstance('
                                                 'new java.util.Properties().getProperty("alg"));\n')})
        self.assertEqual(got, set())

    def test_predictable_random_values_used_as_secrets(self):
        got = self.scan({"org/x/T.java": servlet("""\
            double value = java.lang.Math.random();
            String key = Double.toString(value).substring(2);
            javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("rm", key);
            long n = java.util.concurrent.ThreadLocalRandom.current().nextLong();
            String sessionToken = Long.toHexString(n);
            String shown = "Your lucky number: " + Math.random();
            response.getWriter().println(shown);
            javax.servlet.http.Cookie c2 = new javax.servlet.http.Cookie("q", param);
            String hashedToken = "" + Math.random();
            request.getSession().setAttribute("k", "" + Math.random());
            String apiToken = "" + new java.security.SecureRandom().nextLong();
            """)})
        self.assertEqual(sorted(r for r in got if r[0] != "SAST-CONF-007"),
                         [("SAST-CRYPTO-003", 10), ("SAST-CRYPTO-003", 12)])

    def test_missing_tree_sitter_is_a_clear_error(self):
        from opensast.ir import lower_java
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        write(d, {"A.java": "class A {}"})
        with mock.patch.object(lower_java, "_PARSER", None), mock.patch.dict(sys.modules, {"tree_sitter_java": None}):
            with self.assertRaises(ValueError) as cm:
                scan(d, ScanOptions(scan_secrets=False))
        self.assertIn("reinstall", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
