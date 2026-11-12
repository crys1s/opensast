"""bench/score_manifest.py and bench/sample.py: NIST's per-case suite layout (manifest.sarif)."""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

BENCH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench")
sys.path.insert(0, BENCH)
import sample  # noqa: E402
import score_manifest  # noqa: E402

C_CASE = """#include "std_testcase.h"
#ifndef OMITBAD
void bad()
{
    system(data);
}
#endif /* OMITBAD */
#ifndef OMITGOOD
void good()
{
    system("ls");
}
#endif /* OMITGOOD */
"""


def manifest(cwe, state, files, language="php", description=""):
    return {"runs": [{
        "properties": {"state": state, "language": language, "description": description},
        "artifacts": [{"location": {"uri": f}} for f in files],
        "taxonomies": [{"name": "CWE", "taxa": [{"id": str(cwe)}]}],
        "results": [],
    }]}


class ManifestScorer(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        cases = {
            "100-v1.0.0": (89, "bad", "Context: sql_apostrophe"),
            "101-v1.0.0": (89, "good", "Context: sql_apostrophe"),
            "102-v1.0.0": (79, "bad", "Context: xss_html"),
            "103-v1.0.0": (79, "good", "Context: xss_html"),
        }
        for name, (cwe, state, desc) in cases.items():
            self.case(name, manifest(cwe, state, ["src/sample.php"], description=desc), {"src/sample.php": "<?php\n"})
        c_file = "src/testcases/CWE78_OS_Command_Injection/CWE78__x_01.c"
        self.case("104-v1.0.0", manifest(78, "mixed", [c_file, "src/testcasesupport/io.c"], "c"),
                  {c_file: C_CASE, "src/testcasesupport/io.c": ""})
        self.c_file = c_file

    def case(self, name, man, files):
        os.makedirs(os.path.join(self.root, name))
        with open(os.path.join(self.root, name, "manifest.sarif"), "w") as fh:
            json.dump(man, fh)
        for rel, text in files.items():
            p = os.path.join(self.root, name, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(text)

    def report(self, findings):
        path = os.path.join(self.root, "report.json")
        with open(path, "w") as fh:
            json.dump({"findings": [{"rule_id": "X", "cwe": f"CWE-{c}", "file": f, "line": ln}
                                    for f, c, ln in findings]}, fh)
        return path

    def test_whole_case_labels_and_contexts(self):
        r = score_manifest.score(self.root, self.report([
            ("100-v1.0.0/src/sample.php", 89, 3),      # bad SQLi found: TP
            ("101-v1.0.0/src/sample.php", 564, 3),     # good SQLi flagged (alias CWE): FP
            ("103-v1.0.0/src/sample.php", 89, 3),      # wrong CWE on the good XSS case: ignored
        ]))
        self.assertEqual((r["CWE-89"]["TP"], r["CWE-89"]["FP"]), (1, 1))
        self.assertEqual((r["CWE-79"]["FN"], r["CWE-79"]["TN"]), (1, 1))
        self.assertEqual(r["context:sql_apostrophe"]["TP"], 1)
        self.assertEqual(r["_cases"], 5)

    def test_mixed_case_uses_bad_and_good_regions(self):
        r = score_manifest.score(self.root, self.report([
            (f"104-v1.0.0/{self.c_file}", 78, 5),      # inside OMITBAD
        ]))
        self.assertEqual(r["CWE-78"], {**r["CWE-78"], "TP": 1, "FN": 0, "FP": 0, "TN": 1})
        r = score_manifest.score(self.root, self.report([
            (f"104-v1.0.0/{self.c_file}", 78, 11),     # inside OMITGOOD
        ]))
        self.assertEqual((r["CWE-78"]["FN"], r["CWE-78"]["FP"]), (1, 1))

    def test_good_case_without_taxon_takes_cwe_from_file_name(self):
        man = manifest(0, "good", ["src/cwe_89__I_hardcoded__S_select_1-8.6_File1.cs"], "csharp")
        man["runs"][0]["taxonomies"] = []
        self.case("105-v1.0.0", man, {"src/cwe_89__I_hardcoded__S_select_1-8.6_File1.cs": ""})
        r = score_manifest.score(self.root, self.report([("105-v1.0.0/src/cwe_89__I_hardcoded__S_select_1-8.6_File1.cs", 89, 1)]))
        self.assertEqual((r["CWE-89"]["FP"], r["_cases"]), (1, 6))

    def test_categories_filter(self):
        r = score_manifest.score(self.root, self.report([]), categories={79})
        self.assertEqual([k for k in r if k.startswith("CWE")], ["CWE-79"])

    def test_sample_keeps_every_nth_case_and_cwe_filter(self):
        dest = os.path.join(self.root, "..", os.path.basename(self.root) + "-sample")
        self.addCleanup(shutil.rmtree, dest, True)
        with redirect_stdout(io.StringIO()):
            sample.main([self.root, dest, "--every", "2"])
        self.assertEqual(sorted(os.listdir(dest)), ["100-v1.0.0", "102-v1.0.0", "104-v1.0.0"])
        with redirect_stdout(io.StringIO()):
            sample.main([self.root, dest, "--cwe", "89"])
        self.assertEqual(sorted(os.listdir(dest)), ["100-v1.0.0", "101-v1.0.0"])


if __name__ == "__main__":
    unittest.main()
