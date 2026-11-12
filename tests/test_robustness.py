"""One pathological file must cost only its own findings (docs/NEXT_RUN.md, 1.1 and 1.2)."""
import os
import tempfile
import unittest

from opensast.engine import ScanOptions, minified, scan


def _write(root, name, text):
    with open(os.path.join(root, name), "w", encoding="utf-8") as fh:
        fh.write(text)


class DeepNestingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        _write(root, "deep.js", "var x = " + "(" * 3000 + "1" + ")" * 3000 + ";\n")
        _write(root, "ok.js", "const express = require('express');\nconst app = express();\n"
                              "app.get('/x', (req, res) => { require('child_process').exec(req.query.cmd); });\n")
        self.root = root

    def tearDown(self):
        self.tmp.cleanup()

    def test_other_files_keep_their_findings(self):
        res = scan(self.root, ScanOptions(include_minified=True))
        hits = {(f.rule.id, os.path.basename(f.file)) for f in res.findings}
        self.assertIn(("SAST-CMDI-001", "ok.js"), hits)
        deep = [e for e in res.errors if e["file"].endswith("deep.js")]
        self.assertEqual(len(deep), 1, res.errors)
        self.assertIn("nesting too deep", deep[0]["error"])
        self.assertFalse([e for e in res.errors if e["file"].startswith("<")], res.errors)

    def test_minified_file_is_skipped_by_default(self):
        res = scan(self.root, ScanOptions())
        deep = [e for e in res.errors if e["file"].endswith("deep.js")]
        self.assertEqual(len(deep), 1)
        self.assertIn("minified", deep[0]["error"])


class MinifiedHeuristicTest(unittest.TestCase):
    def test_names(self):
        self.assertTrue(minified("static/app.min.js", ""))
        self.assertTrue(minified("build/main.3f9a1c2b.js", ""))
        self.assertTrue(minified("vendor.bundle.js", ""))
        self.assertFalse(minified("migrations/20240101.js", ""))
        self.assertFalse(minified("src/routes.js", ""))

    def test_shape(self):
        self.assertTrue(minified("a.js", "a" * 6000))
        self.assertFalse(minified("a.js", ("x = 1;" * 10 + "\n") * 500))


if __name__ == "__main__":
    unittest.main()
