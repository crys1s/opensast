"""One problem, one entry: the reports people read show a cause once; JSON, SARIF and baselines keep every place."""
import json
import os
import tempfile
import unittest

from opensast.engine import ScanOptions, scan
from opensast.reporters import html, json_report, markdown, sarif, text

CATCH = "try { go(); } catch (e) {}\n"


class Grouping(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.write("a.js", CATCH * 15)
        self.write("b.js", "\n" + CATCH * 5)
        self.write("c.py", "import hashlib, os\nfrom flask import request\n\n\ndef f():\n    os.system(request.args['a'])\n"
                           "    os.system(request.args['b'])\n")

    def write(self, name, body):
        with open(os.path.join(self.tmp.name, name), "w", encoding="utf-8") as fh:
            fh.write(body)

    def scan(self, **kw):
        return scan(self.tmp.name, ScanOptions(**kw))

    def test_twenty_places_of_one_cause_are_one_entry(self):
        r = self.scan()
        self.assertEqual(sum(f.rule.id == "SAST-LOG-003" for f in r.findings), 20)
        self.assertEqual(text.render(r).count("Empty catch block."), 1)
        self.assertEqual(markdown.render(r).count("Empty catch block."), 1)
        self.assertIn("b.js: lines 2, 3, 4, 5, 6", text.render(r))
        self.assertIn("20 places", html.render(r))
        s = r.summary()
        self.assertEqual(s["findings"] - s["causes"], 19)

    def test_different_values_stay_apart(self):
        out = text.render(self.scan())
        self.assertIn("os.system(request.args['a'])", out)
        self.assertIn("os.system(request.args['b'])", out)

    def test_json_and_sarif_keep_every_place(self):
        r = self.scan()
        found = [f for f in json.loads(json_report.render(r))["findings"] if f["rule_id"] == "SAST-LOG-003"]
        self.assertEqual((len(found), len({f["cause"] for f in found}), len({f["fingerprint"] for f in found})), (20, 1, 20))
        res = [x for x in json.loads(sarif.render(r))["runs"][0]["results"] if x["ruleId"] == "SAST-LOG-003"]
        self.assertEqual((len(res), len({x["correlationGuid"] for x in res})), (20, 1))

    def test_a_new_place_of_a_known_cause_is_new(self):
        base = os.path.join(self.tmp.name, "..", os.path.basename(self.tmp.name) + "-base.json")
        self.addCleanup(lambda: os.path.exists(base) and os.remove(base))
        with open(base, "w", encoding="utf-8") as fh:
            fh.write(json_report.render(self.scan()))
        self.assertEqual(self.scan(baseline=base).findings, [])
        self.write("d.js", CATCH.replace("go", "run"))
        self.assertEqual([f.file for f in self.scan(baseline=base).findings], ["d.js"])


if __name__ == "__main__":
    unittest.main()
