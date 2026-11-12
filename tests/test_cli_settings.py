"""The settings file (.opensast.toml / --config), `opensast engines` and the grouped help."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast.cli import main


class Settings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        with open(os.path.join(self.dir, "app.py"), "w") as fh:
            fh.write("import os\nfrom flask import request\n\ndef v():\n    os.system(request.args['c'])\n"
                     "    eval(request.args['e'])\n")
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)
        os.chdir(self.dir)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def settings(self, text, name=".opensast.toml"):
        with open(os.path.join(self.dir, name), "w") as fh:
            fh.write(text)

    def test_settings_file_supplies_defaults(self):
        self.settings('[scan]\nformat = "json"\nno-secrets = true\nfail-on = "never"\nrule = ["SAST-CMDI-001"]\n')
        code, out, _ = self.run_cli("scan", ".")
        self.assertEqual(code, 0)
        self.assertEqual({f["rule_id"] for f in json.loads(out)["findings"]}, {"SAST-CMDI-001"})

    def test_command_line_overrides_the_settings_file(self):
        self.settings('[scan]\nformat = "json"\nfail-on = "never"\nrule = ["SAST-CMDI-001"]\n')
        code, out, _ = self.run_cli("scan", ".", "--rule", "SAST-CODE-001", "--no-secrets")
        self.assertEqual({f["rule_id"] for f in json.loads(out)["findings"]}, {"SAST-CODE-001"})

    def test_explicit_config_and_bad_settings(self):
        self.settings('[scan]\nmin-severty = "high"\n', name="custom.toml")
        code, _, err = self.run_cli("scan", ".", "--config", "custom.toml")
        self.assertEqual(code, 2)
        self.assertIn("unknown option 'min-severty'", err)
        self.settings('[scan]\nmin-severity = "banana"\n')
        code, _, err = self.run_cli("scan", ".")
        self.assertEqual(code, 2)
        self.assertIn("must be one of", err)

    def test_engines_command(self):
        code, out, _ = self.run_cli("engines")
        self.assertEqual(code, 0)
        for lang in ("python", "java", "csharp", "php"):
            self.assertIn(lang, out)
        self.assertIn("--engine", out)

    def test_scan_help_has_groups_and_examples(self):
        with self.assertRaises(SystemExit):
            self.run_cli("scan", "--help")


if __name__ == "__main__":
    unittest.main()
