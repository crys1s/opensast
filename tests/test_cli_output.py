"""Redirected CLI output is UTF-8: on Windows a pipe or file defaulted to cp1252, and
`opensast cwe -f markdown > docs/CWE_COVERAGE.md` failed on the report's check marks."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class RedirectedOutput(unittest.TestCase):
    def test_markdown_with_check_marks_goes_through_a_pipe(self):
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
        env["PYTHONUTF8"] = "0"                       # the platform default, as on a stock Windows install
        proc = subprocess.run([sys.executable, "-m", "opensast", "cwe", "-f", "markdown"], cwd=ROOT, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace")[-2000:])
        self.assertIn("✅", proc.stdout.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
