"""JWT and OAuth checks (SAST-JWT-001..005, SAST-OAUTH-001..002) across languages."""
import os
import unittest

from opensast.engine import ScanOptions, scan

PROBES = os.path.join(os.path.dirname(__file__), "probes", "jwt")
PREFIX = ("SAST-JWT-", "SAST-OAUTH-")

EXPECTED = {
    ("tokens.js", 2, "SAST-JWT-002"), ("tokens.js", 4, "SAST-JWT-002"), ("tokens.js", 4, "SAST-JWT-003"),
    ("tokens.js", 4, "SAST-JWT-004"), ("tokens.js", 6, "SAST-JWT-001"), ("tokens.js", 7, "SAST-JWT-001"),
    ("tokens.js", 8, "SAST-OAUTH-001"), ("tokens.js", 9, "SAST-OAUTH-002"),
    ("tokens.py", 5, "SAST-JWT-004"), ("tokens.py", 6, "SAST-JWT-002"), ("tokens.py", 6, "SAST-JWT-004"),
    ("tokens.py", 10, "SAST-JWT-002"), ("tokens.py", 10, "SAST-JWT-003"), ("tokens.py", 10, "SAST-JWT-004"),
    ("tokens.py", 15, "SAST-JWT-001"), ("tokens.py", 15, "SAST-JWT-002"), ("tokens.py", 15, "SAST-JWT-005"),
    ("tokens.py", 19, "SAST-JWT-001"),
    ("Tokens.java", 3, "SAST-JWT-002"), ("Tokens.java", 3, "SAST-JWT-003"), ("Tokens.java", 5, "SAST-JWT-002"),
    ("Tokens.cs", 3, "SAST-JWT-002"), ("Tokens.cs", 4, "SAST-JWT-003"), ("Tokens.cs", 4, "SAST-JWT-004"),
    ("Tokens.cs", 5, "SAST-JWT-004"), ("Tokens.cs", 5, "SAST-JWT-005"), ("Tokens.cs", 6, "SAST-OAUTH-001"),
    ("tokens.go", 4, "SAST-JWT-001"), ("tokens.go", 5, "SAST-JWT-002"),
}


def found(sub):
    res = scan(os.path.join(PROBES, sub), ScanOptions(scan_secrets=False))
    return {(f.file, f.line, f.rule.id) for f in res.findings if f.rule.id.startswith(PREFIX)}


class Jwt(unittest.TestCase):
    def test_vulnerable(self):
        got = found("vulnerable")
        self.assertEqual(EXPECTED - got, set(), "missed")
        self.assertEqual(got - EXPECTED, set(), "unexpected")

    def test_safe(self):
        self.assertEqual(found("safe"), set())


if __name__ == "__main__":
    unittest.main()
