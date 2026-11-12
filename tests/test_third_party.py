"""Third-party material (THIRD_PARTY.md): attribution headers are present, Semgrep-derived rules
stay out of everything distributed, and a sample of the ported TruffleHog detectors works."""
import glob
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class ThirdParty(unittest.TestCase):
    def test_licence_is_agpl_and_third_party_listed(self):
        self.assertIn("GNU AFFERO GENERAL PUBLIC LICENSE", read("LICENSE"))
        self.assertIn("AGPL-3.0", read("pyproject.toml"))
        notes = read("THIRD_PARTY.md")
        for source in ("find-sec-bugs", "TruffleHog", "Semgrep", "CodeQL"):
            self.assertIn(source, notes)

    def test_semgrep_rules_are_never_packaged(self):
        pyproject = read("pyproject.toml")
        self.assertNotIn("rules-internal", pyproject)
        self.assertIn("rules-internal", read(".dockerignore"))
        self.assertFalse(glob.glob(os.path.join(ROOT, "opensast", "**", "semgrep*"), recursive=True),
                         "Semgrep-derived files inside the opensast package would be distributed")
        for path in glob.glob(os.path.join(ROOT, "rules-internal", "semgrep", "**", "*.toml"), recursive=True):
            with open(path, encoding="utf-8") as fh:
                head = fh.read(600)
            self.assertIn("INTERNAL USE ONLY", head, path)
            self.assertIn("MODIFIED", head, path)
            self.assertIn("Semgrep Rules License", head, path)

    def test_attribution_headers(self):
        th = read("opensast", "secrets", "trufflehog_detectors.py")
        self.assertIn("GNU Affero General Public License", th)
        for path in glob.glob(os.path.join(ROOT, "opensast", "packs", "java", "fsb-*.toml")):
            with open(path, encoding="utf-8") as fh:
                self.assertIn("GNU\n# Lesser General Public License v3.0", fh.read(400), path)

    def test_ported_trufflehog_detectors_match_their_formats(self):
        from opensast.secrets.detectors import DETECTORS
        by_name = {d.name: d for d in DETECTORS}
        samples = {"openrouter (TruffleHog)": "sk-or-v1-" + "a1" * 32,
                   "rootly (TruffleHog)": "rootly_" + "0f" * 32,
                   "contentfulpersonalaccesstoken (TruffleHog)": "CFPAT-" + "Ab3_" * 10 + "xyz"}
        for name, token in samples.items():
            det = by_name.get(name)
            self.assertIsNotNone(det, name)
            m = det.pattern.search(f'key = "{token}"')
            self.assertIsNotNone(m, name)
            self.assertEqual(det.secret_of(m), token)
        own = [d for d in DETECTORS if not d.name.endswith("(TruffleHog)")]
        self.assertTrue(own and all(re.compile(d.pattern.pattern) for d in DETECTORS))


if __name__ == "__main__":
    unittest.main()
