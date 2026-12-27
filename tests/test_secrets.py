"""Tests for the TruffleHog-style secret scanner: detectors, decoders, git history, verification.

Fake credentials are assembled at runtime ("gh" + "p_" + ...) so this file never contains a
string that push-protection or another secret scanner would flag.
"""
import base64
import io
import json
import os
import shutil
import pathlib
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast import secrets
from opensast.cli import main
from opensast.engine import ScanOptions, scan, scan_git_history
from opensast.secrets import detectors, verify
from opensast.secrets.scanner import find_secrets

R = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9rS1tU3vW5xY7zA9bC1dE3fG5hJ7kL9mN1pQ3rS5tU7vW9"
FAKE = {
    "GitHub token": "gh" + "p_" + R[:36],
    "GitLab token": "gl" + "pat-" + R[:20],
    "Slack token": "xo" + "xb-" + "908172635401-9081726354012-" + R[:24],
    "Stripe secret key": "sk" + "_live_" + R[:24],
    "OpenAI API key": "sk-" + "proj-" + R[:20] + "T3Blbk" + "FJ" + R[20:40],
    "Anthropic API key": "sk-" + "ant-api03-" + R[:90],
    "Hugging Face token": "hf" + "_" + "".join(c for c in R if c.isalpha())[:34],
    "npm token": "np" + "m_" + R[:36],
    "Google API key": "AI" + "za" + R[:35],
    "DigitalOcean token": "do" + "p_v1_" + "9f8e7d6c5b4a3928" * 4,
    "SendGrid API key": "S" + "G." + R[:22] + "." + R[22:65],
    "Telegram bot token": "7391846205:AA" + R[:33],
    "AWS access key": "AK" + "IA" + "QWERTYUIOPASDFG2",
}
AWS_SECRET = "9Fh2kLp0Qz8XvB4nM7tR1yU6wE3sD5gH2jK8lZ0c"


def names(hits):
    return {h.detector.name for h in hits}


class Detectors(unittest.TestCase):
    def test_each_provider_detected(self):
        for name, token in FAKE.items():
            with self.subTest(name):
                # some detectors (like TruffleHog's) also need a context keyword such as "telegram"
                hits = find_secrets(f'{name.split()[0].lower()}_value = "{token}"\n', detectors.DETECTORS,
                                    generic=False)
                self.assertIn(name, names(hits))
                hit = next(h for h in hits if h.detector.name == name)
                self.assertEqual(hit.secret, token)

    def test_prefix_inside_a_longer_word_is_not_a_token(self):
        hits = find_secrets("my_ghp_" + R[:36] + "x_suffix", detectors.DETECTORS, generic=False)
        self.assertNotIn("GitHub token", names(hits))

    def test_placeholder_words_lower_confidence(self):
        from opensast.models import Confidence
        hits = find_secrets("key = AKIAIOSFODNN7EXAMPLE", detectors.DETECTORS, generic=False)
        self.assertEqual(hits[0].confidence, Confidence.LOW)

    def test_aws_companion_secret_is_attached(self):
        text = f"aws_access_key_id = {FAKE['AWS access key']}\naws_secret_access_key = {AWS_SECRET}\n"
        hit = next(h for h in find_secrets(text, detectors.DETECTORS) if h.detector.name == "AWS access key")
        self.assertEqual(hit.companions.get("aws_secret"), AWS_SECRET)

    def test_base64_encoded_secret(self):
        encoded = base64.b64encode(f"token={FAKE['GitHub token']}".encode()).decode()
        hits = find_secrets(f"blob: {encoded}\n", detectors.DETECTORS)
        gh = [h for h in hits if h.detector.name == "GitHub token"]
        self.assertEqual(len(gh), 1)
        self.assertEqual(gh[0].decoder, "base64")

    def test_escaped_unicode_secret(self):
        token = FAKE["Stripe secret key"]
        escaped = "".join(f"\\u{ord(c):04x}" if i < 3 else c for i, c in enumerate(token))
        hits = find_secrets(f'"key": "{escaped}"', detectors.DETECTORS, generic=False)
        self.assertIn("Stripe secret key", names(hits))

    def test_select_and_custom_detectors(self):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump([{"name": "Acme token", "keywords": ["acme_"], "regex": r"\b(acme_[a-z0-9]{24})\b",
                    "severity": "high"}], tmp)
        tmp.close()
        try:
            custom = detectors.load_custom(tmp.name)
            dets = detectors.select(include=["acme token", "github"], extra=custom)
            self.assertEqual({d.name for d in dets}, {"Acme token", "GitHub token", "GitHub fine-grained token"})
            hits = find_secrets("x = acme_" + "k" * 12 + "3" * 12 + " " + FAKE["Slack token"], dets, generic=False)
            self.assertEqual(names(hits), {"Acme token"})
            self.assertFalse(any(d.name == "Slack token" for d in detectors.select(exclude=["slack token"])))
        finally:
            os.unlink(tmp.name)


class FakeTransport:
    """Records requests and answers like the real providers would."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, method, url, headers=None, body=None):
        self.calls.append((method, url, headers or {}))
        for prefix, resp in self.answers.items():
            if url.startswith(prefix):
                return resp
        return 0, b""


class Verification(unittest.TestCase):
    def setUp(self):
        self.real = verify.transport

    def tearDown(self):
        verify.transport = self.real

    def hits(self, text):
        return [secrets.Located(h, "f", 1, 1, "") for h in find_secrets(text, detectors.DETECTORS)]

    def test_states_and_severity(self):
        verify.transport = FakeTransport({
            "https://api.github.com/user": (200, b'{"login": "octocat"}'),
            "https://gitlab.com/api/v4/user": (401, b""),
            "https://api.stripe.com": (429, b""),
        })
        text = f"a={FAKE['GitHub token']}\nb={FAKE['GitLab token']}\nc={FAKE['Stripe secret key']}\n"
        by = {f.extra["detector"]: f for f in secrets.finalize(self.hits(text), verify=True)}
        gh, gl, st = by["GitHub token"], by["GitLab token"], by["Stripe secret key"]
        self.assertEqual((gh.extra["verification"], gh.severity.name), ("verified", "CRITICAL"))
        self.assertIn("octocat", gh.extra["verification_detail"])
        self.assertEqual((gl.extra["verification"], gl.severity.name), ("invalid", "LOW"))
        self.assertEqual(st.extra["verification"], "unknown")

    def test_each_secret_sent_once_and_only_to_its_provider(self):
        fake = FakeTransport({"https://api.github.com/": (401, b"")})
        verify.transport = fake
        token = FAKE["GitHub token"]
        found = self.hits(f"a={token}\n") * 3
        secrets.finalize(found, verify=True)
        self.assertEqual(len(fake.calls), 1)
        method, url, headers = fake.calls[0]
        self.assertTrue(url.startswith("https://api.github.com/"))
        self.assertEqual(headers["Authorization"], f"token {token}")

    def test_aws_request_is_signed_with_companion(self):
        fake = FakeTransport({"https://sts.amazonaws.com/": (200, b"<Arn>arn:aws:iam::123:user/ci</Arn>")})
        verify.transport = fake
        text = f"id = {FAKE['AWS access key']}\nsecret = {AWS_SECRET}\n"
        f = next(x for x in secrets.finalize(self.hits(text), verify=True) if x.extra["detector"] == "AWS access key")
        self.assertEqual(f.extra["verification"], "verified")
        self.assertIn("arn:aws:iam::123:user/ci", f.extra["verification_detail"])
        auth = fake.calls[0][2]["Authorization"]
        self.assertTrue(auth.startswith(f"AWS4-HMAC-SHA256 Credential={FAKE['AWS access key']}/"))
        self.assertNotIn(AWS_SECRET, json.dumps(fake.calls))   # the secret key signs, it is never sent

    def test_no_network_without_verify(self):
        fake = FakeTransport({})
        verify.transport = fake
        findings = secrets.finalize(self.hits(f"a={FAKE['GitHub token']}"), verify=False)
        self.assertEqual(fake.calls, [])
        self.assertEqual(findings[0].extra["verification"], "not_checked")


def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True)


def remove_tree(path):
    """shutil.rmtree that also works on Windows, where git makes its object files read-only."""
    def retry(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)
    shutil.rmtree(path, onerror=retry)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class GitHistory(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.email", "dev@example.com")
        git(self.repo, "config", "user.name", "Dev One")
        self.write("settings.py", f'import os\nTOKEN = "{FAKE["GitHub token"]}"\n')
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "add settings")
        self.first = subprocess.run(["git", "-C", self.repo, "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip()
        self.write("settings.py", 'import os\nTOKEN = os.environ["TOKEN"]\n')
        git(self.repo, "commit", "-qam", "use env var")
        git(self.repo, "checkout", "-qb", "feature")
        self.write("deploy/.env", f"\n\nSLACK_TOKEN={FAKE['Slack token']}\n")
        self.write("notes.txt", f"ignored {FAKE['Stripe secret key']}  # trufflehog:ignore\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "deploy")
        git(self.repo, "rm", "-q", "deploy/.env")
        git(self.repo, "commit", "-qm", "remove env")
        git(self.repo, "checkout", "-q", "main")

    def tearDown(self):
        remove_tree(self.repo)

    def write(self, rel, text):
        path = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:   # same bytes on every OS
            fh.write(text)

    def test_deleted_and_other_branch_secrets_found(self):
        working_tree = scan(self.repo, ScanOptions(secrets_only=True))
        self.assertEqual(working_tree.findings, [])
        result = scan_git_history(self.repo)
        by = {f.extra["detector"]: f for f in result.findings}
        self.assertEqual(set(by), {"GitHub token", "Slack token"})       # Stripe line is suppressed
        gh = by["GitHub token"]
        self.assertEqual((gh.file, gh.line), ("settings.py", 2))
        self.assertEqual(gh.extra["commit"], self.first)                # the commit that introduced it
        self.assertEqual(gh.extra["author"], "Dev One")
        sl = by["Slack token"]
        self.assertEqual((sl.file, sl.line), ("deploy/.env", 3))
        self.assertEqual(result.files_by_language, {"git commits": 4})
        self.assertEqual(result.suppressed, 1)

    def test_branch_and_depth_limits(self):
        main_only = scan_git_history(self.repo, branch="main")
        self.assertEqual({f.extra["detector"] for f in main_only.findings}, {"GitHub token"})
        newest = scan_git_history(self.repo, branch="main", max_depth=1)
        self.assertEqual(newest.findings, [])

    def test_remote_url_is_cloned(self):
        result = scan_git_history(pathlib.Path(self.repo).as_uri())   # file:///C:/... on Windows
        self.assertEqual(len(result.findings), 2)

    def test_cli_secrets_git_json_masks_values(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(["secrets", self.repo, "--git", "-f", "json", "--fail-on", "medium"])
        self.assertEqual(code, 1)
        text = out.getvalue()
        for token in FAKE.values():
            self.assertNotIn(token, text)
        data = json.loads(text)
        self.assertEqual({f["secret"]["detector"] for f in data["findings"]}, {"GitHub token", "Slack token"})

    def test_baseline_by_secret_survives_new_commits(self):
        base = os.path.join(self.repo, "..", os.path.basename(self.repo) + "-baseline.json")
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["secrets", self.repo, "--git", "--write-baseline", base]), 0)
                # same token re-added on another line in a new commit: still baselined
                self.write("other.py", f'\n\nX = "{FAKE["GitHub token"]}"\n')
                git(self.repo, "add", ".")
                git(self.repo, "commit", "-qm", "copy")
                self.assertEqual(main(["secrets", self.repo, "--git", "--baseline", base,
                                       "--exclude", "other.py"]), 0)
        finally:
            if os.path.exists(base):
                os.unlink(base)

    def test_results_filter(self):
        res = scan_git_history(self.repo, ScanOptions(secret_results={"verified"}))
        self.assertEqual(res.findings, [])


class Filesystem(unittest.TestCase):
    def test_utf16_and_any_text_file(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, "creds.ps1.bak"), "wb") as fh:
                fh.write(("$t = '" + FAKE["npm token"] + "'\r\n").encode("utf-16"))
            res = scan(tmp, ScanOptions(secrets_only=True))
            self.assertEqual([f.extra["detector"] for f in res.findings], ["npm token"])
        finally:
            shutil.rmtree(tmp)


class NamedCredentials(unittest.TestCase):
    """keyword = value matches: what is a credential and what only mentions one."""

    REAL = ["SA_PASSWORD=@someThingComplicated1234", 'DEFAULT_PASSWORD = "Pass@word1"',
            'JWT_SECRET_KEY = "SecretKeyOfDoomThatMustBeAMinimumNumberOfBytes"', '"password":\n   "hunter2x9"',
            "clientSecret: 'aB3dE5fG7hJ9kL1mN3'", "MYSQL_PASSWORD=petclinic", "POSTGRES_PASSWORD=postgres",
            "spring.datasource.password=s3cr3tPw!", "api_key = 'e9d7b5be73f29af4030535a726ec7196'",
            "password = 'correct horse'", 'String HOST = "db1";\nString PASSWORD = "password";', "NO_PASSWORD_DB_PASSWORD = '!Tr0ub4dor'", "db.password.value = 'kj34hkjh3'", "AUTH_TOKEN='9f8e7d6c5b4a39281706'"]
    NOT = ["APP_SECRET=\nNEXT_VALUE=something1234", "password:\n  admin:\n    x: 1",
           "SECRET_KEY: ${SECRET_KEY:?Variable not set}", "GITHUB_TOKEN: ${{secrets.GITHUB_TOKEN}}",
           "secret: '%env(APP_SECRET)%'", "@let newPasswordRef = passwordForm.get('newPassword')!;",
           "authToken = JSON.parse(authToken);", 'label={showPassword ? "Hide password" : "Show password"}',
           'PasswordInput.displayName = "PasswordInput"', "this.passwordTarget.type = 'password'",
           "'password' => 'hashed',", "'password' => 'required|min:8',", "'password' => 'Wrong password.',",
           "PASSWORD_RESET_URL = 'password-reset-url'", "AUTHENTICATION_TOKEN_KEY = 'app-authenticationToken'",
           'publicKeyToken="96d09a1eb7f44a77"', "HTTP_X_XSRF_TOKEN:%{HTTP:X-XSRF-Token}",
           "apiKey: 'e9d7b5be73f29af4030535a726ec7196', indexName: 'docs'", "password: /run/secrets/db_password",
           "# password: admin", "secrets: &production-secrets", "secrets: *production-secrets",
           "LEGACY_SECRET: /srv/address/legacy-secrets", "- ./data/secrets:/run/address-secrets:ro",
           "autoComplete={signUp ? 'new-password' : 'current-password'}",
           'PASSWORD_RESET_AUTHENTICATION_METHOD = "password_reset"', "const NO_PASSWORD = '!bot-no-password';",
           "const label = on ? 'auth.aria.show_password' : 'auth.aria.hide_password';", "aria_password = 'auth.aria.show_password'",
           'String _NAME = "name";\nString _PASSWORD = "password";', "filter (ReplaceTokens, tokens: [extversion: version])",
           """body="$(python3 -c 'print(json.dumps({"password": sys.argv[1]}))' "$PW")"""]
    LABELS = ['"title": "Panel de control"', '"logout": "Cerrar sesión"', '"savePassword": "Guardar"', '"cancel": "Cancelar"',
              '"help": "Ayuda y soporte"', '"users": "Lista de usuarios"', '"newPassword": "Nueva clave"', '"back": "Volver atrás"',
              '"next": "Página siguiente"', '"passwordHint": "Mostrar"', '"language": "Idioma del sitio"', '"theme": "Tema"']

    def test_real_and_not(self):
        from opensast.secrets.detectors import DETECTORS
        from opensast.secrets.scanner import find_secrets
        for text in self.REAL:
            self.assertTrue(find_secrets(text, DETECTORS, bare_values=True), text)
        for text in self.NOT:
            self.assertEqual([h.secret for h in find_secrets(text, DETECTORS, bare_values=True)], [], text)

    def test_labels_are_told_by_the_entries_around_them(self):
        from opensast.secrets.detectors import DETECTORS
        from opensast.secrets.scanner import find_secrets
        found = lambda lines: [h.secret for h in find_secrets("{\n" + ",\n".join(lines) + "\n}", DETECTORS)]   # noqa: E731
        self.assertEqual(found(self.LABELS), [])
        self.assertEqual(found(self.LABELS[:6] + ['"dbPassword": "Tr0ub4dor"'] + self.LABELS[6:]), ["Tr0ub4dor"])
        settings = [f'"option{i}": "value{i}"' for i in range(10)]
        self.assertEqual(found(settings + ['"dbPassword": "Guardar"']), ["Guardar"])

    def test_words_of_a_translation_file(self):
        words = "".join("\\u%04x" % ord(c) for c in "\u043f\u0430\u0440\u043e\u043b\u044c")
        token = "Zk8Qw2Lr" + "9Xb4Tn6Vy1Pd"
        names = ["src/main/resources/lang_ru.properties", "res/language_zh_cn.properties", "web/i18n_de.json",
                 "web/labels.properties", "conf/app.properties"]
        with tempfile.TemporaryDirectory() as d:
            for rel in names:
                for name, value in (("", words), ("t/", token)):
                    p = os.path.join(d, name + rel)
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    line = f'{{"login.password": "{value}"}}\n' if rel.endswith("json") else f"login.password = {value}\n"
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(line)
            got = {f.file.replace(os.sep, "/") for f in scan(d, ScanOptions()).findings if f.rule.id.startswith("SAST-SECRET")}
        self.assertEqual([n for n in names[:4] if n in got], [])
        self.assertEqual([n for n in names if "t/" + n not in got], [])          # a real token is one in any file

    def test_paths_are_not_keys(self):
        from opensast.secrets.scanner import is_path
        for v in ("/srv/app/legacy-secrets", "./data/secrets:/run/app-secrets:ro", "~/.config/app/token.txt"):
            self.assertTrue(is_path(v), v)
        for v in ("/aB3dE5fG7hJ9kL1mN3/pQ5rS7tU9vW1x==", "/hunter2", "a1b2/c3d4/e5f6"):
            self.assertFalse(is_path(v), v)

    def test_names_are_not_tokens_and_tokens_are_not_names(self):
        from opensast.secrets.scanner import reads_as_name
        for v in ("serviceAccount", "X-AUTH-TOKEN", "homer_v4_token", "privacy:metadata:backpackoauth2:token", "invalidUserToken",
                  "X-A2A-Notification-Token", "tokenExpirationTime", "doorkeeper/token_info"):
            self.assertTrue(reads_as_name(v), v)
        for v in ("8GaQIu3lOSdqYoDHi9cR8IZ4pvuMH8ya", "kJdGhTeWqZxVbNmLp", "phc_hgJkUVJFYtmaJqrvf6CYN67TIQ8yhXAkWzUn9AMU4yX",
                  "aGVsbG8gd29ybGQgdGhpcw", "sk-live-9f8e7d6c5b4a", "JlE5Jldo5Jibnk5O5hTx6XVqsJu4WJ26", "qwRtYpSdFgHjKl"):
            self.assertFalse(reads_as_name(v), v)

    def test_whose_key_it_is_is_not_the_key(self):
        from opensast.secrets.scanner import not_a_literal
        for k, v in (("openai_api_key", "openai"), ("credential", ").append(entry)"), ("MAIL_PASSWORD", "x{$request->pw}"),
                     ("password", "shop:enterPassword")):
            self.assertTrue(not_a_literal(k, v), v)
        for k, v in (("ADMIN_PASSWORD", "admin"), ("openai_api_key", "9f8e7d6c5b4a3f2e1d"), ("db_password", "Tr0ub4dor-9")):
            self.assertFalse(not_a_literal(k, v), v)

    def test_a_token_that_says_token_is_still_one(self):
        from opensast.secrets.scanner import not_a_literal
        self.assertFalse(not_a_literal("ADMIN_TOKEN", "admin_access_token_highly_sensitive"))    # PyGoat
        self.assertTrue(not_a_literal("AUTH_TOKEN_KEY", "app-authToken"))                        # a storage key's name

    def test_samples_and_comments_are_low(self):
        import os
        import tempfile
        from opensast.engine import ScanOptions, scan
        line = "const db = { password: 'Tr0ub4dor-9' };\n"
        with tempfile.TemporaryDirectory() as d:
            for rel, text in {"src/db.js": line, "src/db.spec.js": line, "examples/db.js": line,
                              "src/old.js": "// password: 'Tr0ub4dor-9'\n",
                              "src/__tests__/hook.js": "const s = 'whsec" + "_V1StGXR8Z5jdHi6BmyTq9pLwE3fKcN2a';\n",
                              "src/hook.js": "const s = 'whsec" + "_V1StGXR8Z5jdHi6BmyTq9pLwE3fKcN2b';\n",
                              "src/doc.js": "/**\n * clientSecret: 'Tr0ub4dor-9',\n */\n",
                              "src/oauth.js": "const o = { clientSecret: 'Tr0ub4dor-9' };\n",
                              "src/mock.js": "const o = { clientSecret: 'my-secret' };\n",
                              "shop/tests.py": "password = 'Tr0ub4dor-9'\n",
                              "src/dev.py": "U = 'postgresql://shop:shop@localhost:5432/shop'\n",
                              "src/live.py": "U = 'postgresql://shop:Tr0ub4dor9@db.internal:5432/shop'\n",
                              "ops/run.mjs": "const root = process.env.APP_SECRET_ROOT || '/srv/app/secrets';\n",
                              "ops/key.mjs": "const key = process.env.APP_SECRET || 'keyboard-cat';\n",
                              "tests/key.js": "const k = 'AKIA" + "Q3EGRSMXV7LHZK2N';\n"}.items():
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                    fh.write(text)
            jwt = {f.file.replace(os.sep, "/") for f in scan(d, ScanOptions()).findings if f.rule.id == "SAST-JWT-002"}
            got = {f.file.replace(os.sep, "/"): f.potential.name for f in scan(d, ScanOptions()).findings
                   if f.rule.id.startswith("SAST-SECRET")}
        self.assertEqual({k: got.get(k) for k in ("src/db.js", "src/db.spec.js", "examples/db.js", "src/old.js")},
                         {"src/db.js": "HIGH", "src/db.spec.js": "LOW", "examples/db.js": "LOW", "src/old.js": "LOW"})
        self.assertEqual([got.get(k) for k in ("src/doc.js", "src/mock.js", "shop/tests.py", "src/dev.py")], ["LOW"] * 4)
        self.assertTrue({got.get("src/oauth.js"), got.get("src/live.py")} <= {"HIGH", "CRITICAL"}, got)
        self.assertEqual(jwt, {"ops/key.mjs"})
        self.assertEqual((got["src/__tests__/hook.js"], got["src/hook.js"]), ("LOW", "CRITICAL"))
        self.assertIn(got.get("tests/key.js"), ("HIGH", "CRITICAL"))      # a provider's key counts everywhere


if __name__ == "__main__":
    unittest.main()
