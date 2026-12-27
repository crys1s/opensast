"""Find secrets in a chunk of text: keyword prefilter -> detector regexes -> filters -> decoders.

A *chunk* is any text with a line mapping: a whole file in filesystem mode, or the lines a
commit added to one file in git-history mode.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from ..models import Confidence
from .detectors import DEFAULT, FALSE_POSITIVE_WORDS, GENERIC, KEY, Detector

# ---------------------------------------------------------------------------------------------
# Generic "keyword = value" detection (no provider prefix to anchor on)
# ---------------------------------------------------------------------------------------------

# A key starts where its run of word characters starts, and has a bounded length: unanchored, the
# search retries from every character of a long blob, which takes minutes (httpie, 24 Dec 2026).
KEYWORD = re.compile(
    r"""(?ix)
    (?<![\w.\-])(?P<key>[\w.\-]{0,200}(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|
        access[_\-]?token|client[_\-]?secret|private[_\-]?key|token|credentials?)[\w.\-]{0,100})
    ["']?\s*(?::=|=>|=|:)
    (?:\s*(?P<q>["'])(?P<qval>[^"'\n]{4,}?)(?P=q)|[ \t]*(?P<bare>[^\s"'#;,]{8,}))
    """)
PLACEHOLDER = re.compile(
    r"""(?ix)^(?:x+|\*+|\.+|-+|<[^>]*>|\$\{?[\w.:\-]+\}?|\{\{.*\}\}|%\(?\w*\)?s?|\$\w+|
        none|null|nil|true|false|undefined|changeme|change_me|password|secret|token|
        your[_\-\w]*|\$\(.*|example\w*|test\w*|dummy\w*|placeholder|todo|redacted|replace[_\-\w]*|
        process\.env\.\w+|os\.environ.*|getenv.*|env\(.*|ENV\[.*|\w+\(.*\)?)$""")
_KW = re.compile(r"password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|"
                 r"access[_\-]?token|client[_\-]?secret|private[_\-]?key|token|credentials?", re.I)
# a value the program reads from elsewhere, or computes: ${VAR:?msg}, ${{ secrets.X }}, %env(X)%,
# @@TOKEN@@, form.get('x'), JSON.parse(x), /run/secrets/db
COMPUTED_VALUE = re.compile(
    # also %SECRET:db_password%, $$MYSQL_PASSWORD (Compose) and the pattern half of sed "s|^KEY=.*|KEY=$KEY|"
    r"^(?:\$\{|\$\(|\$\w+[$.\[(]|\$[\w-]+\$$|\$\$[A-Za-z_{]|\{\{|%\{|%env\(|%[\w:.\-]+%|<%|#\{|@@|@\{|\{[\w.$ ]+\}$|\.\*|"
    r"(?:new|await|typeof)\s|[\w$]+(?:(?:\.|::|->|\?\.)[\w$]+)*\(|(?:\.{0,2}/)?(?:run|etc|var|mnt|vault)/[\w./-]+$)")
# not a credential but a rule about one: Laravel's casts and validation, form field types
FIELD_RULE = re.compile(r"^(?:hashed|encrypted|required|nullable|string|text|hidden|confirmed|sometimes|array|input|"
                        r"boolean|bcrypt|argon2\w*|optional|unique)\b[\w|:,.]*$", re.I)
# the last word of a name that says what it holds: passwordPlaceholder, tokenEndpoint, PASSWORD_RESET_URL
_NOT_CREDENTIAL_WORDS = frozenset(
    "type name url uri path file field header headers length len prefix suffix endpoint format count label policy regex "
    "pattern kind mode placeholder target ref reference input form identifier message messages error errors hint title "
    "text visible visibility toggle strength expiry expires expiration ttl timeout validator required enabled disabled "
    "component element selector attribute attr param parameter column table class provider service manager handler "
    "factory generator store storage cookie icon button link status state rule rules requirements scope issuer algorithm "
    "min max lifetime interface event action controller view page route screen dialog modal description help tooltip "
    "schema model entity dto request response alphabet charset chars characters wordlist env success succeeded failed failure "
    "changed source method root dir directory folder scheme".split())
_FIRST_WORDS = frozenset("kind type field input label".split())       # KindPassword = "password": a member of an enumeration
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def names_something_else(key: str) -> bool:
    """``passwordTarget``, ``PasswordInput.displayName``, ``PASSWORD_RESET_URL``, ``publicKeyToken``:
    the last word is a thing about a credential, not the credential."""
    if re.search(r"public.?key.?token|allow.?credentials", key, re.I):
        return True
    words = [w.lower() for w in _WORDS.findall(key)]
    while len(words) > 1 and words[-1] in ("value", "val", "default"):
        words.pop()
    return bool(words) and (words[-1] in _NOT_CREDENTIAL_WORDS or len(words) > 1 and words[0] in _FIRST_WORDS)


# where a credential is kept: /srv/app/legacy-secrets, ./data/secrets:/run/secrets:ro. Every part reads as a name; base64 does not
_PATH = re.compile(r"^(?:\.{1,2}|~)?(?:/\.?(?:[a-z][a-z0-9]*(?:[_.\-][a-z0-9]+)*|[A-Z]?[a-z]+)){2,}/?(?::[/a-z][\w./\-]*)*(?::r[ow])?$")
_BROWSER_HINTS = frozenset("new-password current-password one-time-code".split())       # <input autocomplete="...">


def is_path(value: str) -> bool:
    return bool(_PATH.match(value.strip()))


# .append("token=").append(x): the quotes closed one text and opened the next; "PASSWORD={$new}": filled in when it runs
_SWALLOWED_CODE = re.compile(r"^\)?\s*\.\s*\w+\(|\{\$\w|\$\{\w")
_NAMESPACED_TEXT = re.compile(r"[a-z]\w*:[a-z]+(?:[A-Z][a-z]+)+")       # 'shop:enterPassword': the key of a translated text


def says_its_own_key(key: str, value: str) -> bool:
    """``"openai_api_key": "openai"``: the value only names whose key it is. A password equal to a word of its name
    (ADMIN_PASSWORD = "admin") is a real one, and so is anything with a digit."""
    v = value.lower()
    return bool(re.fullmatch(r"[a-z]{4,}", v)) and not re.search(r"pass|pwd", key, re.I) and v in re.split(r"[\W_]+", key.lower())


def not_a_literal(key: str, value: str) -> bool:
    """The value is a reference, code, a label for people or a rule, not a credential."""
    v = value.strip()
    if is_path(v) or v in _BROWSER_HINTS or says_its_own_key(key, v):
        return True
    if _SWALLOWED_CODE.search(v) or _NAMESPACED_TEXT.fullmatch(v) or v.lower().startswith("anonymous@"):
        return True
    if v.startswith("phc_"):
        return True                                          # a PostHog project key is made to be in the page
    if COMPUTED_VALUE.match(v) or FIELD_RULE.match(v) or v.lower() in ("true", "false", "null", "none"):
        return True
    if re.search(r"\s", v) and _KW.search(v):
        return True                                          # "Show password", "Wrong password."
    if v == "Password" or sum(ord(c) > 127 for c in v) * 2 > len(v):
        return True                                          # a label: 'password' => 'Password', or text in another script
    if v.lower() in ("default", "external", "internal", "config", "bearer", "cookie"):
        return True                                          # where a credential comes from: sources["api_key"] = "default"
    if "_" in v and re.sub(r"[\W_]", "", v).lower() == re.sub(r"[\W_]", "", key.split(".")[-1]).lower():
        return True                                          # RESET_PASSWORD_DONE = "RESET_PASSWORD_DONE": a constant's own name
    if re.search(r"(?i)(?:^|_)no_?password$", key) and re.match(r"[!*x]", v):
        return True                                          # NO_PASSWORD = "!bot": what no hash can ever equal
    if re.fullmatch(r"[a-z]\w*(?:\.\w+)+", v) and re.fullmatch(r"[a-z]+(?:[_-][a-z]+)+|[a-z]+(?:[A-Z][a-z]+)+", v.rsplit(".", 1)[1]):
        return True                                          # 'auth.aria.show_password': the key of a translated text
    # the name a token is stored under: TOKEN_KEY = 'app-authenticationToken'
    return bool(re.search(r"token[_\-.]?key$", key, re.I) and re.search(r"token", v, re.I) and not re.search(r"\d", v))


_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def reads_as_name(value: str) -> bool:
    """``serviceAccount``, ``X-AUTH-TOKEN``, ``homer_v4_token``, ``privacy:metadata:oauth2:token``: two or more words and nothing
    else, so it names a header, a field or a kind of credential. A random token falls apart into pieces of one or two letters."""
    if not re.fullmatch(r"_*[A-Za-z][A-Za-z0-9]*(?:[-_.:/][A-Za-z0-9]+)*", value):
        return False
    parts = [p for p in re.split(r"[-_.:/]", value) if p and not re.fullmatch(r"v?\d|[A-Z\d]{1,3}", p)]
    if any(re.search(r"\d(?!$)", p) for p in parts):
        return False
    words = [w for p in parts for w in _NAME_WORD.findall(p)]
    long_ = [w for w in words if len(w) > 2]
    return len(words) >= 2 and len(words) - len(long_) <= 1 and sum(map(len, long_)) >= 4 * len(long_) and \
        all(re.search(r"[aeiouy]", w, re.I) or len(w) <= 4 for w in long_)


_PAIR = re.compile(r"""^[ \t]*["']?[\w.\-]+["']?[ \t]*(?:=>|[:=])[ \t]*(["'])((?:(?!\1)[^\\\n]|\\.)*)\1[ \t]*[,;]?[ \t\r]*$""", re.M)


def among_labels(text: str, start: int, end: int, value: str) -> bool:
    """``"showPassword": "Mostrar"`` in a list of texts for people: the value has only letters and spaces, and most of the
    entries around it are phrases or words of another alphabet. Judged by the entries, not by the file's name."""
    if not re.fullmatch(r"[^\W\d_]+(?:[ \-'\u2019/()\uff08\uff09.]+[^\W\d_]+)*[ .!:()\uff09\u2026]*", value):
        return False
    around = [m.group(2) for m in _PAIR.finditer(text, max(0, text.rfind("\n", 0, max(0, start - 1200)) + 1), end + 1200)
              if not m.start() <= start <= m.end()]
    texts = sum(1 for v in around if re.search(r"[^\W\d_]{2,}[,;:]? [^\W\d_]", v) or any(ord(c) > 127 for c in v))
    return len(around) >= 8 and texts * 5 >= len(around) * 2


_NAMES_ITSELF = re.compile(r"""\b_?([A-Z][A-Z0-9_]*)\s*=\s*["']([a-z][\w-]*)["']""")


def field_names_around(text: str, start: int, end: int) -> bool:
    """``PASSWORD = "password"`` beside ``EMAIL = "email"``: constants that hold the names of fields."""
    same = 0
    for m in _NAMES_ITSELF.finditer(text, max(0, start - 600), end + 600):
        if not m.start() <= end or not m.end() >= start:
            same += re.sub(r"[_-]", "", m.group(1)).lower() == re.sub(r"[_-]", "", m.group(2)).lower()
    return same >= 1


_COMMENTED = re.compile(r"^\s*(?://|#|\*|/\*|<!--|;|--\s|REM\s)", re.I)


def commented_out(text: str, offset: int) -> bool:
    return bool(_COMMENTED.match(text[text.rfind("\n", 0, offset) + 1:offset]))


REFERENCE_VALUE = re.compile(r"^[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)+$|^[A-Z_][A-Z0-9_]+$")


_NOT_A_VALUE = re.compile(r"[_\-.]?(?:type|name|url|uri|path|file|field|header|length|len|prefix|endpoint|format|"
                         r"count|id|label|policy|regex|pattern|kind|mode|placeholder)s?$", re.I)


def is_credential_name(key: str) -> bool:
    """True if a credential keyword is a whole "word" of the key: DB_PASSWORD, dbPassword,
    api-key yes; pwdmodule, tokenizer, getpass, token_type, password_field no."""
    for m in _KW.finditer(key):
        if _NOT_A_VALUE.fullmatch(key[m.end():]):
            continue  # names a property of the credential, not the credential itself
        before = key[m.start() - 1] if m.start() else ""
        after = key[m.end()] if m.end() < len(key) else ""
        ok_before = not before.isalpha() or (before.islower() and key[m.start()].isupper())
        ok_after = not after.isalpha() or after.isupper() or (key[m.start():m.end()].islower() and after == "s")
        if ok_before and ok_after:
            return True
    return False


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def mask(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "*" * max(0, len(value) - 2)
    return value[:4] + "*" * min(12, len(value) - 4)


KEY_BODY = re.compile(r"[A-Za-z0-9+/]{32}")        # a line of key material

GENERIC_DETECTOR = Detector("Generic secret", (), KEYWORD, GENERIC)

# A password key set to a vendor or framework default: POSTGRES_PASSWORD=postgres,
# spring.security.user.password=admin, 'password' => 'changeme'.
DEFAULT_PASSWORD = re.compile(
    r"""(?imx)
    (?<![\w.\-])(?P<key>[\w.\-]{0,200}(?:password|passwd|pwd)[\w.\-]{0,100})["']?\s*(?::=|=>|=|:)
    (?:[ \t]*|\s*(?=["']))(?P<q>["']?)(?P<val>admin|administrator|admin123|password|password1|passw0rd|root|toor|postgres|mysql|
        changeme|change_me|changeit|guest|letmein|qwerty|123456|12345678|oracle|tomcat|manager|s3cr3t)(?P=q)
    (?=\s*(?:$|[,;#)}\]]))""")
DEFAULT_DETECTOR = Detector("Default credential", (), DEFAULT_PASSWORD, DEFAULT)


def _default_hits(text: str, bare_values: bool) -> List[SecretHit]:
    out = []
    for m in DEFAULT_PASSWORD.finditer(text):
        keyname = m.group("key")
        if not m.group("q"):
            end = text.find("\n", m.end())
            rest = text[m.end():end if end != -1 else None].strip()
            if not bare_values or (rest and not rest.startswith("#")):
                continue   # userPassword = password; is a variable in source code
        if m.group("val") == "Password":
            continue                                         # a label
        if keyname.lstrip("_") == m.group("val").upper() and field_names_around(text, m.start("key"), m.end()):
            continue
        if is_credential_name(keyname) and "/" not in keyname and not names_something_else(keyname) and \
                not commented_out(text, m.start("key")):
            out.append(SecretHit(DEFAULT_DETECTOR, m.group("val"), m.start("key"), Confidence.MEDIUM,
                                 key_name=keyname))
    return out

# ---------------------------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------------------------


@dataclass
class SecretHit:
    detector: Detector
    secret: str
    offset: int                      # offset in the chunk text
    confidence: Confidence
    companions: Dict[str, str] = field(default_factory=dict)
    decoder: str = "plain"
    key_name: str = ""               # for generic findings: the variable/key name
    verification: str = "not_checked"   # verified | invalid | unknown | not_checked
    verification_detail: str = ""
    own_machine: bool = False        # postgresql://app:app@localhost/app
    commented: bool = False          # a keyword match in a line that is commented out

    @property
    def masked(self) -> str:
        return mask(self.secret)


# ---------------------------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------------------------

def _signature_hits(text: str, detectors: Iterable[Detector], decoder: str, base: int = 0,
                    only_offset: Optional[int] = None) -> List[SecretHit]:
    lower = text.lower()
    out = []
    for det in detectors:
        if det.keywords and not any(k in lower for k in det.keywords):
            continue   # keyword prefilter
        for m in det.pattern.finditer(text):
            secret = det.secret_of(m)
            if not secret:
                continue
            if det.rule_id == KEY and not KEY_BODY.search(text[m.end():m.end() + 600].split("-----END")[0]):
                continue  # only the header: a placeholder, a test's text, a key cut to "MIIE..."
            if det.min_entropy and entropy(secret) < det.min_entropy:
                continue
            if det.name == "Credentials in URL" and (PLACEHOLDER.match(secret) or
                                                     re.search(r"(?i)//user(?:name)?:pass(?:word|wd)?@", m.group(0))):
                continue
            url_end = text[m.start():m.end() + 40]
            own_machine = det.name == "Credentials in URL" and bool(re.search(r"://(\w+):\1@(?:localhost|127\.0\.0\.1)\b", url_end))
            conf = Confidence.HIGH
            if FALSE_POSITIVE_WORDS.search(secret):
                conf = Confidence.LOW
            companions = {}
            for cname, crx in det.companions:
                for cm in crx.finditer(text):
                    val = cm.group(1)
                    if val != secret and (cname != "aws_secret" or entropy(val) > 4.0):
                        companions[cname] = val
                        break
            group = "secret" if "secret" in det.pattern.groupindex else 1
            pos = base + (m.start(group) if only_offset is None else only_offset)
            out.append(SecretHit(det, secret, pos, conf, companions, decoder,
                                 own_machine=own_machine,
                                 commented=det.rule_id == GENERIC and only_offset is None and commented_out(text, pos - base)))
    return out


def _generic_hits(text: str, bare_values: bool) -> List[SecretHit]:
    out = []
    is_json = text.lstrip()[:1] in ("{", "[")
    for m in KEYWORD.finditer(text):
        if m.group("bare") and not bare_values:
            continue
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.start())
        if (line_end if line_end != -1 else len(text)) - line_start > (4000 if is_json else 1000):
            continue  # minified / generated
        if m.start() and (text[m.start() - 1] == "%" or re.fullmatch(r"\s[@:]", text[max(0, m.start() - 2):m.start()])) or re.fullmatch(r"https?://[^@\s]+", (m.group("qval") or "").strip()):
            continue  # %SECRET:db_password%: a reference; @submit-password="save" (Vue); TOKEN = "https://.../token"
        keyname = m.group("key")
        if not is_credential_name(keyname) or "/" in keyname or names_something_else(keyname):
            continue
        key = keyname.lower()
        v = (m.group("qval") or m.group("bare") or "").strip()
        if v.lower().startswith(key.split(".")[-1].split("_")[-1]):
            continue  # 'token': 'token#module-token' style documentation strings
        if not v or PLACEHOLDER.match(v) or (m.group("bare") and REFERENCE_VALUE.match(v)):
            continue
        if " " in v and not m.group("q") or not_a_literal(keyname, v) or among_labels(text, m.start("key"), m.end(), v):
            continue
        if m.group("bare") and re.fullmatch(r"[&*][A-Za-z][\w\-]*", v):
            continue                                         # secrets: *shared-secrets (a YAML anchor)
        if m.group("bare") and (re.match(r"\w+(?:\.\w+)*\[|\[\w+:?$", v) or text[line_start:m.start()].count("[") > text[line_start:m.start()].count("]")
                                and re.fullmatch(r"[A-Za-z_]\w*\W*", v)):
            continue                                         # {"password": sys.argv[1]}, tokens: [version: version]
        around = text[max(0, m.start() - 300):m.end() + 300]
        if re.search(r"api_?key", key) and re.search(r"docsearch|algolia|\bindexName\b", around, re.I):
            continue                                         # a search-only key, made to be in the page
        if any(k in key for k in ("pass", "pwd")):
            if len(v) < 6 or (" " in v and len(v.split()) > 2):
                continue
            conf = Confidence.MEDIUM
        else:
            if len(v) < 12 or entropy(v) < 3.2 or " " in v or re.fullmatch(r"[a-z_\-.]+", v) or reads_as_name(v):
                continue  # random tokens have digits or mixed case; "quoted-string" does not
            conf = Confidence.HIGH if entropy(v) > 4.0 else Confidence.MEDIUM
        if FALSE_POSITIVE_WORDS.search(v):
            conf = Confidence.LOW
        out.append(SecretHit(GENERIC_DETECTOR, v, m.start("key"), conf, key_name=keyname,
                             commented=commented_out(text, m.start("key"))))
    return out


_B64 = re.compile(r"(?<![A-Za-z0-9+/_\-])([A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_\-]{24,}={0,2})(?![A-Za-z0-9+/=_\-])")
_UNICODE_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _printable(s: str) -> bool:
    return bool(s) and sum(c.isprintable() or c in "\r\n\t" for c in s) / len(s) > 0.95


def _decoded_views(text: str):
    """Yield (decoder name, decoded text, offset of the encoded token in ``text``)."""
    seen = set()
    for m in _B64.finditer(text):
        tok = m.group(1)
        if tok in seen or len(seen) > 5000:
            continue
        seen.add(tok)
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = fn(tok + "=" * (-len(tok) % 4))
                dec = raw.decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if _printable(dec) and len(dec) >= 12:
                yield "base64", dec, m.start(1)
                break
    if "\\u" in text:
        end = -1
        for m in _UNICODE_ESC.finditer(text):                # line by line; a pattern for the line itself is quadratic
            if m.start() < end:
                continue
            start = text.rfind("\n", 0, m.start()) + 1
            end = text.find("\n", m.end())
            end = len(text) if end == -1 else end
            yield "escaped-unicode", _UNICODE_ESC.sub(lambda u: chr(int(u.group(1), 16)), text[start:end]), start


def find_secrets(text: str, detectors: List[Detector], generic: bool = True, bare_values: bool = False,
                 decode: bool = True) -> List[SecretHit]:
    """All secrets in ``text``. ``generic`` enables keyword=value matching; ``bare_values``
    also accepts unquoted values (config files)."""
    hits = _signature_hits(text, detectors, "plain") + _default_hits(text, bare_values)
    if generic:
        signature_lines = {text.count("\n", 0, h.offset) for h in hits}
        hits += [h for h in _generic_hits(text, bare_values)
                 if text.count("\n", 0, h.offset) not in signature_lines]
    if decode:
        known = {h.secret for h in hits}
        for name, dec, off in _decoded_views(text):
            for h in _signature_hits(dec, detectors, name, base=off, only_offset=0):
                if h.secret not in known:
                    known.add(h.secret)
                    hits.append(h)
    # one result per (detector, secret) in a chunk
    uniq: Dict[tuple, SecretHit] = {}
    for h in hits:
        uniq.setdefault((h.detector.name, h.secret), h)
    return list(uniq.values())
