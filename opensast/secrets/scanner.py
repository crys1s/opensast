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
from .detectors import DEFAULT, FALSE_POSITIVE_WORDS, GENERIC, Detector

# ---------------------------------------------------------------------------------------------
# Generic "keyword = value" detection (no provider prefix to anchor on)
# ---------------------------------------------------------------------------------------------

# A key starts where its run of word characters starts, and has a bounded length: unanchored, the
# search retries from every character of a long blob, which takes minutes (httpie, 24 Dec 2026).
KEYWORD = re.compile(
    r"""(?ix)
    (?<![\w.\-])(?P<key>[\w.\-]{0,200}(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|
        access[_\-]?token|client[_\-]?secret|private[_\-]?key|token|credentials?)[\w.\-]{0,100})
    ["']?\s*(?::=|=>|=|:)\s*
    (?:(?P<q>["'])(?P<qval>[^"'\n]{4,}?)(?P=q)|(?P<bare>[^\s"'#;,]{8,}))
    """)
PLACEHOLDER = re.compile(
    r"""(?ix)^(?:x+|\*+|\.+|-+|<[^>]*>|\$\{?[\w.:\-]+\}?|\{\{.*\}\}|%\(?\w*\)?s?|\$\w+|
        none|null|nil|true|false|undefined|changeme|change_me|password|secret|token|
        your[_\-\w]*|\$\(.*|example\w*|test\w*|dummy\w*|placeholder|todo|redacted|replace[_\-\w]*|
        process\.env\.\w+|os\.environ.*|getenv.*|env\(.*|ENV\[.*|\w+\(.*\)?)$""")
_KW = re.compile(r"password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|"
                 r"access[_\-]?token|client[_\-]?secret|private[_\-]?key|token|credentials?", re.I)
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


GENERIC_DETECTOR = Detector("Generic secret", (), KEYWORD, GENERIC)

# A password key set to a vendor or framework default: POSTGRES_PASSWORD=postgres,
# spring.security.user.password=admin, 'password' => 'changeme'.
DEFAULT_PASSWORD = re.compile(
    r"""(?imx)
    (?<![\w.\-])(?P<key>[\w.\-]{0,200}(?:password|passwd|pwd)[\w.\-]{0,100})["']?\s*(?::=|=>|=|:)\s*
    (?P<q>["']?)(?P<val>admin|administrator|admin123|password|password1|passw0rd|root|toor|postgres|mysql|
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
        if is_credential_name(keyname) and "/" not in keyname:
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
            if det.min_entropy and entropy(secret) < det.min_entropy:
                continue
            if det.name == "Credentials in URL" and PLACEHOLDER.match(secret):
                continue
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
            out.append(SecretHit(det, secret, pos, conf, companions, decoder))
    return out


def _generic_hits(text: str, bare_values: bool) -> List[SecretHit]:
    out = []
    for m in KEYWORD.finditer(text):
        if m.group("bare") and not bare_values:
            continue
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.start())
        if (line_end if line_end != -1 else len(text)) - line_start > 4000:
            continue  # minified / generated
        keyname = m.group("key")
        if not is_credential_name(keyname) or "/" in keyname:
            continue
        key = keyname.lower()
        v = (m.group("qval") or m.group("bare") or "").strip()
        if v.lower().startswith(key.split(".")[-1].split("_")[-1]):
            continue  # 'token': 'token#module-token' style documentation strings
        if not v or PLACEHOLDER.match(v) or (m.group("bare") and REFERENCE_VALUE.match(v)):
            continue
        if " " in v and not m.group("q"):
            continue
        if any(k in key for k in ("pass", "pwd")):
            if len(v) < 6 or (" " in v and len(v.split()) > 2):
                continue
            conf = Confidence.MEDIUM
        else:
            if len(v) < 12 or entropy(v) < 3.2 or " " in v or re.fullmatch(r"[a-z_\-.]+", v):
                continue  # random tokens have digits or mixed case; "quoted-string" does not
            conf = Confidence.HIGH if entropy(v) > 4.0 else Confidence.MEDIUM
        if FALSE_POSITIVE_WORDS.search(v):
            conf = Confidence.LOW
        out.append(SecretHit(GENERIC_DETECTOR, v, m.start("key"), conf, key_name=keyname))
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
        for m in re.finditer(r"[^\n]*\\u[0-9a-fA-F]{4}[^\n]*", text):
            dec = _UNICODE_ESC.sub(lambda u: chr(int(u.group(1), 16)), m.group(0))
            yield "escaped-unicode", dec, m.start()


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
