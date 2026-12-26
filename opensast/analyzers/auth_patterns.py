"""Authentication, session, CSRF and mass-assignment checks that are a matter of how code or
configuration is written, for every language (branch claude/auth-coverage, 13 November 2026).

Each check names the rule it reports (opensast/rules.py, rules_auth.py) and a tier. "default"
checks are precise and run in every scan. "coverage" checks are heuristics: they run only in the
broader pass of ``--profile coverage``, whose findings are low confidence and go to triage.

The checks were chosen from the gaps in the pentest checklists (docs/CHECKLIST_COVERAGE.md:
WSTG-ATHN, -ATHZ, -SESS and API2/API3/API5) and measured on the annotated test files of Semgrep's
rules (scripts/semgrep_tests.py); they are OpenSAST's own patterns, not copies of those rules.
"""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .. import rules
from ..models import Confidence, Finding
from .prefilter import lowered, possible

PY = (".py",)
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
RB = (".rb",)
PHP = (".php",)
CS = (".cs",)
JAVA = (".java",)
GO = (".go",)
KT = (".kt", ".scala")
CONF = (".yml", ".yaml", ".json", ".xml", ".properties", ".ini", ".config", ".conf", ".toml", ".env")
CODE = PY + JS + RB + PHP + CS + JAVA + GO + KT

DAY = 86400
MAX_SESSION_SECONDS = 30 * DAY            # longer than this is a "very long" session (SAST-JWT-004's bar)
SESSION_NAME = re.compile(r"sess|token|auth|sid\b|jwt|remember|login|user_?id|csrf", re.I)
SENSITIVE_ATTRS = r"(?:admin|is_admin|isAdmin|role|roles|banned|account_id|superuser|is_superuser|is_staff|" \
                  r"permissions?|verified|approved|balance|credit|owner_id|user_id|group_id)"


@dataclass
class Hit:
    rule: str
    line: int
    message: str
    confidence: Confidence = Confidence.MEDIUM
    tier: str = "default"


@dataclass
class Rx:
    """A regular expression over a file's text; ``unless`` (searched in the same file) cancels it."""
    exts: Tuple[str, ...]
    pattern: "re.Pattern"
    rule: str
    message: str
    confidence: Confidence = Confidence.MEDIUM
    tier: str = "default"
    unless: Optional["re.Pattern"] = None
    path: Optional["re.Pattern"] = None              # only files whose path matches
    requires: Optional["re.Pattern"] = None          # only files that also contain this


def rx(p: str, flags: int = 0) -> "re.Pattern":
    return re.compile(p, flags | re.M)


I = re.I
S = re.S
_ASPNET_AUTH = re.compile(r"AddJwtBearer|JwtBearerOptions|AddAuthentication|AddOpenIdConnect|UseJwtBearer")

PATTERNS: List[Rx] = [
    # ---- CSRF protection switched off (SAST-AUTHZ-001, CWE-352) ------------------------------
    Rx(PY, rx(r"""(?:\[\s*['"]WTF_CSRF_(?:ENABLED|CHECK_DEFAULT)['"]\s*\]|\.WTF_CSRF_(?:ENABLED|CHECK_DEFAULT)|"""
              r"""^\s*WTF_CSRF_(?:ENABLED|CHECK_DEFAULT))\s*=\s*False\b"""),
       "SAST-AUTHZ-001", "Flask-WTF's CSRF protection is turned off.", Confidence.HIGH),
    Rx(PHP, rx(r"""['"]csrf_protection['"]\s*=>\s*false\b""", I), "SAST-AUTHZ-001",
       "This Symfony form turns CSRF protection off.", Confidence.HIGH),
    Rx(PHP, rx(r"""['"]csrf_protection['"]\s*=>\s*\$\w+"""), "SAST-AUTHZ-001",
       "This Symfony form's CSRF protection depends on a variable; check that it is never false.",
       Confidence.LOW, "coverage"),
    Rx((".yml", ".yaml"), rx(r"""^\s*csrf_protection\s*:\s*(?:false|~|null)\s*$""", I), "SAST-AUTHZ-001",
       "Symfony's CSRF protection is turned off in the framework configuration.", Confidence.HIGH,
       path=re.compile(r"(?:^|/)(?:config|app)/", I)),
    Rx(CS, rx(r"""\[\s*IgnoreAntiforgeryToken\b"""), "SAST-AUTHZ-001",
       "[IgnoreAntiforgeryToken] turns off ASP.NET Core's anti-forgery check for this action or controller.",
       Confidence.HIGH),

    Rx(PY, rx(r"""\b(?:set_default_csrf_options\s*\([^)]*\brequire_csrf\s*=\s*False|\brequire_csrf\s*=\s*False|"""
              r"""\bcheck_origin\s*=\s*False)"""), "SAST-AUTHZ-001",
       "Pyramid's CSRF check (token or origin) is turned off.", Confidence.HIGH),
    Rx(RB, rx(r"""^\s*(?:skip_forgery_protection\b|skip_before_(?:action|filter)\s*:verify_authenticity_token\b|"""
              r"""protect_from_forgery\b[^\n]*\bexcept\s*:)"""), "SAST-AUTHZ-001",
       "Rails' CSRF check is skipped for this controller (or some of its actions).", Confidence.HIGH),
    Rx(RB, rx(r"""^\s*skip_(?:before_)?(?:action|filter)\s*:(?:authenticate\w*!?|require_\w*login\w*|login_required|"""
              r"""require_user|authorize\w*!?|check_\w*auth\w*)(?![^\n]*(?::only\s*=>|\bonly\s*:))[^\n]*$"""),
       "SAST-AUTHZ-003",
       "This controller skips the authentication filter for every action except a list (or for all of them), so "
       "any action added later is public by default; skip it with only: for the public actions instead.",
       Confidence.MEDIUM),
    Rx(GO, rx(r"""\bCheckOrigin\s*:\s*func\s*\([^)]*\)\s*bool\s*\{\s*return\s+true\s*;?\s*\}"""), "SAST-WEB-001",
       "The WebSocket upgrader accepts connections from any origin (CheckOrigin always returns true), so any "
       "site can open an authenticated socket (cross-site WebSocket hijacking).", Confidence.HIGH),

    # ---- mass assignment (SAST-INTEG-004, CWE-915) -------------------------------------------
    Rx(PY, rx(r"""\(\s*\*\*\s*request\.(?:POST|GET|data|json|form|args|values|query_params)\b(?:\.dict\(\))?\s*[,)]"""),
       "SAST-INTEG-004", "The whole request is unpacked into a model, so the client can set any field (role, "
       "is_staff, owner ...).", Confidence.HIGH),
    Rx(RB, rx(r"""\.(?:new|create|create!|update|update!|update_attributes|update_attributes!|assign_attributes|"""
              r"""attributes=)\s*\(?\s*params(?:\[\s*:\w+\s*\]|\.to_unsafe_h(?:ash)?)?\s*\)?\s*$"""), "SAST-INTEG-004",
       "The model is built or updated from raw params, so the client can set any attribute.", Confidence.HIGH),
    Rx(RB, rx(r"""\bwithout_protection\s*(?::|=>)\s*true\b"""), "SAST-INTEG-004",
       "without_protection: true turns mass-assignment protection off.", Confidence.HIGH),
    Rx(RB, rx(r"""\.create_with\s*\(\s*params\b(?![^)\n]*\.permit\b)"""), "SAST-INTEG-004",
       "create_with(params...) assigns request attributes without strong parameters.", Confidence.HIGH),
    Rx(JS, rx(r"""\bObject\.assign\s*\(\s*[\w.$]+\s*,\s*(?:\{[^{}]*:\s*)?req(?:uest)?\.(?:body|query|params)\b"""),
       "SAST-INTEG-004", "Request data is merged into an object with Object.assign, so the client can set (or "
       "overwrite) any of its properties.", Confidence.MEDIUM),
    Rx(RB, rx(r"""\battr_accessible\b[^\n]*(?:,\s*\n[^\n]*)*:""" + SENSITIVE_ATTRS + r"""\b"""), "SAST-INTEG-004",
       "attr_accessible lets a client set a privileged attribute (admin, role, account ...) through mass "
       "assignment.", Confidence.MEDIUM),
    Rx(RB, rx(r"""\.permit\s*\([^)]*:""" + SENSITIVE_ATTRS + r"""\b"""), "SAST-INTEG-004",
       "Strong parameters permit a privileged attribute (admin, role, account ...), so the client can set it.",
       Confidence.MEDIUM),
    Rx(PY, rx(r"""^\s*fields\s*=\s*['"]__all__['"]"""), "SAST-INTEG-004",
       "fields = '__all__' binds every model field from the request, including ones the client must not set.",
       Confidence.MEDIUM, unless=rx(r"""^\s*read_only_fields\s*=""")),

    # ---- hard-coded JWT and session secrets (SAST-JWT-002, SAST-SECRET-001) ------------------
    Rx(JS, rx(r"""\bsecretOrKey\s*:\s*['"`][^'"`\n]{1,200}['"`]"""), "SAST-JWT-002",
       "passport-jwt's verification key is a string literal.", Confidence.HIGH),
    Rx(JS, rx(r"""\b(?:clientSecret|consumerSecret|client_secret)\s*:\s*['"`][^'"`\n]{4,200}['"`]"""), "SAST-SECRET-001",
       "An OAuth client secret is a string literal.", Confidence.HIGH),
    Rx(JS, rx(r"""\bsecret\s*:\s*['"`][^'"`\n]{1,200}['"`]\s*,(?=[^{}]{0,400}?\b(?:resave|saveUninitialized|rolling|"""
              r"""store|cookie|genid|unset)\s*:)""", S), "SAST-SECRET-001",
       "The session signing secret is a string literal; anyone who reads the code can forge sessions.",
       Confidence.HIGH),
    Rx(JS, rx(r"""\b(?:resave|saveUninitialized|rolling|store|cookie|genid|unset)\s*:[^{}]{0,400}?,\s*secret\s*:\s*"""
              r"""['"`][^'"`\n]{1,200}['"`]""", S), "SAST-SECRET-001",
       "The session signing secret is a string literal; anyone who reads the code can forge sessions.",
       Confidence.HIGH),
    Rx(JS, rx(r"""(?<!['"`\w])cookieParser\s*\(\s*['"`][^'"`\n]{1,200}['"`]"""), "SAST-SECRET-001",
       "The cookie signing secret is a string literal; anyone who reads the code can forge signed cookies.",
       Confidence.HIGH),
    Rx(KT, rx(r"""\bJwt(?:Circe|Json|Spray|Json4s)?\.(?:encode|decode\w*)\s*\([^\n]*?,\s*"[^"\n]{1,200}"\s*,"""),
       "SAST-JWT-002", "The JWT key is a string literal.", Confidence.HIGH),

    # ---- JWT lifetime not validated (SAST-JWT-004, CWE-613) ----------------------------------
    # request authentication (JwtBearer) is the default tier; elsewhere (a licence file's own token
    # check, as in AutoMapper) it may be deliberate, so coverage
    Rx(CS, rx(r"""\b(?:ValidateLifetime|RequireExpirationTime)\s*=\s*false\b"""), "SAST-JWT-004",
       "Token lifetime is not validated, so an expired (or never-expiring) token is accepted.", Confidence.HIGH,
       requires=_ASPNET_AUTH),
    Rx(CS, rx(r"""\b(?:ValidateLifetime|RequireExpirationTime)\s*=\s*false\b"""), "SAST-JWT-004",
       "Token lifetime is not validated, so an expired (or never-expiring) token is accepted.", Confidence.LOW,
       "coverage", unless=_ASPNET_AUTH),

    # ---- cookie flags (SAST-CONF-004/007, SAST-SESS-002) -------------------------------------
    Rx(RB, rx(r"""\bsession_store\b[^\n]*(?::secure\s*=>|\bsecure\s*:)\s*false\b"""), "SAST-CONF-004",
       "The Rails session cookie is sent over plain HTTP (secure: false).", Confidence.HIGH),
    Rx(RB, rx(r"""\bsession_store\b[^\n]*(?::httponly\s*=>|\bhttponly\s*:)\s*false\b"""), "SAST-CONF-007",
       "The Rails session cookie can be read by JavaScript (httponly: false).", Confidence.HIGH),
    Rx(RB, rx(r"""(?::session_http_only\s*=>|\bsession_http_only\s*:)\s*false\b"""), "SAST-CONF-007",
       "The Rails session cookie can be read by JavaScript (session_http_only: false).", Confidence.HIGH),
    Rx(RB, rx(r"""(?::session_secure\s*=>|\bsession_secure\s*:)\s*false\b"""), "SAST-CONF-004",
       "The Rails session cookie is sent over plain HTTP (session_secure: false).", Confidence.HIGH),
    Rx(JS, rx(r"""\bsameSite\s*:\s*['"]none['"]""", I), "SAST-SESS-002",
       "A cookie is set with SameSite=None; for a session cookie that sends it on every cross-site request.",
       Confidence.LOW, "coverage"),
    Rx(PY + CONF, rx(r"""\b(?:SESSION_COOKIE_SAMESITE|CSRF_COOKIE_SAMESITE)\s*[=:]\s*['"]?None['"]?"""),
       "SAST-SESS-002", "The session (or CSRF) cookie is set with SameSite=None.", Confidence.HIGH),
    Rx(PHP + (".ini",), rx(r"""\bsession\.cookie_samesite['"]?\s*[,=]\s*['"]?None\b""", I), "SAST-SESS-002",
       "PHP's session cookie is set with SameSite=None.", Confidence.HIGH),

    # ---- unauthenticated LDAP bind (SAST-AUTH-004, CWE-287) ----------------------------------
    Rx(PHP, rx(r"""\bldap_bind\s*\(\s*[^,()]+\)""", I), "SAST-AUTH-004",
       "ldap_bind() with no DN and password is an anonymous bind: it succeeds without any credentials.",
       Confidence.HIGH),
    Rx(PHP, rx(r"""\bldap_bind\s*\(\s*[^,()]+,\s*[^,()]+\)""", I), "SAST-AUTH-004",
       "ldap_bind() with a DN and no password is an unauthenticated bind: many servers accept it as a login.",
       Confidence.HIGH),
    Rx(PHP, rx(r"""\bldap_bind\s*\(\s*[^,()]+,\s*[^,()]+,\s*(?:NULL|null|''|"")\s*\)"""), "SAST-AUTH-004",
       "ldap_bind() with an empty password is an unauthenticated bind: many servers accept it as a login.",
       Confidence.HIGH),

    # ---- SAML (SAST-SAML-001/002) ------------------------------------------------------------
    Rx(CODE + CONF, rx(r"""['"]?\b(?:wantAssertionsSigned|wantMessagesSigned|wantResponseSigned|want_assertions_signed|"""
                       r"""want_messages_signed|WantAssertionsSigned|WantResponseSigned|requireSignedAssertions|"""
                       r"""RequireSignedAssertions)\b['"]?\s*(?:[:=]>?|\(|\]\s*=)\s*(?:false|False|FALSE|0)\b"""),
       "SAST-SAML-001", "Unsigned SAML assertions or responses are accepted.", Confidence.HIGH),
    Rx(CODE + CONF, rx(r"""\b(?:setWantAssertionsSigned|wantAssertionsSigned|setAuthnRequestsSigned|"""
                       r"""setRequireSignedAssertions)\s*\(\s*false\s*\)"""),
       "SAST-SAML-001", "Unsigned SAML assertions are accepted.", Confidence.HIGH),
    Rx(PY + JS + CONF, rx(r"""['"]strict['"]\s*:\s*(?:false|False)\b"""), "SAST-SAML-001",
       "python3-saml / OneLogin settings with strict mode off: unsigned or invalid SAML messages are accepted.",
       Confidence.HIGH, unless=None, path=None),
    Rx(CODE + CONF, rx(r"""\bCertificateValidationMode\s*=\s*(?:System\.ServiceModel\.Security\.)?"""
                       r"""X509CertificateValidationMode\.None\b"""),
       "SAST-SAML-002", "The SAML IdP's signing certificate is not validated.", Confidence.HIGH),
    Rx(RB, rx(r"""\bskip_(?:conditions|subject_confirmation|audience|recipient_check|destination|authnstatement)\s*"""
              r"""(?::|=>)\s*true\b"""), "SAST-SAML-002",
       "ruby-saml is told to skip a check of the assertion (conditions, audience, recipient ...).", Confidence.HIGH),
    Rx(JS + CONF, rx(r"""\bacceptedClockSkewMs\s*:\s*(?:-1|\d{7,})\b"""), "SAST-SAML-002",
       "A huge (or unlimited) SAML clock skew accepts expired assertions.", Confidence.HIGH),
    Rx(JS + CONF, rx(r"""\bvalidateInResponseTo\s*:\s*(?:false|['"]never['"])"""), "SAST-SAML-002",
       "InResponseTo is not validated, so a captured SAML response can be replayed.", Confidence.MEDIUM),
    # ---- G6.8 rest (15 November 2026): authn response, logout, clock drift, validators, algorithms, XSW
    Rx(CODE + CONF, rx(r"""['"]?\bwantAuthnResponseSigned\b['"]?\s*[:=]\s*false\b"""), "SAST-SAML-001",
       "Unsigned SAML authentication responses are accepted.", Confidence.HIGH),
    Rx(JAVA + KT, rx(r"""\bset(?:Assertion(?:Signature)?|Response)Validator\s*\([^;]{0,240}?"""
                     r"""Saml2ResponseValidatorResult\s*\.\s*success\s*\(\s*\)""", S), "SAST-SAML-001",
       "The SAML response or assertion validator always succeeds, so signatures and conditions are not checked.",
       Confidence.HIGH),
    Rx(CODE + CONF, rx(r"""['"]?\b(?:set)?(?:[wW]ant|[rR]equire)Logout(?:Request|Response)Signed\b['"]?\s*"""
                       r"""(?:[:=]>?\s*|\(\s*)(?:false|False|FALSE)\b"""), "SAST-SAML-002",
       "Unsigned SAML logout messages are accepted, so anyone can end a user's session or replay a logout.",
       Confidence.MEDIUM),
    Rx(RB, rx(r"""\ballowed_clock_drift\s*(?:=|:|=>)\s*(?:(?:[3-9]\d{2}|\d{4,})(?:\.\d+)?\b|\d+(?:\.\d+)?\s*\.\s*"""
              r"""(?:hours?|days?|weeks?)\b|(?:[6-9]|\d{2,})\s*\.\s*minutes?\b)"""), "SAST-SAML-002",
       "ruby-saml allows five minutes or more of clock drift, so expired assertions are still accepted.",
       Confidence.HIGH),
    Rx(CODE + CONF, rx(r"""['"]?\b(?:signatureAlgorithm|signature_algorithm|digestAlgorithm|digest_algorithm|"""
                       r"""certFingerprintAlgorithm|idp_cert_fingerprint_algorithm|signature_method|digest_method)\b"""
                       r"""['"]?\s*(?:[:=]>?|=)\s*['"]?(?:sha-?1\b|https?://www\.w3\.org/2000/09/xmldsig#(?:rsa-|dsa-)?sha1\b)""",
                       I), "SAST-SAML-003",
       "SAML signatures or the IdP certificate fingerprint use SHA-1.", Confidence.HIGH, requires=re.compile(
           r"saml|onelogin|xmldsig|idp", re.I)),
    Rx(CODE + CONF, rx(r"""\b(?:XMLSecurity::Document::(?:RSA_|DSA_)?SHA1|OneLogin_Saml2_Constants(?:::|\.)(?:RSA_|DSA_)?"""
                       r"""SHA1)\b"""), "SAST-SAML-003",
       "SAML signatures or the IdP certificate fingerprint use SHA-1.", Confidence.HIGH),
    Rx(CODE + CONF, rx(r"""['"]?\b(?:idp_cert_fingerprint|certFingerprint|idpCertFingerprint)\b['"]?\s*(?:[:=]>?|=)\s*"""
                       r"""['"](?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}['"]"""), "SAST-SAML-003",
       "The IdP certificate is pinned by a SHA-1 fingerprint (20 bytes).", Confidence.MEDIUM),
    # XML signature wrapping: the signature is checked, then the assertion is read from the whole document
    Rx(JS, rx(r"""\.getElementsByTagName(?:NS)?\s*\([^)]*['"](?:saml2?:)?(?:Assertion|NameID|Subject|Attribute)['"]"""),
       "SAST-SAML-004", "The SAML assertion is read from the whole document after checkSignature(), not from the "
       "signed reference, so a second, unsigned assertion can be wrapped in (XML signature wrapping).",
       Confidence.MEDIUM, requires=re.compile(r"\bcheckSignature\s*\("),
       unless=re.compile(r"getSignedReferences\s*\(|signedReferences\b")),
    Rx(PY, rx(r"""\.(?:find|findall|iterfind|iter|xpath)\s*\(\s*['"][^'"]*(?:Assertion|NameID)\b"""), "SAST-SAML-004",
       "The SAML assertion is read from the parsed document instead of the verified result (signed_xml), so a "
       "second, unsigned assertion can be wrapped in (XML signature wrapping).", Confidence.MEDIUM,
       requires=re.compile(r"\bXMLVerifier\s*\(|\bxmlsec\.SignatureContext\s*\("),
       unless=re.compile(r"\.signed_xml\b|\.signed_data\b")),
    Rx(JAVA + KT, rx(r"""\.getElementsByTagName(?:NS)?\s*\([^)]*"(?:saml2?:)?(?:Assertion|NameID|Subject|Attribute)\""""),
       "SAST-SAML-004", "The SAML assertion is looked up by tag name in a document whose signature was validated "
       "separately, so a second, unsigned assertion can be wrapped in (XML signature wrapping).", Confidence.MEDIUM,
       requires=re.compile(r"\bDOMValidateContext\b|\bXMLSignature\b"),
       unless=re.compile(r"\.getReferences\s*\(|\bsetIdAttribute(?:NS|Node)?\s*\(")),
]

# strict mode is a python3-saml / OneLogin setting only when the file is a SAML configuration
SAML_FILE = re.compile(r"onelogin|python3[-_]saml|OneLogin_Saml2|\bsaml2?\b|\"idp\"\s*:|'idp'\s*:", re.I)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _num(expr: str) -> Optional[float]:
    """A product/sum of integer literals (60 * 60 * 24 * 90, 7_776_000), or None."""
    expr = expr.replace("_", "").strip()
    if not re.fullmatch(r"[\d\s*+().]+", expr):
        return None
    try:
        return float(eval(expr, {"__builtins__": {}}, {}))       # digits and * + ( ) only
    except Exception:
        return None


def long_sessions(rel: str, text: str) -> List[Hit]:
    """Session lifetimes over 30 days in framework settings (SAST-JWT-004, CWE-613)."""
    out = []
    checks = [
        (PY, r"\bSESSION_COOKIE_AGE\s*=\s*([\d_\s*+()]+)", 1.0, "Django's session cookie lives"),
        (PY, r"\bPERMANENT_SESSION_LIFETIME\s*=\s*(?:datetime\.)?timedelta\(\s*days\s*=\s*([\d_]+)", DAY,
         "Flask's permanent session lives"),
        (PY, r"\bREMEMBER_COOKIE_DURATION\s*=\s*(?:datetime\.)?timedelta\(\s*days\s*=\s*([\d_]+)", DAY,
         "Flask-Login's remember-me cookie lives"),
        (JS, r"\bcookie\s*:\s*\{[^{}]*?\bmaxAge\s*:\s*([\d_\s*+()]+)", 0.001, "The session cookie lives"),
        (PHP + (".ini",), r"\bsession\.(?:gc_maxlifetime|cookie_lifetime)['\"]?\s*[,=]\s*['\"]?([\d_]+)", 1.0,
         "PHP's session lives"),
        ((".properties",), r"\bserver\.servlet\.session\.timeout\s*=\s*([\d_]+)\s*$", 1.0, "The servlet session lives"),
        (CS, r"\bExpireTimeSpan\s*=\s*TimeSpan\.FromDays\(\s*([\d_]+)", DAY, "The authentication cookie lives"),
    ]
    for exts, pat, scale, what in checks:
        if not rel.endswith(exts):
            continue
        for m in re.finditer(pat, text, re.M):
            v = _num(m.group(1))
            if v is not None and v * scale > MAX_SESSION_SECONDS:
                days = int(v * scale // DAY)
                out.append(Hit("SAST-JWT-004", _line(text, m.start()),
                               f"{what} {days} days; a stolen session stays valid that long. Keep it to hours or "
                               "a few days, with an idle timeout.", Confidence.HIGH))
    return out


def _balanced(text: str, start: int) -> str:
    """The text from ``start`` (just after an opening brace) to the matching closing brace."""
    depth, i = 1, start
    while i < len(text) and depth:
        c = text[i]
        depth += c == "{"
        depth -= c == "}"
        i += 1
    return text[start:i]


def message_handlers(rel: str, text: str) -> List[Hit]:
    """``addEventListener('message', handler)`` whose handler never reads ``event.origin``
    (SAST-WEB-001, CWE-346): any page can send it data."""
    if not rel.endswith(JS + (".html", ".htm")):
        return []
    out = []
    if re.search(r"skipWaiting|clients\.claim|importScripts|EventListener\s*\(\s*['\"](?:fetch|install|activate)['\"]", text):
        return []                                            # a (service) worker gets messages from its own site only
    page = re.search(r"\b(?:document|window)\b", text)
    # the window's handler, not that of a WebSocket, worker, port or channel (socket.onmessage = ...)
    for m in re.finditer(r"""(?:(?<![\w$.)\]])|\b(?:window|globalThis)\.)(?:addEventListener\s*\(\s*['"]message['"]\s*,\s*|onmessage\s*=\s*)""", text):
        if not page and "addEventListener" not in m.group(0):
            continue                                         # a worker script's own onmessage
        rest = text[m.end():m.end() + 4000]
        body = None
        b = re.match(r"""(?:async\s+)?(?:function\b[^{]*|\(?[\w\s,{}]*\)?\s*=>\s*)\{""", rest)
        if b:
            body = _balanced(rest, b.end())
        else:
            name = re.match(r"([A-Za-z_$][\w$]*)", rest)
            if name:
                d = re.search(r"(?:function\s+" + re.escape(name.group(1)) + r"\s*\([^)]*\)\s*\{|"
                              r"\b" + re.escape(name.group(1)) + r"\s*=\s*(?:function\b[^{]*|\([^)]*\)\s*=>\s*)\{)", text)
                if d:
                    body = _balanced(text, d.end())
        if body is not None and not re.search(r"\.origin\b|\borigin\s*[!=]==?|\bsource\s*[!=]==?", body):
            out.append(Hit("SAST-WEB-001", _line(text, m.start()),
                           "This message handler never checks event.origin, so any site can post data to it.",
                           Confidence.MEDIUM))
    return out


def ruby_secrets(rel: str, text: str) -> List[Hit]:
    """``JWT.encode payload, KEY`` / ``OpenSSL::PKey::RSA.new pem, PASS`` / ``to_pem(cipher, PASS)``
    with a literal, or a variable or constant assigned a literal in the same file (SAST-JWT-002,
    SAST-SECRET-001)."""
    if not rel.endswith(RB):
        return []
    lits = {m.group(1) for m in re.finditer(r"""^\s*([$@]{0,2}\w+)\s*=\s*['"][^'"\n]+['"]\s*$""", text, re.M)}
    arg = r"""(?:['"][^'"\n]+['"]|[$@]{0,2}\w+)"""
    out = []
    checks = [
        (r"\bJWT\.(?:encode|decode)[\s(]+[^,\n]+?,\s*(" + arg + r")", "SAST-JWT-002", "The JWT key is hard-coded."),
        (r"\bOpenSSL::PKey::RSA\.new[\s(]+[^,\n]+?,\s*(" + arg + r")", "SAST-SECRET-001",
         "The RSA key's passphrase is hard-coded."),
        (r"\.(?:to_pem|export)\s*\(\s*[^,\n]+,\s*(" + arg + r")\s*\)", "SAST-SECRET-001",
         "The private key is encrypted with a hard-coded passphrase."),
    ]
    for pat, rule, msg in checks:
        for m in re.finditer(pat, text):
            a = m.group(1)
            if a[0] in "'\"" or a in lits:
                out.append(Hit(rule, _line(text, m.start()), msg, Confidence.HIGH))
    return out


def js_secrets(rel: str, text: str) -> List[Hit]:
    """Signing keys given as a literal, or as a name the file assigns a literal, where the JS
    engine's value checks do not reach: jose's ``JWT.sign(payload, key)``, express-jwt's
    ``jwt({ secret })``, passport-jwt's ``secretOrKey``, express-session's ``secret`` and
    ``crypto.createHmac(alg, key)`` (SAST-JWT-002, SAST-SECRET-001)."""
    if not rel.endswith(JS):
        return []
    lits = {m.group(1) for m in re.finditer(r"""\b(?:const|let|var)\s+(\w+)\s*=\s*(?:JWK\.asKey\(\s*)?['"`][^'"`\n]+"""
                                            r"""['"`]\s*\)?\s*;?\s*$""", text, re.M)}
    arg = r"""(?:JWK\.asKey\(\s*['"`][^'"`\n]+['"`]\s*\)|['"`][^'"`\n]+['"`]|[A-Za-z_$][\w$]*)"""
    checks = []
    if re.search(r"""require\(\s*['"]jose['"]\s*\)|from\s+['"]jose['"]""", text):
        checks.append((r"\bJWT\.(?:sign|verify)\s*\(\s*[^,()]+,\s*(" + arg + r")", "SAST-JWT-002",
                       "The JWT key is hard-coded."))
    if re.search(r"""['"]express-jwt['"]""", text):
        checks.append((r"""\b(?:jwt|expressjwt|expressJwt)\s*\(\s*\{[^{}]*?\bsecret\s*:\s*(""" + arg + r")",
                       "SAST-JWT-002", "express-jwt verifies tokens with a hard-coded secret."))
    if re.search(r"""['"]passport-jwt['"]""", text):
        checks.append((r"\bsecretOrKey\s*:\s*(" + arg + r")", "SAST-JWT-002",
                       "passport-jwt verifies tokens with a hard-coded key."))
    if re.search(r"""['"]express-session['"]|['"]cookie-session['"]""", text):
        checks.append((r"\bsecret\s*:\s*(" + arg + r")\s*,", "SAST-SECRET-001",
                       "The session signing secret is hard-coded; anyone who reads the code can forge sessions."))
    checks.append((r"\bcreateHmac\s*\(\s*[^,()]+,\s*(" + arg + r")\s*\)", "SAST-SECRET-001",
                   "The HMAC key is hard-coded."))
    out = []
    for pat, rule, msg in checks:
        for m in re.finditer(pat, text, re.S):
            a = m.group(1)
            if a[0] in "'\"`" or a.startswith("JWK.asKey") or a in lits:
                out.append(Hit(rule, _line(text, m.start(1)), msg, Confidence.HIGH))
    return out


def go_cookies(rel: str, text: str) -> List[Hit]:
    """``http.Cookie{...}`` without ``HttpOnly: true`` (SAST-CONF-007) or ``Secure: true``
    (SAST-CONF-004); session-like names default tier, others coverage."""
    if not rel.endswith(GO) or "Cookie{" not in text:
        return []
    out = []
    for m in re.finditer(r"\bhttp\.Cookie\s*\{", text):
        body = _balanced(text, m.end())
        name = re.search(r"""\bName\s*:\s*("[^"]*"|\w+)""", body)
        cname = name.group(1).strip('"') if name else ""
        tier = "default" if SESSION_NAME.search(cname) else "coverage"
        conf = Confidence.MEDIUM if tier == "default" else Confidence.LOW
        if not re.search(r"\bHttpOnly\s*:\s*true\b", body):
            out.append(Hit("SAST-CONF-007", _line(text, m.start()), "This cookie is created without HttpOnly: true, so "
                           "scripts on the page can read it.", conf, tier))
        if not re.search(r"\bSecure\s*:\s*true\b", body):
            out.append(Hit("SAST-CONF-004", _line(text, m.start()), "This cookie is created without Secure: true, so it "
                           "is also sent over plain HTTP.", conf, tier))
    return out


def java_cookies(rel: str, text: str) -> List[Hit]:
    """``new Cookie(name, value)`` added to the response with no setHttpOnly(true) (SAST-CONF-007) or
    setSecure(true) (SAST-CONF-004). Session-like names are default tier, others coverage."""
    if not rel.endswith(JAVA) or "addCookie" not in text:
        return []
    out = []
    decls = {m.group(1): m.group(2).strip('"') for m in re.finditer(
        r"""\bCookie\s+(\w+)\s*=\s*new\s+(?:[\w.]+\.)?Cookie\s*\(\s*("[^"]*"|[\w.]+)""", text)}
    for m in re.finditer(r"\.addCookie\s*\(\s*(\w+)\s*\)", text):
        var = m.group(1)
        if var not in decls:
            continue
        name = decls[var]
        tier = "default" if SESSION_NAME.search(name) else "coverage"
        conf = Confidence.MEDIUM if tier == "default" else Confidence.LOW
        before = text[:m.start()]
        # (a missing setHttpOnly(true) is SAST-CONF-007's existing Java pattern, reported at new Cookie(...))
        if not re.search(r"\b" + re.escape(var) + r"\.setSecure\s*\(\s*true\s*\)", before):
            out.append(Hit("SAST-CONF-004", _line(text, m.start()),
                           f"The '{name}' cookie is added without setSecure(true), so it is also sent over plain "
                           "HTTP.", conf, tier))
    return out


# ---- Python, on the syntax tree -----------------------------------------------------------------

def _kw(c: ast.Call, name: str):
    for k in c.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_true(v) -> bool:
    return isinstance(v, ast.Constant) and v.value is True


def _const_str(v) -> Optional[str]:
    return v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else None


def python_checks(rel: str, text: str) -> List[Hit]:
    if not rel.endswith(PY):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    out: List[Hit] = []
    consts: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and _const_str(node.value):
            consts.setdefault(node.targets[0].id, node.value.value)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            out += _py_call(node, consts)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out += _py_function(node)
    return out


def _py_call(c: ast.Call, consts: Dict[str, str]) -> List[Hit]:
    f = c.func
    name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
    base = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else ""
    out = []
    opaque = any(k.arg is None for k in c.keywords)      # **kwargs: the flags are set where we cannot see
    # PyJWT with a literal key (SAST-JWT-002)
    if name in ("encode", "decode") and base == "jwt" and len(c.args) >= 2:
        key = c.args[1]
        if _const_str(key) or (isinstance(key, ast.Name) and key.id in consts):
            out.append(Hit("SAST-JWT-002", c.lineno, "The JWT key is a string literal (or a constant set to one).",
                           Confidence.HIGH))
    # cookies (SAST-CONF-004, SAST-CONF-007, SAST-SESS-002)
    if name in ("set_cookie", "set_signed_cookie") and isinstance(f, ast.Attribute) and not opaque:
        cname = _const_str(c.args[0]) if c.args else _const_str(_kw(c, "key"))
        tier = "default" if cname and SESSION_NAME.search(cname) else "coverage"
        conf = Confidence.MEDIUM if tier == "default" else Confidence.LOW
        label = f"The '{cname}' cookie" if cname else "This cookie"
        if not _is_true(_kw(c, "secure")):
            out.append(Hit("SAST-CONF-004", c.lineno, f"{label} is set without secure=True, so it is also sent over "
                                                      "plain HTTP.", conf, tier))
        if not _is_true(_kw(c, "httponly")):
            out.append(Hit("SAST-CONF-007", c.lineno, f"{label} is set without httponly=True, so scripts can read "
                                                      "it.", conf, tier))
        if _const_str(_kw(c, "samesite")) == "None":
            out.append(Hit("SAST-SESS-002", c.lineno, f"{label} is set with samesite='None'.", conf, tier))
    # Pyramid's auth ticket cookie: unsafe by default (SAST-CONF-004/007, SAST-SESS-002)
    if name in ("AuthTktAuthenticationPolicy", "AuthTktCookieHelper") and not opaque:
        if not _is_true(_kw(c, "secure")):
            out.append(Hit("SAST-CONF-004", c.lineno, "Pyramid's auth ticket cookie is not marked secure (its "
                                                      "default), so it is sent over plain HTTP.", Confidence.HIGH))
        if not (_is_true(_kw(c, "httponly")) or _is_true(_kw(c, "http_only"))):
            out.append(Hit("SAST-CONF-007", c.lineno, "Pyramid's auth ticket cookie is not httponly (its default), "
                                                      "so scripts can read it.", Confidence.HIGH))
        ss = _kw(c, "samesite")
        if isinstance(ss, ast.Constant) and ss.value in (None, "None"):
            out.append(Hit("SAST-SESS-002", c.lineno, "Pyramid's auth ticket cookie is set with samesite=None.",
                           Confidence.HIGH))
    # python3-saml settings dict with strict off is in PATTERNS; weak password length here
    return out


_PASSWORD = re.compile(r"pass(?:word|wd)?|pwd", re.I)
_INVALIDATE = {"flush", "invalidate", "logout", "logout_user", "clear", "destroy", "forget", "cycle_key",
               "revoke", "delete", "pop", "abandon", "signout", "sign_out"}
_COOKIE_CLEAR = {"delete_cookie", "set_cookie", "unset_jwt_cookies"}


def _py_function(fn) -> List[Hit]:
    out = []
    # a custom minimum length below 8 (SAST-AUTH-002, CWE-521)
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Lt, ast.LtE)):
            left, right = node.left, node.comparators[0]
            if isinstance(left, ast.Call) and isinstance(left.func, ast.Name) and left.func.id == "len" and \
                    left.args and isinstance(left.args[0], ast.Name) and _PASSWORD.search(left.args[0].id) and \
                    isinstance(right, ast.Constant) and isinstance(right.value, int):
                minimum = right.value + (1 if isinstance(node.ops[0], ast.LtE) else 0)
                if minimum < 8:
                    out.append(Hit("SAST-AUTH-002", node.lineno, f"Passwords as short as {minimum} characters are "
                                   "accepted; require at least 8 (NIST SP 800-63B) and check breached-password "
                                   "lists.", Confidence.MEDIUM))
    # logout that only clears a cookie (SAST-SESS-003, coverage)
    if re.search(r"log_?out|sign_?out", fn.name, re.I):
        calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
        names = {(n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) for n in calls}
        if names & _COOKIE_CLEAR and not names & _INVALIDATE:
            out.append(Hit("SAST-SESS-003", fn.lineno, "This logout handler clears the cookie but never ends the "
                           "server-side session (session.flush(), logout(request), logout_user()).",
                           Confidence.LOW, "coverage"))
    # Django: set_password() with no password validation (SAST-AUTH-002, coverage)
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
    names = {(n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) for n in calls}
    if "set_password" in names and not names & {"validate_password", "is_valid", "full_clean", "clean_password2"}:
        line = next(n.lineno for n in calls if (n.func.attr if isinstance(n.func, ast.Attribute)
                                                else getattr(n.func, "id", "")) == "set_password")
        out.append(Hit("SAST-AUTH-002", line, "set_password() is called without validate_password(), so the "
                       "project's password validators are skipped.", Confidence.LOW, "coverage"))
    return out


def password_lengths(rel: str, text: str) -> List[Hit]:
    """``password.length < 6``, ``strlen($password) < 6`` and the like in the other languages (SAST-AUTH-002)."""
    if rel.endswith(PY):
        return []
    out = []
    for m in re.finditer(r"""(?:\b\w*(?:pass(?:word|wd)?|pwd)\w*\s*\.\s*(?:length|Length|size\(\)|count)|"""
                         r"""\b(?:strlen|mb_strlen|len|utf8\.RuneCountInString)\s*\(\s*\$?[\w\[\]'"]*(?:pass(?:word|wd)?|pwd)"""
                         r"""[\w'"\]]*\s*\))"""
                         r"""\s*(<=?)\s*([0-7])\b""", text, re.I):
        minimum = int(m.group(2)) + (1 if m.group(1) == "<=" else 0)
        if minimum < 8:
            out.append(Hit("SAST-AUTH-002", _line(text, m.start()), f"Passwords as short as {minimum} characters are "
                           "accepted; require at least 8 (NIST SP 800-63B) and check breached-password lists.",
                           Confidence.MEDIUM))
    return out


def logout_handlers(rel: str, text: str) -> List[Hit]:
    """Logout handlers in JS, PHP, Java, C#, Ruby and Go that clear the cookie but never end the
    server-side session (SAST-SESS-003, coverage)."""
    if rel.endswith(PY) or not rel.endswith(CODE):
        return []
    out = []
    head = re.compile(r"""(?:function\s+\w*log_?out\w*\s*\([^)]*\)|\w*log_?out\w*\s*\([^)]*\)\s*(?:\w+\s*)?|"""
                      r"""['"]/\w*/?log_?out['"]\s*,\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*(?:=>)?\s*)\{""", re.I)
    for m in head.finditer(text):
        body = _balanced(text, m.end())
        clears = re.search(r"clearCookie|delete_cookie|cookies\.delete|setcookie\s*\([^)]*time\(\)\s*-|"
                           r"Cookies\.Delete|\.setMaxAge\s*\(\s*0\s*\)|MaxAge:\s*-1", body)
        ends = re.search(r"session\.destroy|session_destroy|session_unset|\.invalidate\s*\(|req\.logout|"
                         r"\.logout\s*\(|SignOutAsync|Session\.(?:Abandon|Clear)|reset_session|session\.clear|"
                         r"revoke|regenerate|session\.Options\.MaxAge\s*=\s*-1", body, re.I)
        if clears and not ends:
            out.append(Hit("SAST-SESS-003", _line(text, m.start()), "This logout handler clears the cookie but never "
                           "ends the server-side session.", Confidence.LOW, "coverage"))
    return out


_AUTHORIZES = r"(?:authorize|check_(?:access|permission|authoriz)|ensure_(?:can|allowed|authoriz|permi)|require_(?:permission|authoriz)|verify_(?:access|permission|authoriz))\w*[!?]?"
_FILTER = re.compile(r"^[ \t]*before_action[ \t]*\(?[ \t]*:(" + _AUTHORIZES + r")(?:[ \t]*,[ \t]*(?:(only|except):|:(only|except)[ \t]*=>)"
                     r"[ \t]*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+))?", re.M)
_SAVES = {"new": "create", "edit": "update"}


def rails_form_only(rel: str, text: str) -> List[Hit]:
    """The permission filter runs for the page with the form (``only: :new``) and not for the action that saves it
    (SAST-ACL-002): the form is hidden, the request still works."""
    if not rel.endswith("_controller.rb") or "before_action" not in text or \
            re.search(r"load_and_authorize_resource|authorize_resource|verify_authorized", text):
        return []
    filters = []
    for m in _FILTER.finditer(text):
        names = set(re.findall(r"\w+", re.sub(r"^%i", "", m.group(4) or "")))
        filters.append((m, m.group(2) or m.group(3), names))
    covers = lambda kind, names, action: kind is None or (action in names) == (kind == "only")
    out = []
    for m, kind, names in filters:
        for form, save in _SAVES.items():
            if kind != "only" or form not in names or save in names or any(covers(k, n, save) for _, k, n in filters):
                continue
            d = re.search(rf"^([ \t]*)def {save}\b(.*?)^\1end\b", text, re.M | re.S)
            if d and not re.search(_AUTHORIZES + r"|\bcan\?|\bpolicy|allowed_to\?|permitted\?|current_ability", d.group(2)):
                out.append(Hit("SAST-ACL-002", _line(text, m.start(1)), f":{m.group(1)} runs before '{form}' (the page with the "
                               f"form) but not before '{save}', which saves it: a request sent without the page is not checked.",
                               Confidence.MEDIUM))
    return out


def rails_unscoped_find(rel: str, text: str) -> List[Hit]:
    """``Model.find(params[:id])`` in a controller with no current_user scoping in that action
    (SAST-ACL-003, IDOR; coverage: ownership may be checked elsewhere)."""
    if not rel.endswith(RB) or "params" not in text:
        return []
    out = []
    for m in re.finditer(r"""\b([A-Z]\w*)\.(?:find|find_by|find_by_id|find_by!|find!)\s*\(?\s*(?:id:\s*)?params\[\s*:\w*id\b""",
                         text):
        start = text.rfind("\ndef ", 0, m.start())
        end = text.find("\n  def ", m.end())
        action = text[start if start >= 0 else 0:end if end >= 0 else len(text)]
        if not re.search(r"current_user|current_account|authorize!?|policy_scope|can\?|Pundit|cancan", action):
            out.append(Hit("SAST-ACL-003", _line(text, m.start()), f"{m.group(1)} is loaded by an id from the request "
                           "with no check that it belongs to the current user (scope it: current_user."
                           f"{m.group(1).lower()}s.find(...)).", Confidence.LOW, "coverage"))
    return out


def aspnet_antiforgery(rel: str, text: str) -> List[Hit]:
    """A state-changing MVC action ([HttpPost], [HttpPut], [HttpDelete], [HttpPatch]) with no
    [ValidateAntiForgeryToken] on it or its controller, in a file with no global antiforgery
    filter (SAST-CSRF-002; coverage: the filter may be registered in Program.cs)."""
    if not rel.endswith(CS) or ": Controller" not in text or re.search(
            r"AutoValidateAntiforgeryToken|ValidateAntiForgeryToken\]\s*(?:\[[^\]]*\]\s*)*(?:public\s+)?(?:\w+\s+)*class", text):
        return []
    if re.search(r"\[\s*(?:ApiController|IgnoreAntiforgeryToken)\b", text):
        return []                                  # API controllers take tokens, not cookies; Ignore is AUTHZ-001
    out = []
    for m in re.finditer(r"\[\s*Http(?:Post|Put|Delete|Patch)\b[^\]]*\]((?:\s*\[[^\]]*\])*)\s*public\b", text):
        if "ValidateAntiForgeryToken" not in m.group(1):
            out.append(Hit("SAST-CSRF-002", _line(text, m.start()), "This state-changing action has no "
                           "[ValidateAntiForgeryToken], and the controller has none either.", Confidence.LOW, "coverage"))
    return out


_RB_SQL_CALL = re.compile(r"""(?:\.(?:find|find_by|where|not|order|reorder|group|having|joins|select|pluck|from|lock|"""
                          r"""exists\?|find_by_sql|count_by_sql|calculate|execute|exec|exec_query|exec_params|"""
                          r"""async_exec|query|select_all|select_one|select_value|select_rows|delete_all|update_all)\b|"""
                          r"""\bDB\s*\[)""")
_RB_REQUEST = r"(?:params|cookies|request\.\w+|event)\b"
_RB_BUILT = re.compile(r"""#\{[^}]*\b""" + _RB_REQUEST + r"""|["']\s*(?:\+|<<)\s*""" + _RB_REQUEST +
                       r"""|\.concat\(\s*""" + _RB_REQUEST + r"""|["']\s*%\s*(?:\[[^\]]*|\{[^}]*)?""" + _RB_REQUEST +
                       r"""|sprintf\([^)]*,\s*""" + _RB_REQUEST)
_RB_RAW_CLAUSE = re.compile(r""":(?:order|group|having|joins|select|from|lock|conditions)\s*=>\s*""" + _RB_REQUEST +
                            r"""\s*\[""")


def ruby_sql(rel: str, text: str) -> List[Hit]:
    """SQL built from request data in ActiveRecord, pg, mysql2 and Sequel calls (SAST-SQLI-001), and,
    in the coverage pass, a query variable built by interpolation or concatenation (SAST-SQLI-002).
    Ruby has no data-flow engine, so this reads one statement at a time."""
    if not rel.endswith(RB):
        return []
    out = []
    lines = text.split("\n")
    built: Dict[str, int] = {}                     # variable -> line where it was built from non-constant parts
    for i, line in enumerate(lines, 1):
        code = line.split("#", 1)[0] if "#{" not in line else line
        if re.match(r"\s*def\s", code):
            built.clear()                          # a new method: its own locals
        a = re.match(r"""\s*(\w+)\s*=\s*(.+)$""", code)
        if a and re.search(r"""#\{|["']\s*(?:\+|<<)\s*\w|%\s*[\[{(\w]|\.concat\(|sprintf\(""", a.group(2)) and \
                re.search(r"(?i)\b(?:select|insert|update|delete|where|from|order by)\b", a.group(2)):
            built[a.group(1)] = i
        if not _RB_SQL_CALL.search(code):
            continue
        bound = re.search(r"""\(\s*(["'])[^"']*\?[^"']*\1\s*,""", code)     # where("id = ?", value): a bound value
        hit = _RB_BUILT.search(code)
        if hit and bound and hit.start() > bound.end():
            hit = None
        if hit or _RB_RAW_CLAUSE.search(code):
            out.append(Hit("SAST-SQLI-001", i, "Request data is written into this SQL (interpolation, concatenation or a "
                           "raw clause option); pass it as a bound parameter (where(name: x), where('name = ?', x)).",
                           Confidence.MEDIUM))
            continue
        v = re.search(r"""\.(?:exec|execute|exec_query|exec_params|async_exec|query|find_by_sql|select_all)\s*\(?\s*(\w+)\s*[,)]?\s*$""",
                      code)
        if v and v.group(1) in built:
            out.append(Hit("SAST-SQLI-002", i, f"The SQL in '{v.group(1)}' is built (line {built[v.group(1)]}) by "
                           "interpolation or concatenation; bind values as parameters.", Confidence.LOW, "coverage"))
    return out


# ---- G6.9: kid / jku / x5u from the token header (SAST-JWT-006) ---------------------------------
# The header is read before the signature is checked, so whatever it names is the attacker's choice.
_JWT_HDR = re.compile(
    r"""\.header\.(kid|jku|x5u)\b|\b[hH]eaders?\s*\[\s*['"](kid|jku|x5u)['"]\s*\]|"""
    r"""\bget_unverified_header\s*\([^)]*\)\s*(?:\[\s*['"](kid|jku|x5u)['"]\s*\]|\.get\(\s*['"](kid|jku|x5u)['"])|"""
    r"""\.Header\s*\[\s*"(kid|jku|x5u)"\s*\]|\.getHeader(?:Claim)?\s*\(\s*"(kid|jku|x5u)"\s*\)|"""
    r"""\.get(KeyId|KeyID|JwkSetUrl|JWKURL|X509Url|X509URL)\s*\(\s*\)|\bheader->(kid|jku|x5u)\b|\.Header\.(Kid|Jku|X5u)\b""")
_JWT_FILE = re.compile(r"jwt|jose|jsonwebtoken|JsonWebToken|JWSHeader|SigningKeyResolver|get_unverified_header|Jwts\.", re.I)
_JWT_DESTRUCT = re.compile(r"""\{\s*([^{}=]*\b(?:kid|jku|x5u)\b[^{}=]*)\}\s*=\s*[^;\n]*\bheader\b""")
_JWT_ASSIGN = re.compile(r"""(?:\b(?:const|let|var|final|String|string|val|auto)\s+|\$)?\b(\w+)\s*(?::=|=)(?!=)\s*([^;\n]*)""")
_JWT_SINKS = (
    ("as a file path", re.compile(r"\b(?:readFile(?:Sync)?|createReadStream|open|fopen|file_get_contents|"
                                  r"ReadFile|ReadAllText|ReadAllBytes|OpenRead)\s*\(|\bpath\.(?:join|resolve)\s*\(|"
                                  r"\bnew\s+File(?:InputStream|Reader)?\s*\(|\bPaths\.get\s*\(|\bFiles\.read\w*\s*\(|"
                                  r"\bos\.(?:Open|ReadFile)\s*\(|\bioutil\.ReadFile\s*\(|\bFile\.(?:read|open)\b")),
    ("in an SQL query", re.compile(r"(?i)\b(?:select|update|delete)\b[^;\n]*\b(?:from|where|set)\b[^;\n]*"
                                   r"(?:\$\{|['\"]\s*\+|\+\s*['\"]|\{\w+\}|['\"]\s*%\s*[\w(]|\.format\(|\"\s*\.\s*\$|"
                                   r"\.\s*\$\w+\s*\.\s*\")")),
    ("as the URL its keys are fetched from", re.compile(
        r"\b(?:fetch|got|urlopen|urlretrieve)\s*\(|\baxios(?:\.\w+)?\s*\(|\brequests\.(?:get|post)\s*\(|"
        r"\bhttp\.Get\s*\(|\bGetAsync\s*\(|\bjwksUri\b|\bjwks_?uri\b|\bPyJWKClient\s*\(|\bJwksClient\s*\(|"
        r"\bjwksClient\s*\(|\bcreateRemoteJWKSet\s*\(|\bUrlJwkProvider\s*\(|\bJwkProviderBuilder\s*\(|"
        r"\bnew\s+URL\s*\(|\bRemoteJWKSet\s*\(|\bJWKSet\.load\s*\(")),
)
_JWT_ALLOW = re.compile(r"(?i)\b(?:if|unless|when|guard)\b[^\n]*(?:allow|trust|whitelist|known|permitted|includes\(|"
                        r"in\s+\w*(?:ALLOWED|TRUSTED)|===?\s*['\"]https://|==\s*\")")


def jwt_header_keys(rel: str, text: str) -> List[Hit]:
    """``kid``, ``jku`` or ``x5u`` from a JWT's header used as a file path, inside SQL text, or as the
    URL the verification keys are fetched from (SAST-JWT-006, CWE-347). A kid used only to pick a
    key from a fixed map or a parameterised lookup is not reported."""
    if not rel.endswith(CODE) or not _JWT_FILE.search(text) or not _JWT_HDR.search(text):
        return []
    lines = text.split("\n")
    names: Dict[str, str] = {}                     # variable -> header field it holds
    for line in lines:
        hm = _JWT_HDR.search(line)
        if hm:
            field = next(g for g in hm.groups() if g).lower()
            field = {"keyid": "kid", "jwkseturl": "jku", "jwkurl": "jku", "x509url": "x5u"}.get(field, field)
            am = _JWT_ASSIGN.search(line)
            if am and _JWT_HDR.search(am.group(2)):
                names[am.group(1)] = field
        dm = _JWT_DESTRUCT.search(line)
        if dm:
            for part in dm.group(1).split(","):
                key, _, alias = part.strip().partition(":")
                key, alias = key.strip(), (alias.strip() or key.strip())
                if key in ("kid", "jku", "x5u") and re.match(r"^\w+$", alias):
                    names[alias] = key
    for line in lines:                              # a variable checked against an allow-list is fine
        if _JWT_ALLOW.search(line):
            for n in [n for n in names if re.search(r"\b%s\b" % re.escape(n), line)]:
                names.pop(n)
    out, seen = [], set()
    for i, line in enumerate(lines, 1):
        direct = _JWT_HDR.search(line)
        used = [n for n in names if re.search(r"(?<![.\w])%s\b" % re.escape(n), line)]
        if (not direct and not used) or _JWT_ALLOW.search(line):
            continue
        for what, sink in _JWT_SINKS:
            m = sink.search(line)
            if not m:
                continue
            after = line[m.start():]
            in_sink = [n for n in used if re.search(r"(?<![.\w])%s\b" % re.escape(n), after)]
            if not (_JWT_HDR.search(after) or in_sink):
                continue
            if (i, what) in seen:
                continue
            seen.add((i, what))
            field = names[in_sink[0]] if in_sink else next(g for g in _JWT_HDR.search(after).groups() if g).lower()
            field = {"keyid": "kid", "jwkseturl": "jku", "jwkurl": "jku", "x509url": "x5u"}.get(field, field)
            out.append(Hit("SAST-JWT-006", i, f"The token header's '{field}' is used {what} before the signature is "
                           "checked, so the attacker chooses the key the token is verified with.", Confidence.MEDIUM))
    return out


# ---- G6.9: OAuth redirect URIs compared by prefix (SAST-OAUTH-002) -------------------------------
_REDIRECT_VAR = r"(?:redirect_?ur[il]|redirectUr[il]|RedirectUr[il]|callback_?url|callbackUrl|CallbackUrl)"
_REDIRECT_PREFIX = re.compile(
    rf"""\b\w*{_REDIRECT_VAR}\w*\s*\.\s*(?:startsWith|startswith|StartsWith|start_with\?)\s*\(\s*(?!['"`]/['"`])|"""
    rf"""\bstrings\.HasPrefix\s*\(\s*\w*{_REDIRECT_VAR}\w*\s*,|"""
    rf"""\bstr_starts_with\s*\(\s*\$\w*{_REDIRECT_VAR}\w*\s*,|"""
    rf"""\bstrpos\s*\(\s*\$\w*{_REDIRECT_VAR}\w*\s*,[^)]*\)\s*===?\s*0\b|"""
    rf"""\b\w*{_REDIRECT_VAR}\w*\s*\.\s*indexOf\s*\([^)]*\)\s*===?\s*0\b""")


def redirect_prefix_checks(rel: str, text: str) -> List[Hit]:
    """An OAuth redirect or callback URL accepted when it starts with a registered one: an attacker
    registers https://app.example.com.evil.net or adds a path an open redirect follows (SAST-OAUTH-002)."""
    if not rel.endswith(CODE) or not re.search(r"(?i)redirect_?uri|callback_?url", text):
        return []
    return [Hit("SAST-OAUTH-002", _line(text, m.start()), "The redirect URI is accepted when it starts with an allowed "
                "value; a longer host or path that merely begins with it gets the authorization code.",
                Confidence.MEDIUM) for m in _REDIRECT_PREFIX.finditer(text)]


FILE_CHECKS: List[Callable[[str, str], List[Hit]]] = [rails_form_only, ruby_sql, rails_unscoped_find, aspnet_antiforgery, long_sessions, message_handlers, java_cookies, go_cookies,
                                                      ruby_secrets, js_secrets, python_checks, password_lengths,
                                                      logout_handlers, jwt_header_keys, redirect_prefix_checks]


COVERAGE_ONLY = {logout_handlers, rails_unscoped_find, aspnet_antiforgery}     # checks with no default-tier hit


def scan_file(rel: str, text: str, coverage: bool = True) -> List[Hit]:
    """Every hit in one file. Without ``coverage`` the checks that only report in that pass are not run; a
    check with hits in both tiers still returns both, and the caller drops the coverage ones."""
    low = rel.lower()
    out: List[Hit] = []
    content = lowered(text)
    for p in PATTERNS:
        if p.tier == "coverage" and not coverage:
            continue
        if not low.endswith(p.exts) or (p.path is not None and not p.path.search(rel.replace(os.sep, "/"))):
            continue
        if not possible(p.pattern, content):
            continue
        if p.rule == "SAST-SAML-001" and "strict" in p.pattern.pattern and not SAML_FILE.search(text):
            continue
        if p.unless is not None and p.unless.search(text):
            continue
        if p.requires is not None and not p.requires.search(text):
            continue
        for m in p.pattern.finditer(text):
            out.append(Hit(p.rule, _line(text, m.start()), p.message, p.confidence, p.tier))
    for check in FILE_CHECKS:
        if check in COVERAGE_ONLY and not coverage:
            continue
        try:
            out += check(rel, text)
        except RecursionError:
            continue
    return out


def findings(rel: str, text: str, lines: List[str], coverage: bool) -> List[Finding]:
    out, seen = [], set()
    for h in scan_file(rel, text, coverage):
        if h.tier == "coverage" and not coverage:
            continue
        key = (h.rule, h.line)
        if key in seen:
            continue
        seen.add(key)
        rule = rules.get(h.rule)
        snippet = lines[h.line - 1].strip() if 0 < h.line <= len(lines) else ""
        out.append(Finding(rule, rel, h.line, 1, h.message, snippet, rule.severity, h.confidence))
    return out
