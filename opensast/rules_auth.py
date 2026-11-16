"""Authentication, session and SAML rules (branch claude/auth-coverage, 13 November 2026).

Kept in their own module so the rule catalogue in rules.py and this work merge without
conflicts; rules.py appends RULES and checklists.py takes CHECKLIST. The checks that report them
are in analyzers/auth_patterns.py (and the PHP/Python engines where noted).
"""
from __future__ import annotations

from .models import Rule, Severity as S

_A02 = "A02:2021 Cryptographic Failures"
_A05 = "A05:2021 Security Misconfiguration"
_A07 = "A07:2021 Identification and Authentication Failures"

RULES = [
    Rule("SAST-SESS-002", "session-cookie-samesite-none",
         "A session or authentication cookie is set with SameSite=None, so every cross-site request carries it.",
         1275, S.MEDIUM, "config",
         "Use SameSite=Lax (or Strict) for session cookies; keep None only for a cookie that must be sent from "
         "other sites, and then with Secure and a CSRF token.", owasp=_A05),
    Rule("SAST-SESS-003", "logout-without-session-invalidation",
         "A logout handler clears the cookie but does not end the session on the server, so a copied session id "
         "keeps working.", 613, S.MEDIUM, "auth",
         "End the server-side session on logout (session.invalidate(), session_destroy(), req.session.destroy(), "
         "request.session.flush(), SignOutAsync) and revoke refresh tokens.", owasp=_A07, cwes=(384,)),
    Rule("SAST-SAML-001", "saml-signature-not-required",
         "SAML responses or assertions are accepted without a signature, so anyone can forge a login.", 347,
         S.HIGH, "auth",
         "Require signed assertions and responses (wantAssertionsSigned, wantMessagesSigned, strict mode) and "
         "validate them against the IdP's certificate.", owasp=_A07, cwes=(287,)),
    Rule("SAST-SAML-002", "saml-validation-weakened",
         "SAML validation is weakened: the IdP certificate is not checked, conditions or recipient are skipped, "
         "or a very large clock skew accepts expired assertions.", 295, S.MEDIUM, "auth",
         "Validate the IdP certificate and the assertion's conditions, audience, recipient and InResponseTo, "
         "and keep clock skew to a few minutes.", owasp=_A07, cwes=(613, 294)),
    Rule("SAST-SAML-003", "saml-weak-algorithm",
         "SAML signatures, digests or the IdP certificate fingerprint use SHA-1, for which collisions can be made.",
         327, S.MEDIUM, "auth",
         "Sign and digest with SHA-256 or stronger (rsa-sha256, sha256) and pin the IdP certificate itself, or its "
         "SHA-256 fingerprint.", owasp=_A07, cwes=(328,)),
    Rule("SAST-SAML-004", "saml-signature-wrapping",
         "The code checks the SAML signature and then reads the assertion from the whole document, so an attacker "
         "can wrap a forged, unsigned assertion beside the signed one (XML signature wrapping).", 347, S.HIGH, "auth",
         "Read the assertion only from what the signature covers: xml-crypto's getSignedReferences(), signxml's "
         "verify(...).signed_xml, or the element the Reference URI points to, and reject documents with more than "
         "one assertion.", owasp=_A07, cwes=(287,)),
    Rule("SAST-JWT-006", "jwt-header-key-lookup",
         "The kid, jku or x5u from a token's header is used as a file path, inside SQL text, or as the URL the "
         "verification keys are fetched from, before the signature is checked: the attacker picks the key.", 347,
         S.HIGH, "auth",
         "Look the kid up in a fixed set of keys (a map or a parameterised query) and fetch keys only from the JWKS URL "
         "you configured; never from the token's jku or x5u.", owasp=_A07, cwes=(22, 89, 918)),
    Rule("SAST-AUTH-004", "ldap-unauthenticated-bind",
         "An LDAP bind is made with no password (an anonymous or unauthenticated bind), which many directories "
         "accept as a successful login.", 287, S.HIGH, "auth",
         "Reject empty passwords before binding, and bind with the user's DN and password (or a service account) "
         "only when both are present.", owasp=_A07, cwes=(521,)),
]

CHECKLIST = {
    "SAST-SESS-002": ("WSTG-SESS-02", "WSTG-SESS-05"),
    "SAST-SESS-003": ("WSTG-SESS-06", "API2:2023"),
    "SAST-SAML-001": ("WSTG-ATHN-04", "API2:2023"),
    "SAST-SAML-002": ("WSTG-ATHN-04", "API2:2023"),
    "SAST-SAML-003": ("WSTG-CRYP-04", "API2:2023"),
    "SAST-SAML-004": ("WSTG-ATHN-04", "API2:2023"),
    "SAST-JWT-006": ("WSTG-SESS-10", "API2:2023"),
    "SAST-AUTH-004": ("WSTG-ATHN-04", "API2:2023"),
}
