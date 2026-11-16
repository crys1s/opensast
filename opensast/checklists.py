"""Pentest checklist ids for each rule: OWASP WSTG test ids and OWASP API Security Top 10 2023 risks.

A rule lists the WSTG tests and API risks a finding of it is evidence for, so a report can be
filtered by a checklist (``--checklist wstg`` / ``--checklist api2023`` / ``--checklist WSTG-ATHZ-04``) and
``opensast checklist`` can print which rules cover which test. Ids are the public ones from
https://owasp.org/www-project-web-security-testing-guide/ (v4.2 and the stable branch, which adds
WSTG-SESS-10 JSON Web Tokens and WSTG-ATHZ-05 OAuth) and https://owasp.org/API-Security/editions/2023/.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

WSTG_TITLES = {
    "WSTG-INFO-05": "Review webpage content for information leakage",
    "WSTG-CONF-02": "Test application platform configuration",
    "WSTG-CONF-04": "Review old backup and unreferenced files",
    "WSTG-CONF-06": "Test HTTP methods",
    "WSTG-CONF-07": "Test HTTP Strict Transport Security",
    "WSTG-CONF-09": "Test file permission",
    "WSTG-CONF-12": "Test for content security policy",
    "WSTG-IDNT-04": "Testing for account enumeration",
    "WSTG-ATHN-01": "Credentials transported over an encrypted channel",
    "WSTG-ATHN-02": "Testing for default credentials",
    "WSTG-ATHN-03": "Testing for weak lock out mechanism",
    "WSTG-ATHN-04": "Testing for bypassing authentication schema",
    "WSTG-ATHN-07": "Testing for weak password policy",
    "WSTG-ATHN-09": "Testing for weak password change or reset functionalities",
    "WSTG-ATHZ-01": "Testing directory traversal / file include",
    "WSTG-ATHZ-02": "Testing for bypassing authorization schema",
    "WSTG-ATHZ-03": "Testing for privilege escalation",
    "WSTG-ATHZ-04": "Testing for insecure direct object references",
    "WSTG-ATHZ-05": "Testing for OAuth weaknesses",
    "WSTG-SESS-01": "Testing for session management schema",
    "WSTG-SESS-02": "Testing for cookies attributes",
    "WSTG-SESS-03": "Testing for session fixation",
    "WSTG-SESS-05": "Testing for cross site request forgery",
    "WSTG-SESS-07": "Testing session timeout",
    "WSTG-SESS-10": "Testing JSON Web Tokens",
    "WSTG-INPV-01": "Testing for reflected cross site scripting",
    "WSTG-INPV-02": "Testing for stored cross site scripting",
    "WSTG-INPV-04": "Testing for HTTP parameter pollution",
    "WSTG-INPV-05": "Testing for SQL injection (incl. NoSQL)",
    "WSTG-INPV-06": "Testing for LDAP injection",
    "WSTG-INPV-07": "Testing for XML injection (XXE)",
    "WSTG-INPV-09": "Testing for XPath injection",
    "WSTG-INPV-10": "Testing for IMAP/SMTP injection",
    "WSTG-INPV-11": "Testing for code injection (incl. LFI/RFI)",
    "WSTG-INPV-12": "Testing for command injection",
    "WSTG-INPV-13": "Testing for format string injection",
    "WSTG-INPV-15": "Testing for HTTP splitting/smuggling",
    "WSTG-INPV-18": "Testing for server-side template injection",
    "WSTG-INPV-19": "Testing for server-side request forgery",
    "WSTG-ERRH-01": "Testing for improper error handling",
    "WSTG-CRYP-01": "Testing for weak transport layer security",
    "WSTG-CRYP-03": "Testing for sensitive information sent via unencrypted channels",
    "WSTG-CRYP-04": "Testing for weak encryption",
    "WSTG-BUSL-05": "Test number of times a function can be used limits",
    "WSTG-BUSL-08": "Test upload of unexpected file types",
    "WSTG-CLNT-01": "Testing for DOM-based cross site scripting",
    "WSTG-CLNT-02": "Testing for JavaScript execution",
    "WSTG-CLNT-04": "Testing for client-side URL redirect",
    "WSTG-CLNT-07": "Testing cross origin resource sharing",
    "WSTG-CLNT-09": "Testing for clickjacking",
    "WSTG-CLNT-11": "Testing web messaging",
    "WSTG-CLNT-12": "Testing browser storage",
}
API_TITLES = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

# rule id or rule id prefix (ending in "-") -> checklist ids. Exact ids win over prefixes.
_MAP: Dict[str, Tuple[str, ...]] = {
    "SAST-SQLI-": ("WSTG-INPV-05",), "SAST-NOSQL-": ("WSTG-INPV-05",),
    "SAST-CMDI-": ("WSTG-INPV-12",),
    "SAST-CODE-": ("WSTG-INPV-11",), "SAST-EL-": ("WSTG-INPV-11",), "SAST-INCL-": ("WSTG-INPV-11", "WSTG-ATHZ-01"),
    "SAST-LIB-": ("WSTG-INPV-11",), "SAST-JNDI-": ("WSTG-INPV-11",),
    "SAST-XSS-": ("WSTG-INPV-01", "WSTG-INPV-02", "WSTG-CLNT-01"),
    "SAST-SSTI-": ("WSTG-INPV-18",), "SAST-LDAP-": ("WSTG-INPV-06",), "SAST-XPATH-": ("WSTG-INPV-09",),
    "SAST-XXE-": ("WSTG-INPV-07", "API8:2023"), "SAST-XMLI-": ("WSTG-INPV-07",),
    "SAST-MAIL-": ("WSTG-INPV-10",), "SAST-FMT-": ("WSTG-INPV-13",),
    "SAST-CRLF-": ("WSTG-INPV-15",),
    "SAST-SSRF-": ("WSTG-INPV-19", "API7:2023"),
    "SAST-PATH-001": ("WSTG-ATHZ-01",), "SAST-PATH-002": ("WSTG-ATHZ-01", "WSTG-BUSL-08"),
    "SAST-REDIR-": ("WSTG-CLNT-04",),
    "SAST-PROTO-": ("WSTG-CLNT-02",),
    "SAST-ACL-001": ("WSTG-ATHN-04", "WSTG-ATHZ-02", "API2:2023", "API5:2023"),
    "SAST-ACL-002": ("WSTG-ATHZ-02", "WSTG-CONF-06", "API5:2023"),
    "SAST-ACL-003": ("WSTG-ATHZ-04", "API1:2023"),
    "SAST-ACL-004": ("WSTG-ATHZ-03", "API5:2023"),
    "SAST-ACL-005": ("WSTG-ATHZ-04", "API1:2023"),
    "SAST-AUTHZ-001": ("WSTG-SESS-05",), "SAST-CSRF-001": ("WSTG-SESS-05",), "SAST-CSRF-002": ("WSTG-SESS-05",), "SAST-SESS-001": ("WSTG-SESS-01",),
    "SAST-AUTHZ-002": ("WSTG-CONF-09",),
    "SAST-AUTHZ-003": ("WSTG-ATHZ-02", "API5:2023"),
    "SAST-RATE-001": ("WSTG-ATHN-03", "WSTG-BUSL-05", "API2:2023", "API4:2023"),
    "SAST-AUTH-001": ("WSTG-SESS-10", "API2:2023"),
    "SAST-AUTH-002": ("WSTG-ATHN-07", "API2:2023"),
    "SAST-AUTH-003": ("WSTG-SESS-03",),
    "SAST-JWT-": ("WSTG-SESS-10", "API2:2023"),
    "SAST-JWT-004": ("WSTG-SESS-10", "WSTG-SESS-07", "API2:2023"),
    "SAST-OAUTH-": ("WSTG-ATHZ-05", "API2:2023"),
    "SAST-CONF-001": ("WSTG-CONF-02", "WSTG-ERRH-01", "API8:2023"),
    "SAST-CONF-003": ("WSTG-CLNT-07", "API8:2023"),
    "SAST-CONF-004": ("WSTG-SESS-02",), "SAST-CONF-007": ("WSTG-SESS-02",),
    "SAST-CONF-006": ("WSTG-CONF-04",),
    "SAST-CONF-008": ("WSTG-CONF-02", "API8:2023"),
    "SAST-CONF-009": ("WSTG-CONF-04",), "SAST-AUTHZ-004": ("WSTG-ATHZ-02", "API5:2023"),
    "SAST-HDR-001": ("WSTG-CLNT-09", "API8:2023"), "SAST-HDR-002": ("WSTG-CONF-07", "WSTG-CONF-12", "API8:2023"),
    "SAST-HDR-003": ("WSTG-CONF-06", "API8:2023"), "SAST-RESET-001": ("WSTG-ATHN-09",),
    "SAST-INFO-001": ("WSTG-INFO-05", "API3:2023"), "SAST-INFO-002": ("WSTG-ERRH-01", "API8:2023"),
    "SAST-DESIGN-001": ("WSTG-BUSL-08",), "SAST-DESIGN-002": ("WSTG-ERRH-01", "API8:2023"),
    "SAST-DESIGN-003": ("WSTG-INPV-04", "API3:2023"),
    "SAST-INTEG-004": ("API3:2023",),
    "SAST-DOS-": ("API4:2023",), "SAST-ALLOC-": ("API4:2023",),
    "SAST-CRYPTO-004": ("WSTG-CRYP-01",), "SAST-CRYPTO-006": ("WSTG-CRYP-01",), "SAST-CRYPTO-015": ("WSTG-CRYP-01",),
    "SAST-CRYPTO-001": ("WSTG-CRYP-04",), "SAST-CRYPTO-002": ("WSTG-CRYP-04",), "SAST-CRYPTO-005": ("WSTG-CRYP-04",),
    "SAST-CRYPTO-011": ("WSTG-CRYP-04",), "SAST-CRYPTO-012": ("WSTG-CRYP-04",), "SAST-CRYPTO-013": ("WSTG-CRYP-04",),
    "SAST-NET-001": ("WSTG-CRYP-03", "WSTG-ATHN-01"),
    "SAST-WEB-001": ("WSTG-CLNT-11",), "SAST-WEB-002": ("WSTG-CRYP-03",),
    "SAST-STORE-001": ("WSTG-CLNT-12",),
    "SAST-SECRET-001": ("WSTG-ATHN-02", "WSTG-INFO-05"), "SAST-SECRET-004": ("WSTG-ATHN-02",),
}


# auth, session and SAML rules (rules_auth.py), kept apart for merging
from .rules_auth import CHECKLIST as _AUTH_CHECKLIST  # noqa: E402
_MAP.update(_AUTH_CHECKLIST)
WSTG_TITLES.setdefault("WSTG-SESS-06", "Testing for logout functionality")


def for_rule(rule_id: str) -> Tuple[str, ...]:
    if rule_id in _MAP:
        return _MAP[rule_id]
    best = ""
    for k in _MAP:
        if k.endswith("-") and rule_id.startswith(k) and len(k) > len(best):
            best = k
    return _MAP.get(best, ())


def family(cid: str) -> str:
    return "wstg" if cid.startswith("WSTG-") else "api2023" if cid.endswith(":2023") else ""


def title(cid: str) -> str:
    return WSTG_TITLES.get(cid) or API_TITLES.get(cid, "")


def matches(ids, wanted) -> bool:
    """--checklist filter: 'wstg', 'api2023', a test id (WSTG-ATHZ-04), or an API risk (API1, API1:2023)."""
    for w in wanted:
        lw = w.lower()
        for cid in ids:
            if lw in ("wstg", "api2023", "api") and family(cid).startswith(lw):
                return True
            if cid.lower() == lw or cid.lower().split(":")[0] == lw:
                return True
    return False


def table(rules) -> List[dict]:
    """One row per checklist id: its title and the rules that cover it, in checklist order."""
    rows: Dict[str, List[str]] = {}
    for r in rules:
        for cid in r.checklist:
            rows.setdefault(cid, []).append(r.id)
    order = list(WSTG_TITLES) + list(API_TITLES)
    out = []
    for cid in order:
        out.append({"id": cid, "family": family(cid), "title": title(cid), "rules": sorted(rows.get(cid, []))})
    return out
