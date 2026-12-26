"""Rule catalogue: every check the scanner can report, with its CWE and default severity.

Analyzers refer to rules by id, so severity, CWE and remediation text live in one place.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Dict

from . import checklists
from .models import Rule, Severity as S

# OWASP Top 10 (2021). Each rule is filed under the category whose official CWE list
# contains (or is closest to) the rule's CWE.
OWASP_TOP10 = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable and Outdated Components",
    "A07": "A07:2021 Identification and Authentication Failures",
    "A08": "A08:2021 Software and Data Integrity Failures",
    "A09": "A09:2021 Security Logging and Monitoring Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}
_A01, _A02, _A03, _A04, _A05, _A06, _A07, _A08, _A09, _A10 = OWASP_TOP10.values()

# OWASP Top 10:2025 (https://top10.owasp.org/2025/). Every rule also carries this category; it is
# derived from the 2021 one (SSRF moved into A01, outdated components into A03 supply chain, the
# rest renumbered), except for rules whose CWE is on A10's new list or that OWASP2025_OVERRIDES moves.
OWASP_TOP10_2025 = {
    "A01": "A01:2025 Broken Access Control",
    "A02": "A02:2025 Security Misconfiguration",
    "A03": "A03:2025 Software Supply Chain Failures",
    "A04": "A04:2025 Cryptographic Failures",
    "A05": "A05:2025 Injection",
    "A06": "A06:2025 Insecure Design",
    "A07": "A07:2025 Authentication Failures",
    "A08": "A08:2025 Software or Data Integrity Failures",
    "A09": "A09:2025 Security Logging and Alerting Failures",
    "A10": "A10:2025 Mishandling of Exceptional Conditions",
}
OWASP_2021_TO_2025 = {"A01": "A01", "A02": "A04", "A03": "A05", "A04": "A06", "A05": "A02",
                      "A06": "A03", "A07": "A07", "A08": "A08", "A09": "A09", "A10": "A01"}
# The CWEs OWASP lists under A10:2025 Mishandling of Exceptional Conditions.
A10_2025_CWES = frozenset({209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460,
                           476, 478, 484, 550, 636, 703, 754, 755, 756})
# rule id -> 2025 code where the 2021 category no longer fits: A03:2025 now covers build systems and
# distribution, so piping a download into a shell and running untrusted code in CI move there.
OWASP2025_OVERRIDES: Dict[str, str] = {"SAST-INTEG-001": "A03", "SAST-INTEG-003": "A03"}

_RULES = [
    # --- Injection --------------------------------------------------------------------
    Rule("SAST-SQLI-001", "sql-injection",
         "Untrusted data reaches a SQL query without parameterisation.", 89, S.CRITICAL,
         "injection", "Use parameterised queries / bound parameters (e.g. cursor.execute(sql, params)) "
         "or an ORM query builder. Never build SQL with string formatting.", owasp=_A03),
    Rule("SAST-SQLI-002", "sql-string-building",
         "A SQL query is built with string formatting or concatenation.", 89, S.MEDIUM,
         "injection", "Even if the values look trusted today, use bound parameters so the query "
         "stays safe when the data source changes.", owasp=_A03),
    Rule("SAST-XMLI-001", "xml-injection",
         "Untrusted data is concatenated into XML markup that is then parsed or written raw.", 91, S.HIGH,
         "injection", "Build XML with a DOM or streaming writer (createElement/setTextContent, XMLStreamWriter."
         "writeCharacters, ElementTree.SubElement), which escapes values; or escape <, >, &, \" and ' "
         "(StringEscapeUtils.escapeXml11, xml.sax.saxutils.escape, htmlspecialchars) before inserting them.",
         owasp=_A03),
    Rule("SAST-SQLI-003", "hql-injection",
         "Untrusted data reaches a Hibernate (HQL) or JPA (JPQL) query string.", 564, S.CRITICAL,
         "injection", "Use named or positional parameters (createQuery(\"... where id = :id\").setParameter(\"id\", v)) "
         "or the Criteria API; never concatenate request data into HQL/JPQL.", owasp=_A03, cwes=(89,)),
    Rule("SAST-CMDI-001", "command-injection",
         "Untrusted data reaches an OS command.", 78, S.CRITICAL, "injection",
         "Pass an argument list to subprocess without shell=True, validate input against an "
         "allow-list, or quote it with shlex.quote().", owasp=_A03),
    Rule("SAST-CMDI-002", "shell-true",
         "A subprocess is started through the shell.", 78, S.MEDIUM, "injection",
         "Use shell=False with an argument list; the shell interprets metacharacters.", owasp=_A03),
    Rule("SAST-CODE-001", "code-injection",
         "Untrusted data reaches eval/exec or a dynamic code construct.", 95, S.CRITICAL,
         "injection", "Do not evaluate user input. Use ast.literal_eval for literals or an explicit "
         "dispatch table.", owasp=_A03, cwes=(94, 242)),
    Rule("SAST-CODE-002", "dynamic-eval",
         "eval/exec is called on a non-literal expression.", 95, S.MEDIUM, "injection",
         "Replace eval/exec with a safe parser or explicit logic.", owasp=_A03, cwes=(94, 242)),
    Rule("SAST-XSS-001", "cross-site-scripting",
         "Untrusted data is written into an HTML response without escaping.", 79, S.HIGH,
         "injection", "Rely on template auto-escaping, or escape with html.escape / markupsafe.escape "
         "before writing to the response.", owasp=_A03),
    Rule("SAST-XSS-002", "template-escaping-disabled",
         "Template auto-escaping is turned off, or a template marks output as safe, so values are "
         "written into HTML without escaping.", 79, S.MEDIUM, "injection",
         "Keep auto-escaping on (autoescape=True or select_autoescape()) and drop |safe, {% autoescape false %}, "
         "<%- and {{{ }}} for values that can contain user data.", owasp=_A03, cwes=(80, 116)),
    Rule("SAST-SSTI-001", "server-side-template-injection",
         "Untrusted data is used as a template.", 1336, S.CRITICAL, "injection",
         "Never build templates from user input; pass user data as template variables.", owasp=_A03),
    Rule("SAST-LDAP-001", "ldap-injection",
         "Untrusted data reaches an LDAP filter.", 90, S.HIGH, "injection",
         "Escape filter values (ldap3.utils.conv.escape_filter_chars).", owasp=_A03),
    Rule("SAST-XPATH-001", "xpath-injection",
         "Untrusted data reaches an XPath query.", 643, S.HIGH, "injection",
         "Use parameterised XPath (variables) instead of string building.", owasp=_A03),
    # --- Path / files -----------------------------------------------------------------
    Rule("SAST-PATH-001", "path-traversal",
         "Untrusted data is used to build a filesystem path.", 22, S.HIGH, "path-traversal",
         "Normalise the path and check it stays under an allowed base directory "
         "(os.path.realpath + startswith / Path.is_relative_to), or use werkzeug's secure_filename.",
         owasp=_A01, cwes=(73,)),
    Rule("SAST-PATH-002", "archive-extraction",
         "An archive is extracted without validating member paths (Zip Slip).", 22, S.MEDIUM,
         "path-traversal", "Validate each member path before extracting, or use "
         "tarfile's filter='data' (Python 3.12+).", owasp=_A01),
    Rule("SAST-TEMP-001", "insecure-tempfile",
         "tempfile.mktemp creates a race-prone temporary file name.", 377, S.MEDIUM, "files",
         "Use tempfile.mkstemp() or NamedTemporaryFile().", owasp=_A01),
    # --- Deserialisation ----------------------------------------------------------------
    Rule("SAST-DESER-001", "unsafe-deserialization",
         "Untrusted data is deserialised with a format that can execute code.", 502, S.CRITICAL,
         "deserialization", "Use a data-only format such as JSON, or sign and verify payloads "
         "before deserialising.", owasp=_A08),
    Rule("SAST-DESER-002", "dangerous-deserializer",
         "A deserialiser that can execute arbitrary code is used.", 502, S.HIGH, "deserialization",
         "Avoid pickle/marshal/yaml.load/ObjectInputStream on data you did not produce; "
         "use yaml.safe_load or JSON.", owasp=_A08),
    # --- Crypto -----------------------------------------------------------------------
    Rule("SAST-CRYPTO-001", "weak-hash",
         "A broken hash algorithm (MD5/SHA-1) is used.", 328, S.MEDIUM, "crypto",
         "Use SHA-256 or better. For passwords use bcrypt, scrypt or argon2.", owasp=_A02),
    Rule("SAST-CRYPTO-002", "weak-cipher",
         "A broken or weak cipher or mode (DES, RC4, Blowfish, ECB) is used.", 327, S.HIGH,
         "crypto", "Use AES-GCM or ChaCha20-Poly1305 from a vetted library.", owasp=_A02),
    Rule("SAST-CRYPTO-003", "insecure-random",
         "A non-cryptographic random generator is used for a security value.", 338, S.MEDIUM,
         "crypto", "Use the secrets module (Python), crypto.randomBytes (Node) or SecureRandom (Java).",
         owasp=_A02, cwes=(330, 331)),
    Rule("SAST-CRYPTO-004", "tls-verification-disabled",
         "TLS certificate verification is disabled.", 295, S.HIGH, "crypto",
         "Keep certificate verification on; supply a CA bundle if you use a private CA.", owasp=_A07),
    Rule("SAST-CRYPTO-005", "weak-key-size",
         "A cryptographic key is too short.", 326, S.MEDIUM, "crypto",
         "Use at least 2048-bit RSA/DSA keys (3072+ preferred) or modern elliptic curves.", owasp=_A02),
    # --- Secrets ----------------------------------------------------------------------
    Rule("SAST-SECRET-001", "hardcoded-credential",
         "A password, token or key is hard-coded in source.", 798, S.HIGH, "secrets",
         "Load secrets from the environment or a secret manager, rotate the exposed value, and "
         "purge it from version-control history.", owasp=_A07, cwes=(259, 260)),
    Rule("SAST-SECRET-002", "cloud-or-api-key",
         "A recognisable API key or cloud credential is present in source.", 798, S.CRITICAL,
         "secrets", "Revoke and rotate the key immediately, then move it to a secret manager.",
         owasp=_A07),
    Rule("SAST-SECRET-004", "default-credential",
         "A password is set to a well-known default (admin, root, postgres, changeme).", 1392, S.HIGH,
         "secrets", "Generate a unique password per deployment and read it from the environment or a secret "
         "store; refuse to start while a default is in place.", owasp=_A07),
    Rule("SAST-SECRET-003", "private-key",
         "A private key is embedded in the repository.", 321, S.CRITICAL, "secrets",
         "Remove the key, rotate it, and store keys outside the repository.", owasp=_A02),
    # --- Network / web ----------------------------------------------------------------
    Rule("SAST-SSRF-001", "server-side-request-forgery",
         "Untrusted data controls the URL of an outbound request.", 918, S.HIGH, "ssrf",
         "Validate the destination against an allow-list of hosts and block internal address ranges.",
         owasp=_A10),
    Rule("SAST-REDIR-001", "open-redirect",
         "Untrusted data controls a redirect target.", 601, S.MEDIUM, "web",
         "Redirect only to relative paths or an allow-list of hosts.", owasp=_A01),
    Rule("SAST-XXE-001", "xml-external-entities",
         "XML is parsed with a parser that resolves external entities.", 611, S.HIGH, "web",
         "Use defusedxml (Python) or disable DTDs/external entities on the parser.", owasp=_A05),
    Rule("SAST-CONF-001", "debug-enabled",
         "The application runs with debug mode enabled.", 489, S.MEDIUM, "config",
         "Disable debug mode in production builds; it can expose an interactive console.", owasp=_A05),
    Rule("SAST-CONF-002", "bind-all-interfaces",
         "A server binds to all network interfaces.", 1327, S.LOW, "config",
         "Bind to 127.0.0.1 unless the service must be reachable externally.", owasp=_A05),
    Rule("SAST-CONF-003", "cors-wildcard",
         "CORS allows any origin.", 942, S.MEDIUM, "config",
         "Restrict Access-Control-Allow-Origin to known origins.", owasp=_A05),
    # --- A01 Broken Access Control (additional) ----------------------------------------
    Rule("SAST-AUTHZ-001", "csrf-protection-disabled",
         "Cross-site request forgery protection is turned off.", 352, S.MEDIUM, "access-control",
         "Keep CSRF middleware enabled; exempt only stateless, token-authenticated API endpoints.", owasp=_A01),
    Rule("SAST-CSRF-001", "missing-csrf-protection",
         "A request handler changes stored data (an UPDATE, INSERT or DELETE with request values) and checks no "
         "anti-CSRF token.", 352, S.MEDIUM, "access-control",
         "Check a per-session token on every state-changing request (hash_equals($_SESSION['token'], $_POST['token'])) "
         "or use the framework's CSRF middleware; a Referer check is not enough, and GET must not change state.",
         owasp=_A01),
    Rule("SAST-CSRF-002", "route-without-csrf-protection",
         "A state-changing route in an app with cookie sessions has no CSRF defence.", 352, S.MEDIUM, "auth",
         "Enable the framework's CSRF protection (csrf-csrf/lusca for Express, Flask-WTF CSRFProtect, "
         "Django's CsrfViewMiddleware, Spring Security's default csrf(), [AutoValidateAntiforgeryToken], "
         "gorilla/csrf), or set the session cookie SameSite=Strict.", owasp=_A01, tier="coverage"),
    Rule("SAST-SESS-001", "predictable-session-token",
         "A session or token cookie is set to a value built only from a counter, the time or other guessable inputs.",
         330, S.HIGH, "auth",
         "Generate session ids and tokens with a CSPRNG (bin2hex(random_bytes(32)), session_regenerate_id()), never "
         "from a counter, time(), uniqid() or a hash of those.", owasp=_A02, cwes=(340,)),
    Rule("SAST-AUTHZ-002", "permissive-file-permissions",
         "A file or directory is made world-writable or world-readable.", 732, S.MEDIUM, "access-control",
         "Use the least permissive mode that works (e.g. 0o600 for secrets, 0o755 for executables).", owasp=_A01),
    # --- A04 Insecure Design --------------------------------------------------------------
    Rule("SAST-DESIGN-001", "unrestricted-file-upload",
         "An uploaded file is saved under the client-supplied name without validation.", 434, S.HIGH, "design",
         "Generate the stored name server-side, allow-list extensions and content types, and store "
         "uploads outside the web root.", owasp=_A04),
    Rule("SAST-DESIGN-002", "error-details-exposed",
         "Exception details or stack traces are sent to the client.", 209, S.LOW, "design",
         "Log the exception server-side and return a generic error message with a correlation id.",
         owasp=_A04),
    # --- A05 Security Misconfiguration (additional) ---------------------------------------
    Rule("SAST-CONF-004", "insecure-cookie",
         "A session or authentication cookie can be sent over plain HTTP (no Secure flag).", 614, S.MEDIUM,
         "config", "Set Secure, HttpOnly and SameSite on session cookies.", owasp=_A05),
    # --- A06 Vulnerable and Outdated Components -------------------------------------------
    Rule("SAST-DEP-001", "vulnerable-dependency",
         "A dependency version has a known, published vulnerability.", 1035, S.HIGH, "dependencies",
         "Upgrade to the fixed version shown in the advisory, then re-run the tests.", owasp=_A06, cwes=(1395,)),
    Rule("SAST-DEP-002", "unpinned-dependency",
         "A dependency is not pinned to an exact version.", 1357, S.LOW, "dependencies",
         "Pin exact versions in a lock file so builds are reproducible and can be audited.", owasp=_A06),
    Rule("SAST-DEP-003", "unmaintained-dependency",
         "A dependency is abandoned or deprecated for security reasons.", 1104, S.MEDIUM, "dependencies",
         "Replace it with the maintained alternative named in the message.", owasp=_A06),
    # --- A07 Identification and Authentication Failures (additional) ----------------------
    Rule("SAST-AUTH-001", "jwt-verification-disabled",
         "A JSON Web Token is decoded without verifying its signature, or 'none' is accepted.", 287,
         S.HIGH, "auth", "Always verify the signature with an explicit algorithm allow-list "
         "(e.g. algorithms=['RS256']).", owasp=_A07, cwes=(347,)),
    Rule("SAST-AUTH-002", "weak-password-policy",
         "Password validation is disabled or weak.", 521, S.LOW, "auth",
         "Enforce a minimum length and check passwords against breached-password lists.", owasp=_A07),
    # --- A08 Software and Data Integrity Failures (additional) ----------------------------
    Rule("SAST-INTEG-004", "mass-assignment",
         "Request data is bound directly onto a model, so clients can set any field.", 915, S.MEDIUM,
         "integrity", "Bind only an explicit allow-list of fields (a form/serializer/DTO, or permit(:a, :b)).",
         owasp=_A08),
    Rule("SAST-INTEG-001", "download-without-integrity-check",
         "Code is downloaded and executed, or installed over an untrusted channel, without verification.",
         494, S.HIGH, "integrity", "Download over HTTPS, verify a pinned checksum or signature, and only "
         "then execute or install.", owasp=_A08),
    Rule("SAST-INTEG-002", "missing-subresource-integrity",
         "A third-party script or stylesheet is loaded without an integrity hash.", 353, S.LOW, "integrity",
         "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\", or self-host the file.", owasp=_A08),
    Rule("SAST-INTEG-003", "untrusted-ci-code",
         "A CI workflow runs code it does not control with repository privileges.", 829, S.HIGH, "integrity",
         "Do not check out pull-request code in pull_request_target jobs, and pin third-party actions to a "
         "full commit SHA.", owasp=_A08),
    # --- A09 Security Logging and Monitoring Failures -------------------------------------
    Rule("SAST-LOG-001", "log-injection",
         "Untrusted data is written to a log without neutralising line breaks.", 117, S.LOW, "logging",
         "Strip or encode CR/LF in user data before logging, or use structured (JSON) logging.", owasp=_A09),
    Rule("SAST-LOG-002", "sensitive-data-in-logs",
         "A password, token or secret is written to a log.", 532, S.MEDIUM, "logging",
         "Never log credentials; log an identifier or a redacted value instead.", owasp=_A09),
    Rule("SAST-LOG-003", "swallowed-exception",
         "An exception is caught and silently ignored, so failures and attacks go unrecorded.", 778, S.LOW,
         "logging", "Log the exception (with context) or re-raise it; never use an empty handler.", owasp=_A09),
    # --- A02 (additional) -----------------------------------------------------------------
    Rule("SAST-CRYPTO-006", "weak-tls-version",
         "An obsolete SSL/TLS protocol version (SSLv2/3, TLS 1.0/1.1) is enabled.", 327, S.HIGH, "crypto",
         "Require TLS 1.2 or later (ssl.TLSVersion.TLSv1_2 / minVersion: 'TLSv1.2').", owasp=_A02),

    # --- Mend SAST CWE coverage (v0.3) ----------------------------------------------------
    # Injection variants
    Rule("SAST-NOSQL-001", "nosql-injection",
         "Untrusted data is used in a NoSQL (e.g. MongoDB) query.", 943, S.HIGH, "injection",
         "Cast values to the expected type, reject objects/operators ($where, $ne) from clients, "
         "and never pass raw request bodies as a query.", owasp=_A03),
    Rule("SAST-PROTO-001", "prototype-pollution",
         "Untrusted data reaches a recursive merge or a path-based property write, so a client can "
         "set properties on Object.prototype (__proto__, constructor.prototype).", 1321, S.HIGH, "injection",
         "Validate the input against a schema first, merge into Object.create(null) or a Map, reject the "
         "keys __proto__, constructor and prototype, or use a merge function that skips them.",
         languages=("javascript",), owasp=_A08),
    Rule("SAST-CRLF-001", "http-response-splitting",
         "Untrusted data is written into an HTTP response header.", 113, S.MEDIUM, "injection",
         "Reject or strip CR/LF from header values, or let the framework encode them.", owasp=_A03, cwes=(93,)),
    Rule("SAST-REFL-001", "unsafe-reflection",
         "Untrusted data selects the class, type or method to load or invoke.", 470, S.HIGH, "injection",
         "Map user input to an allow-list of known classes instead of loading names directly.", owasp=_A03),
    Rule("SAST-EL-001", "expression-language-injection",
         "Untrusted data is evaluated as an expression-language (SpEL/OGNL/MVEL/EL) statement.", 917,
         S.CRITICAL, "injection", "Never evaluate user input as an expression; use a SimpleEvaluationContext "
         "or pass data as variables.", owasp=_A03, cwes=(94,)),
    Rule("SAST-JNDI-001", "jndi-injection",
         "Untrusted data reaches a JNDI or naming lookup.", 74, S.CRITICAL, "injection",
         "Do not look up user-controlled names; restrict JNDI to an allow-list of local names.", owasp=_A03),
    Rule("SAST-FMT-001", "externally-controlled-format-string",
         "Untrusted data is used as a format string.", 134, S.MEDIUM, "injection",
         "Use a constant format string and pass user data as an argument.", owasp=_A03),
    Rule("SAST-INCL-001", "file-inclusion",
         "Untrusted data controls a file passed to include/require.", 98, S.CRITICAL, "injection",
         "Map input to an allow-list of files; disable allow_url_include.", owasp=_A03),
    Rule("SAST-LIB-001", "library-injection",
         "Untrusted data controls which native library or module is loaded.", 114, S.HIGH, "injection",
         "Load libraries only from fixed, trusted paths.", owasp=_A03),
    Rule("SAST-CONF-005", "external-control-of-setting",
         "Untrusted data changes a system or configuration setting.", 15, S.MEDIUM, "config",
         "Do not let requests set system properties, catalogs or configuration keys directly.", owasp=_A05),
    Rule("SAST-MAIL-001", "mail-relay",
         "Untrusted data controls the recipients or headers of an outgoing e-mail.", 20, S.MEDIUM, "injection",
         "Validate addresses against a strict pattern and fix the recipient server-side.", owasp=_A03),
    Rule("SAST-MEMC-001", "memcache-injection",
         "Untrusted data is used as a memcached key or command.", 20, S.MEDIUM, "injection",
         "Hash or strictly validate cache keys (no spaces or control characters).", owasp=_A03),
    Rule("SAST-VALID-001", "input-validation-disabled",
         "Framework request validation is turned off.", 20, S.MEDIUM, "injection",
         "Keep request validation on, and validate input against an allow-list.", owasp=_A03),
    Rule("SAST-SSRF-002", "network-destination-control",
         "Untrusted data controls the host or port of a network connection.", 941, S.MEDIUM, "ssrf",
         "Connect only to configured destinations or an allow-list.", owasp=_A10),
    Rule("SAST-TRUST-001", "trust-boundary-violation",
         "Untrusted request data is stored in the trusted session.", 501, S.LOW, "design",
         "Validate data before storing it in the session, and keep trusted and untrusted data apart.",
         owasp=_A04),
    Rule("SAST-DESIGN-003", "client-controlled-sensitive-parameter",
         "A security-relevant value (price, role, user id) is taken from the client.", 472, S.LOW, "design",
         "Look the value up server-side instead of trusting a form field, cookie or hidden input.", owasp=_A04),
    # Resource consumption
    Rule("SAST-DOS-001", "uncontrolled-resource-consumption",
         "Untrusted data controls a costly operation (sleep, repeat, loop, unbounded read).", 400, S.MEDIUM,
         "dos", "Bound sizes, counts and durations, and set request body limits and timeouts."),
    Rule("SAST-DOS-002", "regex-denial-of-service",
         "A regular expression is built from user input or has exponential backtracking.", 1333, S.MEDIUM,
         "dos", "Never compile user input as a regex (escape it), avoid nested quantifiers, set a match "
         "timeout or use a linear-time engine (RE2)."),
    Rule("SAST-ALLOC-001", "uncontrolled-memory-allocation",
         "Untrusted data controls the size of a memory allocation.", 789, S.MEDIUM, "dos",
         "Check the requested size against a sane upper bound before allocating."),
    Rule("SAST-XXE-002", "xml-entity-expansion",
         "XML is parsed with entity expansion enabled (billion laughs).", 776, S.MEDIUM, "web",
         "Disable DTD processing or limit entity expansion.", owasp=_A05),
    # Memory safety (C/C++, plus unsafe blocks elsewhere)
    Rule("SAST-MEM-003", "inherently-dangerous-function",
         "A function that can never be used safely is called.", 242, S.CRITICAL, "memory",
         "Replace gets() with fgets(); there is no safe way to call it."),
    Rule("SAST-MEM-004", "dangerous-function",
         "A potentially dangerous or deprecated API is used.", 676, S.LOW, "memory",
         "Use the safe alternative named in the message, or justify the use with a review comment."),
    Rule("SAST-MEM-005", "integer-overflow",
         "An allocation size or length is computed with arithmetic that can overflow.", 190, S.MEDIUM,
         "memory", "Use calloc(n, size) or check for overflow (e.g. __builtin_mul_overflow) before allocating.",
         languages=("c", "cpp")),
    Rule("SAST-MEM-006", "integer-underflow",
         "An unsigned length is decremented or subtracted without a lower-bound check.", 191, S.MEDIUM,
         "memory", "Check the value is non-zero (or large enough) before subtracting.", languages=("c", "cpp")),
    Rule("SAST-MEM-007", "divide-by-zero",
         "External input is used as a divisor without a zero check.", 369, S.MEDIUM, "memory",
         "Check the divisor is non-zero before dividing.", languages=("c", "cpp")),
    Rule("SAST-MEM-008", "double-free",
         "The same pointer is freed twice.", 415, S.HIGH, "memory",
         "Set pointers to NULL after free and give each allocation one owner.", languages=("c", "cpp")),
    Rule("SAST-MEM-009", "use-after-free",
         "Memory is used after it has been freed.", 416, S.HIGH, "memory",
         "Do not touch a pointer after free/delete; set it to NULL, or use RAII / smart pointers.",
         languages=("c", "cpp")),
    Rule("SAST-MEM-010", "out-of-bounds-read",
         "A buffer is read with an index or length that is not checked against its size.", 125, S.HIGH,
         "memory", "Validate indexes and lengths against the buffer size.", languages=("c", "cpp")),
    Rule("SAST-MEM-011", "out-of-bounds-write",
         "A buffer is written with an index or length that is not checked against its size.", 787, S.HIGH,
         "memory", "Validate indexes and lengths against the buffer size.", languages=("c", "cpp")),
    Rule("SAST-MEM-012", "heap-inspection",
         "A password or key is kept in memory that is not cleared before release.", 244, S.LOW, "memory",
         "Keep secrets in a mutable buffer (char[]/byte[]) and wipe it (explicit_bzero, Arrays.fill) after use."),
    Rule("SAST-RACE-001", "toctou-race",
         "A file is checked and then used by name, so it can change in between.", 367, S.MEDIUM, "files",
         "Open the file first and check the open descriptor (fstat), or use O_NOFOLLOW/O_EXCL.",
         languages=("c", "cpp")),
    # Files and deployment
    Rule("SAST-PATH-003", "link-following",
         "A file at a predictable path in a shared directory is opened, so a symlink can redirect it.", 59,
         S.MEDIUM, "files", "Create files with mkstemp / Tempfile / O_EXCL|O_NOFOLLOW in a private directory.",
         owasp=_A01),
    Rule("SAST-CONF-006", "backup-file-exposed",
         "A backup or editor copy of a source file is in the repository and may be served.", 530, S.LOW,
         "config", "Delete the backup file and add *.bak, *.old, *~ to .gitignore.", owasp=_A05),
    Rule("SAST-PRIV-001", "excessive-privileges",
         "A process or container runs with more privileges than it needs.", 250, S.MEDIUM, "config",
         "Run as an unprivileged user; drop privileged mode and extra capabilities.", owasp=_A05),
    Rule("SAST-CONF-007", "cookie-without-httponly",
         "A session cookie can be read by JavaScript (no HttpOnly flag).", 1004, S.MEDIUM, "config",
         "Set HttpOnly on session and authentication cookies.", owasp=_A05),
    Rule("SAST-CONF-008", "insecure-platform-configuration",
         "An insecure platform setting is enabled (backups, cleartext traffic, debuggable).", 16, S.MEDIUM,
         "config", "Turn the setting off for release builds.", owasp=_A05),
    Rule("SAST-CONF-009", "web-root-exposes-project",
         "The project folder itself is served as static files, so source, .env and .git can be downloaded.", 538,
         S.HIGH, "config", "Serve a dedicated public/ or static/ folder that holds only the files meant for clients.",
         owasp=_A05, cwes=(552,)),
    Rule("SAST-DOS-003", "request-size-unlimited",
         "The request body or upload size limit is removed or set very high.", 770, S.MEDIUM, "config",
         "Keep a body limit sized to the endpoint (100 kB for JSON, a few MB for uploads); raise it per route only.",
         owasp=_A05, cwes=(400,)),
    Rule("SAST-HDR-001", "clickjacking-protection-disabled",
         "X-Frame-Options / frame-ancestors protection is switched off, so the site can be framed.", 1021, S.MEDIUM,
         "config", "Keep X-Frame-Options DENY (or SAMEORIGIN) or a CSP frame-ancestors directive.", owasp=_A05,
         cwes=(693,)),
    Rule("SAST-HDR-002", "security-headers-disabled",
         "A browser protection header (CSP, HSTS, nosniff) is switched off.", 693, S.LOW, "config",
         "Leave the framework's security headers on (helmet defaults, Spring Security headers(), Django SECURE_*).",
         owasp=_A05),
    Rule("SAST-HDR-003", "http-trace-enabled",
         "The HTTP TRACE method is enabled.", 650, S.LOW, "config",
         "Disable TRACE (Tomcat allowTrace=\"false\", Apache TraceEnable Off).", owasp=_A05, cwes=(693,)),
    Rule("SAST-RESET-001", "reset-link-from-host-header",
         "A password-reset or verification link is built from the request's Host header.", 640, S.HIGH, "auth",
         "Build links from a configured base URL, never from Host or X-Forwarded-Host, which the client sets.",
         owasp=_A07, cwes=(644,)),
    Rule("SAST-AUTHZ-004", "authorization-on-raw-path",
         "Access is decided by matching the raw request path, which encoding and path tricks can bypass.", 863,
         S.MEDIUM, "auth", "Let the router or the security framework match routes; if you must, compare the "
         "normalised, decoded servlet path, not getRequestURI() or req.url.", owasp=_A01, cwes=(41,)),
    Rule("SAST-MOBILE-001", "exported-component",
         "An Android component is exported without a permission.", 926, S.MEDIUM, "config",
         "Set android:exported=\"false\" or protect it with android:permission.", owasp=_A05),
    Rule("SAST-MOBILE-002", "exposed-dangerous-method",
         "A native method is exposed to JavaScript in a WebView.", 749, S.HIGH, "config",
         "Avoid addJavascriptInterface, or only load trusted content into that WebView.", owasp=_A03),
    # Crypto
    Rule("SAST-CRYPTO-007", "hardcoded-crypto-key",
         "An encryption key or IV is a literal in the source.", 321, S.HIGH, "crypto",
         "Load keys from a key-management service or the environment, and rotate this one.", owasp=_A02),
    Rule("SAST-CRYPTO-008", "ssh-host-key-not-verified",
         "An SSH client accepts any host key, so the server is not authenticated.", 322, S.HIGH, "crypto",
         "Verify host keys against known_hosts (RejectPolicy / ssh.FixedHostKey / StrictHostKeyChecking=yes).",
         owasp=_A02),
    Rule("SAST-CRYPTO-009", "missing-crypto-step",
         "A cryptographic object is used without a required step (initialisation, salt, MAC check).", 325,
         S.MEDIUM, "crypto", "Initialise generators with a key size and SecureRandom, salt hashes, and verify MACs.",
         owasp=_A02),
    Rule("SAST-CRYPTO-010", "predictable-prng-seed",
         "A random generator is seeded with a constant or the clock.", 335, S.MEDIUM, "crypto",
         "Do not seed security RNGs manually; let SecureRandom / crypto/rand seed themselves.", owasp=_A02),
    Rule("SAST-CRYPTO-011", "rsa-without-oaep",
         "RSA encryption is used with PKCS#1 v1.5 or no padding.", 780, S.MEDIUM, "crypto",
         "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding (OAEP), or a hybrid scheme.", owasp=_A02),
    Rule("SAST-CRYPTO-012", "static-iv",
         "A cipher is initialised with a constant or all-zero IV/nonce.", 1204, S.MEDIUM, "crypto",
         "Generate a fresh random IV for every message and send it with the ciphertext.", owasp=_A02,
         cwes=(329,)),
    Rule("SAST-CRYPTO-013", "weak-password-hash",
         "Passwords are hashed with a fast hash or too few iterations.", 916, S.HIGH, "crypto",
         "Use argon2id, scrypt or bcrypt (cost >= 10), or PBKDF2 with >= 600,000 iterations.", owasp=_A02),
    Rule("SAST-CRYPTO-014", "timing-unsafe-comparison",
         "A secret is compared with a non-constant-time equality check.", 208, S.LOW, "crypto",
         "Compare secrets with hmac.compare_digest / MessageDigest.isEqual / crypto.timingSafeEqual.",
         owasp=_A02),
    Rule("SAST-CRYPTO-015", "hostname-verification-disabled",
         "TLS hostname verification is disabled, so any valid certificate is accepted.", 297, S.HIGH, "crypto",
         "Keep hostname verification on.", owasp=_A07),
    Rule("SAST-NET-001", "cleartext-transmission",
         "Data is sent over an unencrypted protocol (http://, ftp://, telnet, plain sockets).", 319, S.MEDIUM,
         "crypto", "Use HTTPS/TLS for every connection that carries data.", owasp=_A02, cwes=(311,)),
    Rule("SAST-STORE-001", "cleartext-storage",
         "A secret is stored in cleartext (local storage, preferences, cookies, files).", 312, S.MEDIUM,
         "crypto", "Do not persist secrets client-side; if you must, use the platform keystore.", owasp=_A04,
         cwes=(311, 922)),
    Rule("SAST-STORE-002", "plaintext-password-storage",
         "Passwords are stored without hashing.", 256, S.HIGH, "crypto",
         "Store only a slow, salted hash (argon2id/bcrypt) of each password.", owasp=_A04),
    # Access control, sessions and information exposure
    Rule("SAST-AUTHZ-003", "access-control-disabled",
         "Authentication or authorisation checks are switched off for a route or the whole app.", 284,
         S.MEDIUM, "access-control", "Deny by default; open only specific public routes.", owasp=_A01),
    # Route inventory (opensast/routes): access control per HTTP route
    Rule("SAST-ACL-001", "missing-authentication",
         "A state-changing or sensitive route has no authentication check, while other routes of the app have one.",
         862, S.HIGH, "access-control",
         "Add the app's authentication guard to the route (login_required, [Authorize], @PreAuthorize, an auth "
         "middleware), or deny by default and open only the routes that must be public.", owasp=_A01, cwes=(306,)),
    Rule("SAST-ACL-002", "inconsistent-route-guard",
         "The same path is protected for one HTTP method but not for another.", 862, S.HIGH, "access-control",
         "Apply the guard to the path (router, controller or group) rather than per method, so every verb is covered.",
         owasp=_A01, cwes=(285,)),
    Rule("SAST-ACL-003", "insecure-direct-object-reference",
         "A record is loaded by an id taken from the URL without checking that it belongs to the caller (IDOR/BOLA).",
         639, S.MEDIUM, "access-control",
         "Scope the query to the caller (WHERE owner_id = current user, tenant id) or check the object's owner or "
         "permission before returning or changing it.", owasp=_A01, cwes=(284, 862), tier="coverage"),
    Rule("SAST-ACL-004", "admin-route-without-role-check",
         "An administrative route checks that the caller is logged in but not that they have an admin role.",
         285, S.MEDIUM, "access-control",
         "Require a role or permission on admin routes (hasRole('ADMIN'), [Authorize(Roles = \"Admin\")], "
         "@staff_member_required, can: middleware).", owasp=_A01, cwes=(269,)),
    Rule("SAST-ACL-005", "tenant-isolation-missing",
         "A route queries a model with no tenant filter, while the app's other routes filter the same model by tenant: "
         "one tenant can read or change another tenant's records.", 639, S.HIGH, "access-control",
         "Scope every query on tenant-owned models by the caller's tenant (a filter on tenant_id taken from the "
         "session, a tenant-scoped manager or global query filter, or row-level security).", owasp=_A01, cwes=(284, 566)),
    Rule("SAST-RATE-001", "missing-rate-limit-on-authentication",
         "Login, password reset, OTP or token endpoints have no rate limiting or account lockout.", 307, S.MEDIUM,
         "auth", "Add a rate limiter (express-rate-limit, Flask-Limiter, AddRateLimiter, bucket4j, Laravel throttle, "
         "Rack::Attack) and lock or slow down accounts after repeated failures.", owasp=_A07, cwes=(799,)),
    # JWT and OAuth (plan G6.9)
    Rule("SAST-JWT-001", "jwt-algorithm-not-pinned",
         "A JWT is verified without an explicit list of allowed algorithms, or with symmetric and asymmetric ones mixed.",
         347, S.MEDIUM, "auth",
         "Pass the one algorithm you sign with (algorithms=['RS256'], { algorithms: ['RS256'] }, WithValidMethods) so "
         "a token signed with HS256 and the public key, or with 'none', is rejected.", owasp=_A02, cwes=(327,)),
    Rule("SAST-JWT-002", "weak-jwt-secret",
         "A JWT is signed or verified with a key written in the source code, or with a literal fallback value.",
         321, S.HIGH, "crypto",
         "Load a long random key (32+ bytes) from a secret store or the environment, with no default; rotate the "
         "exposed one.", owasp=_A02, cwes=(798,)),
    Rule("SAST-JWT-003", "sensitive-data-in-jwt",
         "A password, hash or other sensitive value is put into a JWT payload, which anyone holding the token can read.",
         312, S.MEDIUM, "auth",
         "Put only an opaque user id and the claims the API needs into the token; JWT payloads are encoded, not "
         "encrypted.", owasp=_A04, cwes=(200, 522)),
    Rule("SAST-JWT-004", "jwt-long-lifetime",
         "A JWT or session token is issued with a very long lifetime (over 30 days), no expiry, or a large clock skew.",
         613, S.MEDIUM, "auth",
         "Keep access tokens short-lived (minutes to hours) and use refresh tokens that can be revoked.", owasp=_A07),
    Rule("SAST-JWT-005", "jwt-claims-not-validated",
         "A JWT's audience or issuer is not checked, so a token issued for another service is accepted.", 287,
         S.MEDIUM, "auth", "Validate aud and iss against your own values when verifying tokens.", owasp=_A07,
         cwes=(345,)),
    Rule("SAST-OAUTH-001", "oauth-state-or-pkce-disabled",
         "An OAuth/OpenID Connect client turns off the state check or PKCE, or uses the implicit flow.", 352,
         S.MEDIUM, "auth",
         "Keep state and PKCE on and use the authorization code flow; the implicit flow leaks tokens in URLs.",
         owasp=_A01, cwes=(287,)),
    Rule("SAST-OAUTH-002", "oauth-redirect-uri-wildcard",
         "An OAuth redirect URI is registered with a wildcard, so authorization codes can be sent to another site.",
         601, S.HIGH, "auth", "Register exact redirect URIs and compare them exactly, without wildcards or prefixes.",
         owasp=_A01),
    Rule("SAST-AUTH-003", "session-fixation",
         "The session id is not renewed at login, or is taken from the request.", 384, S.MEDIUM, "auth",
         "Regenerate the session id after authentication (session_regenerate_id(true), "
         "request.changeSessionId()).", owasp=_A07),
    Rule("SAST-WEB-001", "missing-origin-check",
         "A cross-window message is sent to or accepted from any origin.", 346, S.MEDIUM, "web",
         "Check event.origin against an allow-list and pass an explicit targetOrigin to postMessage.",
         owasp=_A07),
    Rule("SAST-WEB-002", "sensitive-data-in-query-string",
         "A password or token is sent in a URL query string.", 598, S.LOW, "web",
         "Send secrets in a POST body or an Authorization header; URLs end up in logs.", owasp=_A04),
    Rule("SAST-INFO-001", "sensitive-information-exposure",
         "Sensitive data (environment, credentials, internal objects) is sent to the client.", 200, S.MEDIUM,
         "web", "Return only the fields the client needs.", owasp=_A01),
    Rule("SAST-INFO-002", "system-information-exposure",
         "System details (stack traces, versions, environment) are exposed.", 497, S.LOW, "web",
         "Log details server-side; hide version banners (x-powered-by, expose_php).", owasp=_A01),
    Rule("SAST-MEM-001", "unsafe-c-function",
         "A C library function without bounds checking is used.", 120, S.HIGH, "memory",
         "Use bounded alternatives (snprintf, strncpy/strlcpy, fgets).", languages=("c", "cpp"), cwes=(121, 787)),
    Rule("SAST-AI-001", "agentic-review-finding",
         "The agentic review (--review-hunt) reports a vulnerability the scanner did not find; unverified.", 20,
         S.MEDIUM, "review",
         "Check the agent's explanation against the code; fix it if it holds, or record why it does not.",
         owasp=_A04),
    Rule("SAST-MEM-002", "format-string",
         "A non-literal format string is passed to printf-family functions.", 134, S.HIGH,
         "memory", "Always use a literal format string: printf(\"%s\", s).", languages=("c", "cpp")),
]

def _owasp2025(r: Rule) -> str:
    code = OWASP2025_OVERRIDES.get(r.id)
    if code is None and r.cwe in A10_2025_CWES:
        code = "A10"
    if code is None and r.owasp:
        code = OWASP_2021_TO_2025[r.owasp.split(":", 1)[0]]
    return OWASP_TOP10_2025[code] if code else ""


from . import rules_auth  # noqa: E402  (auth, session and SAML rules, kept apart for merging)
_RULES += rules_auth.RULES
_RULES = [replace(r, owasp2025=_owasp2025(r), checklist=checklists.for_rule(r.id)) for r in _RULES]
RULES: Dict[str, Rule] = {r.id: r for r in _RULES}


def get(rule_id: str) -> Rule:
    return RULES[rule_id]


# Maps taint sink categories to the rule reported when tainted data reaches them.
TAINT_RULE_FOR = {
    "sql": "SAST-SQLI-001",
    "cmd": "SAST-CMDI-001",
    "code": "SAST-CODE-001",
    "xss": "SAST-XSS-001",
    "ssti": "SAST-SSTI-001",
    "path": "SAST-PATH-001",
    "deser": "SAST-DESER-001",
    "ssrf": "SAST-SSRF-001",
    "redirect": "SAST-REDIR-001",
    "ldap": "SAST-LDAP-001",
    "xpath": "SAST-XPATH-001",
    "mem": "SAST-MEM-001",
    "log": "SAST-LOG-001",
    "nosql": "SAST-NOSQL-001",
    "proto": "SAST-PROTO-001",
    "header": "SAST-CRLF-001",
    "reflection": "SAST-REFL-001",
    "el": "SAST-EL-001",
    "jndi": "SAST-JNDI-001",
    "fmt": "SAST-FMT-001",
    "include": "SAST-INCL-001",
    "lib": "SAST-LIB-001",
    "setting": "SAST-CONF-005",
    "mail": "SAST-MAIL-001",
    "memcache": "SAST-MEMC-001",
    "dest": "SAST-SSRF-002",
    "session": "SAST-TRUST-001",
    "weakrand": "SAST-CRYPTO-003",   # a predictable random value used as a secret (Java engine)
    "dos": "SAST-DOS-001",
    "regex": "SAST-DOS-002",
    "alloc": "SAST-ALLOC-001",
    "div": "SAST-MEM-007",
    "oobr": "SAST-MEM-010",
    "oobw": "SAST-MEM-011",
    "fmtc": "SAST-MEM-002",
    "session_id": "SAST-AUTH-003",
    "xxe": "SAST-XXE-001",           # a parser told to expand entities, given untrusted XML (JavaScript engine)
    "predictable": "SAST-SESS-001",  # the clock as a session cookie or token (Java/C# engines; PHP has its own)
    "xmli": "SAST-XMLI-001",         # untrusted data inside XML markup the code builds (only when built with markup)
}

# Sinks where a number is still dangerous: int(x) does not make an allocation size safe.
NUMERIC_SINKS = frozenset({"dos", "alloc", "div", "oobr", "oobw"})


def owasp_code(rule: Rule, year: int = 2021) -> str:
    """'A03:2021 Injection' -> 'A03'; '' for rules outside the Top 10 (e.g. C memory safety).
    year=2025 gives the rule's OWASP Top 10:2025 code."""
    label = rule.owasp2025 if year == 2025 else rule.owasp
    return label.split(":", 1)[0] if label else ""


def owasp_matches(rule: Rule, wanted) -> bool:
    """--owasp filter: 'A03' means the 2021 category, '2025:A05' the 2025 one."""
    return owasp_code(rule) in wanted or f"2025:{owasp_code(rule, 2025)}" in wanted


def by_cwe() -> Dict[int, list]:
    out: Dict[int, list] = {}
    for r in _RULES:
        for c in r.all_cwes:
            out.setdefault(c, []).append(r)
    return out


def by_owasp(year: int = 2021) -> Dict[str, list]:
    out: Dict[str, list] = {k: [] for k in (OWASP_TOP10_2025 if year == 2025 else OWASP_TOP10)}
    for r in _RULES:
        code = owasp_code(r, year)
        if code:
            out[code].append(r)
    return out
