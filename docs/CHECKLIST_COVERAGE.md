# Pentest checklist coverage

How far OpenSAST's static checks cover the two pentest checklists supplied on 11 November 2026:
**PT-Web-Essential v2.0** (111 test cases, OWASP WSTG) and **PT-API-Essential v2.0** (95 test
cases, OWASP API Security Top 10 2023). Generated from the checklists by hand-mapping each test
case to OpenSAST's rules; the plan items (G6.x) are in [NEXT_RUN.md](NEXT_RUN.md), Part 6.

| Status | Meaning |
|---|---|
| Covered | a rule finds the code-level cause today |
| Partial | some forms are found; the note says what is missing (and a plan item closes it) |
| Gap (planned) | detectable from source or config, not checked yet: added to the plan |
| Runtime only | a property of the running deployment, a business flow or a manual test (TLS scanner, DAST, logic testing); static analysis cannot decide it |

## Summary

| Checklist | Covered | Partial | Gap (planned) | Runtime only | P1 covered or partial |
|---|---:|---:|---:|---:|---:|
| PT-Web (111) | 41 | 37 | 15 | 18 | 34 of 35 |
| PT-API (95) | 34 | 32 | 16 | 13 | 25 of 26 |

Updated 26 December 2026: SAST-ACL-003 (Web 39, API 1, 3 and 4) is reported only with `--profile coverage`, because none of 34
judged findings was real. The cases stay Partial, but a normal scan no longer says anything about them, except where
SAST-ACL-002 or SAST-ACL-005 applies.

Updated 15 November 2026 (later) for the rest of G6.1 and G6.9: SAST-JWT-006 (kid/jku/x5u from the
token header), redirect URIs accepted by prefix (SAST-OAUTH-002), tenant isolation (SAST-ACL-005) and
`opensast routes --openapi`. Web 101 and 105, API 13, 27 and 74 moved to Covered; API 5 and 75 from Gap to
Partial.

Updated 15 November 2026 for G6.8 (SAML): SAST-SAML-003 (SHA-1 signatures and fingerprints) and
SAST-SAML-004 (XML signature wrapping in hand-rolled checks), plus unsigned authn responses, Spring
validators that always succeed, unsigned logout and ruby-saml clock drift under SAML-001/002. Web 95,
96, 99, 100 and API 19, 20, 22 moved from Gap to Covered. SAST-ACL-003 also reports ids taken from
the request body or query string (API 2), for records a user owns.

Updated 13 November 2026 for the COVERAGE_PLAN.md rules: XML injection (SAST-XMLI-001), default
passwords (SAST-SECRET-004), CSRF missing on cookie-session routes (SAST-CSRF-002, coverage
tier), clickjacking and security headers (SAST-HDR-001..003), the project folder served as
static files (SAST-CONF-009), removed upload limits (SAST-DOS-003) and Host-header reset links
(SAST-RESET-001). Two rows moved to Covered and nine from Gap to Partial.

Updated 12 November 2026 after the route inventory (SAST-ACL-001..004, SAST-RATE-001) and the
JWT/OAuth rules (SAST-JWT-001..005, SAST-OAUTH-001/002) landed: 14 rows moved to Covered and 30
from Gap to Partial or Covered. Each rule now carries its WSTG and API Top 10 ids, so
`opensast checklist` prints the rule-per-item view and `--checklist API1` filters a report.

The P1 cases that are still not fully covered:

- **Access control** (web 24, 36, 38, 39, 92; API 1-3, 5, 6, 44): the route checks find missing
  authentication, unguarded methods, admin routes without a role check and URL ids used without
  an owner check, but by heuristics (low or medium confidence). Ids taken from the request body
  (API 2) are checked for user-owned records; tenant isolation (API 5) by a heuristic (SAST-ACL-005).
- **SAML** (web 95-97, API 19-21): G6.8, not started.
- **Injection variants**: stored and DOM XSS (web 52, 53: second-order flows and SPA template
  sinks): G6.4, plan 2.4 and 3.8.
- **Exposed management and default accounts** (web 13, 14, 22; API 67, 68) and cloud metadata
  SSRF wording (API 56): G6.2, G6.3, G6.4.

Every other P1 case (SQL, NoSQL, OS command, template, expression-language, LDAP and HQL
injection, deserialisation, XXE and entity expansion, SSRF, path traversal, file inclusion and
upload, vulnerable components) is covered. The Runtime-only rows (TLS configuration, request
smuggling, MFA bypass, business flows, non-production exposure) need a DAST scan or a manual
test whatever SAST does.

## PT-Web-Essential v2.0 (OWASP WSTG)

| # | Category | Pri | Test case | Status | OpenSAST rules | Notes | Plan |
|---:|---|---|---|---|---|---|---|
| 1 | WSTG-INFO | P3 | Fingerprint web server, application framework and third-party components. Cross-reference against public ... | Partial | SAST-DEP-001/002/003 | Dependency manifests and lockfiles are checked against advisories (OSV opt-in); server banners are runtime |  |
| 2 | WSTG-INFO | P3 | Review HTML, JavaScript, source maps, comments and metadata for information leakage - internal hostnames, ... | Partial | SAST-SECRET-*, SAST-INFO-001 | Secrets and keys in code are found; source maps shipped to production and internal hostnames in templates are not checked | G6.10 |
| 3 | WSTG-INFO | P2 | Enumerate content and functionality: robots.txt, sitemap.xml, .git, .svn, .env, backup files, WebDAV, ... | Partial | SAST-CONF-006, SAST-CONF-009 | Backup files in the tree and the project folder served as static files are flagged; dotfile options on static middleware are not | G6.10 |
| 4 | WSTG-INFO | P4 | Identify all application entry points, HTTP methods and file extensions for later focused testing. | Covered | `opensast routes` | Route inventory: method, path, handler and guards for 15 frameworks (text, JSON, CSV) |  |
| 5 | WSTG-CONF | P2 | Review common paths for exposed configuration, backup and unreferenced files that may leak credentials or ... | Covered | SAST-CONF-006 | Backup and unreferenced copies of source/config files |  |
| 6 | WSTG-CONF | P2 | HTTPS is available for all client connectivity. | Runtime only | SAST-NET-001 | Whether the site serves HTTPS is deployment; cleartext http:// URLs in code are flagged |  |
| 7 | WSTG-CONF | P2 | HTTPS is enforced - plaintext HTTP is refused or redirected and HSTS is applied with an adequate max-age and ... | Partial | SAST-HDR-002 | HSTS turned off in helmet and Spring's headers turned off are flagged; Django SECURE_HSTS_*, requiresChannel and UseHsts missing are not | G6.2 |
| 8 | WSTG-CONF | P3 | HTTP methods are restricted to those required. TRACE must be disabled and OPTIONS should not disclose ... | Partial | SAST-HDR-003 | TRACE allowed in Tomcat (allowTrace, setAllowTrace), Apache (TraceEnable) and IIS (verbs) is flagged; mappings that accept every method are not | G6.2 |
| 9 | WSTG-CONF | P2 | The CORS policy does not combine a wildcard origin with credentials, does not reflect the Origin header ... | Partial | SAST-CONF-003 | Wildcard and reflected origin with credentials in JS; Spring @CrossOrigin, ASP.NET AllowAnyOrigin+AllowCredentials, Flask-CORS and the null origin are not modelled | G6.2 |
| 10 | WSTG-CONF | P3 | CORS does not expose sensitive HTTP response headers and does not permit dangerous request methods or headers ... | Gap (planned) |  | CORS exposedHeaders / allowedMethods too broad | G6.2 |
| 11 | WSTG-CONF | P4 | Appropriate security headers are returned - HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy ... | Partial | SAST-HDR-002 | Security headers turned off (helmet options, Spring headers().disable(), Django SECURE_CONTENT_TYPE_NOSNIFF = False) are flagged; headers never set are not | G6.2 |
| 12 | WSTG-CONF | P3 | A Content Security Policy is defined, is not bypassable via unsafe-inline, unsafe-eval, data: URIs or overly ... | Partial | SAST-HDR-002 | CSP turned off in helmet is flagged; CSP strings with unsafe-inline, unsafe-eval, * or data: script sources are not | G6.2 |
| 13 | WSTG-CONF | P1 | Management, monitoring and diagnostic interfaces (actuator, admin, metrics, debug consoles, /server-status) ... | Partial | SAST-INFO-001, SAST-CONF-001 | Actuator exposure=*, H2 console, debug modes; heapdump/env endpoints, /server-status and GraphQL playground in production are not | G6.2 |
| 14 | WSTG-CONF | P1 | Default credentials, sample accounts and default configurations have been removed from the web server, ... | Partial | SAST-SECRET-001, SAST-SECRET-004 | Hard-coded passwords, and well-known default passwords (admin, root, changeme) in config files; default accounts in seed files are not singled out | G6.3 |
| 15 | WSTG-CONF | P3 | Clickjacking is prevented via X-Frame-Options or an appropriate frame-ancestors CSP directive. | Partial | SAST-HDR-001 | Clickjacking protection turned off (frameOptions().disable(), frameguard: false, X_FRAME_OPTIONS, the header removed in IIS, Apache, Rails or ASP.NET); xframe_options_exempt and pages that never set it are not | G6.2 |
| 16 | WSTG-CONF | P4 | Unnecessary services on the same host are disabled and that HTTP responses do not disclose internal IP ... | Runtime only | SAST-INFO-002 | Internal IPs in responses are runtime; hard-coded private IPs are low value |  |
| 17 | WSTG-IDNT | P3 | Role definitions and provisioning workflows enforce least privilege and that role changes are logged. | Runtime only |  | Role model and provisioning workflow review |  |
| 18 | WSTG-IDNT | P2 | Account provisioning cannot be abused to create privileged accounts or link accounts owned by others. | Partial | SAST-INTEG-004 | Role/isAdmin bound from the registration body is mass assignment; linking accounts is runtime | G6.1 |
| 19 | WSTG-IDNT | P3 | The application does not allow enumeration of valid users via login, registration or password reset - via ... | Gap (planned) |  | Login/reset handlers that return different messages or status codes for unknown user vs wrong password | G6.3 |
| 20 | WSTG-IDNT | P3 | The account registration flow enforces uniqueness, email or phone verification, and cannot be abused to ... | Runtime only |  | Registration verification flow |  |
| 21 | WSTG-ATHN | P1 | Credentials, session identifiers and any secret material are transmitted only over TLS - never in URL ... | Covered | SAST-WEB-002, SAST-NET-001 | Credentials or session ids in query strings; cleartext transport in code |  |
| 22 | WSTG-ATHN | P1 | Default credentials, sample accounts and demo accounts are removed from the application and any bundled admin ... | Partial | SAST-SECRET-001, SAST-SECRET-004 | As 14 | G6.3 |
| 23 | WSTG-ATHN | P2 | Account lockout, rate limiting, CAPTCHA or equivalent anti-automation controls mitigate credential stuffing ... | Covered | SAST-RATE-001 | Plain PHP login queries with no failed-attempt count or lockout; login, reset, OTP and token routes in a project with no rate limiter or lockout |  |
| 24 | WSTG-ATHN | P1 | The application does not bypass authentication via forced browsing, parameter manipulation, header injection ... | Partial | SAST-ACL-001, SAST-AUTHZ-003 | State-changing and sensitive routes with no authentication in an app that authenticates other routes; apps with no authentication anywhere are not flagged | G6.1 |
| 25 | WSTG-ATHN | P3 | 'remember me' functionality, if present, does not store credentials in reversible form and can be invalidated ... | Gap (planned) |  | Password or credential written into a cookie (remember-me storing the password) | G6.3 |
| 26 | WSTG-ATHN | P4 | The browser cache does not retain sensitive data (Cache-Control: no-store on authenticated responses) and ... | Gap (planned) |  | Password inputs without autocomplete=off/new-password; authenticated responses without Cache-Control: no-store | G6.2 |
| 27 | WSTG-ATHN | P3 | Password policy: minimum length, blocking of common breached passwords, and prevention of trivial passwords. | Partial | SAST-AUTH-002 | Disabled/weak validators in Django, ASP.NET Identity and similar; custom length checks are not read |  |
| 28 | WSTG-ATHN | P4 | Security questions and secondary knowledge factors, if used, are not the sole recovery mechanism and cannot ... | Runtime only |  | Knowledge-based recovery |  |
| 29 | WSTG-ATHN | P2 | The password reset and account recovery flow: token entropy, single use, short expiry, binding to the ... | Partial | SAST-CRYPTO-003, SAST-SESS-001, SAST-RESET-001 | Predictable reset tokens and reset links built from the Host header are flagged; single use, expiry and binding are runtime | G6.3 |
| 30 | WSTG-ATHN | P2 | A change-password function requires the current password and re-authenticates for step-up sensitive changes ... | Runtime only |  | Change-password flow (business logic) |  |
| 31 | WSTG-ATHN | P3 | The application does not email credentials in cleartext during registration or reset. | Gap (planned) |  | A password or credential variable sent in a mail body | G6.3 |
| 32 | WSTG-ATHN | P1 | Any second factor cannot be bypassed by calling the post-auth endpoint directly, replaying a pre-MFA token, ... | Runtime only |  | MFA bypass |  |
| 33 | WSTG-ATHN | P3 | Multi-factor authentication is offered and enforced for privileged accounts and sensitive operations. | Runtime only |  | MFA availability |  |
| 34 | WSTG-ATHN | P3 | Half-open authentication states (registration incomplete, MFA in progress, password reset in progress) cannot ... | Runtime only |  | Half-open authentication states |  |
| 35 | WSTG-ATHN | P3 | A working logout endpoint exists and invalidates the server-side session and any refresh tokens. | Gap (planned) |  | Logout handlers that clear the cookie but never invalidate the server session or revoke tokens | G6.3 |
| 36 | WSTG-ATHZ | P1 | Authorization is enforced on every request server-side, and that access decisions are not derived from hidden ... | Partial | SAST-DESIGN-003, SAST-AUTHZ-003 | Price/role/isAdmin read from the request; server-side checks per route are plan 2.3 | G6.1 |
| 37 | WSTG-ATHZ | P1 | No path traversal - '../', encoded traversal, absolute paths and mixed case are not able to escape the ... | Covered | SAST-PATH-001/002/003 | Taint to file APIs, Zip Slip, link following |  |
| 38 | WSTG-ATHZ | P1 | A standard user cannot invoke administrative functions or higher-privileged endpoints by guessing or ... | Partial | SAST-ACL-004 | Admin routes protected only by a login check, with no role or permission check (heuristic, low confidence) | G6.1 |
| 39 | WSTG-ATHZ | P1 | Horizontal isolation - a user cannot read, modify or delete another user's records by manipulating ... | Partial | SAST-ACL-003 | A record loaded by an id from the URL with no owner, tenant or permission check in the handler (heuristic, low confidence); ids in the body are not followed yet | G6.1 |
| 40 | WSTG-ATHZ | P1 | The application enforces authorization consistently for both read and state-changing methods ... | Covered | SAST-ACL-002 | A path guarded for one HTTP method and not for another |  |
| 41 | WSTG-ATHZ | P2 | Resources not intended to be reachable without authentication (backups, exports, admin pages, staging ... | Partial | SAST-CONF-006 | As 3 | G6.10 |
| 42 | WSTG-ATHZ | P2 | CSRF protection is implemented and correctly validated on all state-changing requests - synchronizer tokens, ... | Partial | SAST-AUTHZ-001, SAST-CSRF-001, SAST-CSRF-002 | SQL writes driven by request data with no token check (PHP pages); CSRF explicitly disabled; state-changing routes in cookie-session apps with no CSRF defence (coverage tier) | G6.1 |
| 43 | WSTG-ATHZ | P2 | Mass assignment protection - a request cannot set privileged properties (role, isAdmin, verified, balance, ... | Partial | SAST-INTEG-004 | JS, PHP, Ruby, Python bodies bound to models; Spring @RequestBody entities, Django ModelForm fields='__all__' and ASP.NET binding are not | G6.1 |
| 44 | WSTG-SESS | P2 | Session cookies have Secure, HttpOnly, and appropriately restrictive SameSite attributes and Path/Domain ... | Partial | SAST-CONF-004, SAST-CONF-007 | Secure and HttpOnly; SameSite=None and broad Domain= scope are not | G6.3 |
| 45 | WSTG-SESS | P2 | Session identifiers have sufficient entropy and are unpredictable. | Partial | SAST-CRYPTO-003, SAST-SESS-001 | Session/token ids from non-cryptographic random, or (PHP) session cookies built only from a counter, the time or uniqid() |  |
| 46 | WSTG-SESS | P2 | The session identifier is regenerated on authentication (session fixation protection). | Covered | SAST-AUTH-003 | Session not regenerated at login |  |
| 47 | WSTG-SESS | P2 | Logout invalidates the session server-side rather than only clearing the cookie client-side, and that the ... | Gap (planned) |  | As 35 | G6.3 |
| 48 | WSTG-SESS | P3 | Session timeout (idle and absolute) is enforced server-side and that a stolen token expires within an ... | Gap (planned) |  | Session and token lifetimes set very long (SESSION_COOKIE_AGE, maxAge, expiresIn, session.timeout) | G6.3 |
| 49 | WSTG-SESS | P3 | Persistent cookies do not contain sensitive information or session tokens. | Gap (planned) |  | Sensitive values (password, token, PII) stored in persistent cookies | G6.3 |
| 50 | WSTG-SESS | P4 | Concurrent-session policy (allow / limit / notify) matches the application's stated policy and is enforced ... | Runtime only |  | Concurrent-session policy |  |
| 51 | WSTG-INPV | P1 | The application is not vulnerable to reflected Cross-Site Scripting. | Covered | SAST-XSS-001 | Taint to HTML responses, per framework |  |
| 52 | WSTG-INPV | P1 | The application is not vulnerable to stored Cross-Site Scripting. | Partial | SAST-XSS-001 | Only with --local-sources (database values); second-order flows are plan 3.8 |  |
| 53 | WSTG-INPV | P1 | The application is not vulnerable to DOM-based Cross-Site Scripting or client-side sink abuse in single-page ... | Partial | SAST-XSS-001, SAST-WEB-001 | innerHTML, document.write, postMessage; Vue/Svelte/Angular template sinks are plan 2.4 |  |
| 54 | WSTG-INPV | P4 | The application is not vulnerable to HTTP Parameter Pollution across the client, server and any downstream ... | Gap (planned) |  | Parameter type confusion: req.query.x used as a string when Express parses arrays (CWE-843) | G6.4 |
| 55 | WSTG-INPV | P1 | The application is not vulnerable to SQL injection in any parameter, header or JSON field, including blind, ... | Covered | SAST-SQLI-001/002 | Every engine, ORMs and raw SQL |  |
| 56 | WSTG-INPV | P1 | The application is not vulnerable to NoSQL injection - operator injection ($ne, $gt, $where, $regex) via JSON ... | Covered | SAST-NOSQL-001 | MongoDB/Mongoose operators and query objects |  |
| 57 | WSTG-INPV | P3 | The application is not vulnerable to LDAP injection where directory queries are constructed from user input. | Covered | SAST-LDAP-001 |  |  |
| 58 | WSTG-INPV | P3 | The application is not vulnerable to XML injection or XPath injection. | Covered | SAST-XPATH-001, SAST-XMLI-001 | XPath, and XML markup built from request data (CWE-91) |  |
| 59 | WSTG-INPV | P1 | XML External Entity attacks are prevented by disabling external entity resolution in all XML parsers. | Covered | SAST-XXE-001 | Parser settings per language |  |
| 60 | WSTG-INPV | P1 | The XML parser limits entity expansion, preventing XML entity expansion (billion laughs) denial of service. | Covered | SAST-XXE-002 | Entity expansion limits |  |
| 61 | WSTG-INPV | P4 | XSD schema validation is applied to XML payloads and that the application is not susceptible to XML schema ... | Runtime only |  | XSD validation (design) |  |
| 62 | WSTG-INPV | P1 | The application does not pass user input to operating system commands, and is not vulnerable to OS command ... | Covered | SAST-CMDI-001/002 |  |  |
| 63 | WSTG-INPV | P1 | User input reaching a template engine cannot be evaluated as template syntax (server-side template injection). | Covered | SAST-SSTI-001 |  |  |
| 64 | WSTG-INPV | P1 | User input evaluated by an expression language (Spring EL, JEXL, MVEL, OGNL) cannot execute attacker code. | Covered | SAST-EL-001 | Spring EL, OGNL, MVEL, JEXL |  |
| 65 | WSTG-INPV | P1 | The application is not vulnerable to Hibernate query language / HQL injection. | Covered | SAST-SQLI-001 | Hibernate/JPA createQuery and createNativeQuery are SQL sinks |  |
| 66 | WSTG-INPV | P3 | The application is not vulnerable to server-side email header injection (SMTP / Mail injection) when ... | Partial | SAST-MAIL-001, SAST-CRLF-001 | Recipients from the request; CRLF into mail headers is not modelled per mail API | G6.4 |
| 67 | WSTG-INPV | P3 | User input included in files that will be opened by spreadsheet applications cannot be interpreted as a ... | Gap (planned) |  | CSV/formula injection: request data written by CSV/XLSX writers without neutralising = + - @ (CWE-1236) | G6.4 |
| 68 | WSTG-INPV | P3 | Null byte injection cannot be used to truncate strings passed to filesystem, path or command APIs. | Runtime only |  | Null bytes are rejected by modern runtimes; legacy PHP only |  |
| 69 | WSTG-INPV | P1 | The application does not include or execute remote files based on user input. | Covered | SAST-INCL-001 | PHP include/require and remote URLs |  |
| 70 | WSTG-INPV | P1 | The application does not deserialize untrusted data into arbitrary types - covering Java, .NET, PHP, Python ... | Covered | SAST-DESER-001/002 | Java, .NET (incl. TypeNameHandling), PHP, pickle, YAML |  |
| 71 | WSTG-INPV | P1 | The application protects against Server-Side Request Forgery by validating URL inputs, restricting ... | Covered | SAST-SSRF-001 |  |  |
| 72 | WSTG-INPV | P3 | Open URL redirect vulnerabilities are not present in login, logout, redirect and file download flows. | Covered | SAST-REDIR-001 |  |  |
| 73 | WSTG-INPV | P3 | Client-side validation is not the only enforcement of any security-relevant constraint - the server ... | Runtime only |  | Client-side-only validation |  |
| 74 | WSTG-ERRH | P3 | Error handling does not disclose stack traces, framework versions, database errors, internal paths or SQL ... | Covered | SAST-DESIGN-002, SAST-INFO-002 | Stack traces/exception text to the client, framework settings |  |
| 75 | WSTG-CRYP | P3 | Using online or up-to-date TLS testing tools that only strong algorithms, ciphers and protocols are enabled, ... | Runtime only | SAST-CRYPTO-006 | Server TLS config is runtime; old protocol versions pinned in code are flagged |  |
| 76 | WSTG-CRYP | P3 | Old versions of SSL and TLS protocols, algorithms, ciphers and configuration are disabled - SSLv2, SSLv3, TLS ... | Runtime only | SAST-CRYPTO-006 | As 75 |  |
| 77 | WSTG-CRYP | P3 | Certificates use trusted CAs, correct hostnames, adequate key sizes and strong signature algorithms; are not ... | Runtime only | SAST-CRYPTO-004/015 | Served certificates are runtime; disabled verification in clients is flagged |  |
| 78 | WSTG-CRYP | P2 | Sensitive information is not sent in URL parameters and is never included in requests over unencrypted ... | Covered | SAST-WEB-002 |  |  |
| 79 | WSTG-CRYP | P3 | PII, PHI, NPI and other sensitive data are masked or redacted in the UI and in responses returned to the ... | Partial | SAST-LOG-002 | PII/secrets in logs; unmasked PII in responses is plan 6.6 | G6.6 |
| 80 | WSTG-CRYP | P2 | The application uses vetted cryptographic primitives - AEAD ciphers, current key sizes, PBKDF2 / bcrypt / ... | Covered | SAST-CRYPTO-001..013 | Weak hashes/ciphers/keys, ECB, static IV, weak password hashing |  |
| 81 | WSTG-BUSL | P2 | Model the application's key business flows and verify that server-side state prevents skipping, replaying or ... | Runtime only |  | Business flow |  |
| 82 | WSTG-BUSL | P2 | Stateful operations are not exploitable via race conditions or TOCTOU - concurrent redemption of a single-use ... | Partial | SAST-RACE-001 | File TOCTOU only; check-then-act on records without a transaction or lock is plan 6.7 | G6.7 |
| 83 | WSTG-BUSL | P3 | Anti-automation controls beyond simple rate limiting protect sensitive business flows (purchase, referral, ... | Runtime only |  | Anti-automation |  |
| 84 | WSTG-CLNT | P2 | The application is not vulnerable to Cross-Origin Resource Sharing misconfiguration allowing unauthenticated ... | Partial | SAST-CONF-003 | As 9 | G6.2 |
| 85 | WSTG-CLNT | P3 | PostMessage listeners validate origin and data, and are not exploitable via messages from attacker-controlled ... | Covered | SAST-WEB-001 | message listeners without an origin check |  |
| 86 | WSTG-CLNT | P3 | Browser storage (localStorage, sessionStorage, IndexedDB) does not persist session tokens or PII that would ... | Covered | SAST-WEB-002 | localStorage/sessionStorage.setItem of tokens, passwords, keys |  |
| 87 | WSTG-CLNT | P3 | WebSockets, EventSource and Server-Sent Events endpoints enforce authentication, origin validation and rate ... | Gap (planned) |  | WebSocket/Socket.IO servers without origin check or authentication (verifyClient, cors origin '*') | G6.5 |
| 88 | WSTG-CLNT | P3 | Included third-party JavaScript is loaded from trusted sources with Subresource Integrity where possible, and ... | Covered | SAST-INTEG-002 | Script and stylesheet tags without integrity |  |
| 89 | WSTG-CONF | P1 | File uploads validate type by content rather than extension, store files outside the web root, rename them, ... | Covered | SAST-DESIGN-001 | Uploads stored under client names / in the web root |  |
| 90 | WSTG-CONF | P2 | File uploads enforce limits on size, count, dimensions and decompressed size (zip and image bombs). | Partial | SAST-DOS-001, SAST-DOS-003 | Upload and body-size limits removed (Infinity, -1, MaxValue, None) or set very high; limits that are simply missing (multer without limits) are not | G6.6 |
| 91 | WSTG-CONF | P3 | Uploaded content is not served with a Content-Type that enables active content, and that anti-malware ... | Gap (planned) |  | Uploaded files served back with a client-supplied Content-Type or from the app origin | G6.6 |
| 92 | WSTG-APIT | P1 | Backing APIs consumed by the web front-end enforce authentication and authorization on every request and are ... | Partial | SAST-ACL-001/003/004 | As 24, 38 and 39, for API routes | G6.1 |
| 93 | WSTG-APIT | P4 | Alternate or deprecated API versions are not exposed unintentionally alongside the current API. | Partial | `opensast routes` | The inventory lists /v1 and /v2 trees side by side; flagging retired versions needs an OpenAPI diff | G6.1 |
| 94 | WSTG-APIT | P2 | GraphQL endpoints disable introspection in production where appropriate, enforce depth and complexity limits, ... | Gap (planned) |  | GraphQL introspection on, no depth/complexity limit (plan 2.9) | G6.5 |
| 95 | FED | P1 | The SAML assertion signature is validated by the service provider. | Covered | SAST-SAML-001 | Signature checks off: wantAssertionsSigned / wantAuthnResponseSigned / wantMessagesSigned false, python3-saml strict off, Spring validators that always succeed | G6.8 (done 15 Nov) |
| 96 | FED | P1 | The SAML signing certificate is validated against a trusted issuer and is not expired, self-signed or ... | Covered | SAST-SAML-002, SAST-SAML-003 | IdP certificate validation off; SHA-1 signature, digest and fingerprint algorithms, SHA-1 (20-byte) fingerprints. Expiry and trust chain at runtime | G6.8 (done 15 Nov) |
| 97 | FED | P1 | The service provider is not vulnerable to XML Signature Wrapping, where a validly signed assertion is ... | Partial | SAST-SAML-004 | Hand-rolled verification that reads the assertion from the whole document (xml-crypto, signxml, Java DOM); XSW inside a library is runtime | G6.8 (done 15 Nov)|
| 98 | FED | P1 | SAML XML input is protected against XXE (external entity injection) and entity expansion attacks. | Covered | SAST-XXE-001/002 | Parser settings apply to SAML parsing too |  |
| 99 | FED | P3 | SAML logout requests are signed and validated, preventing forged single-logout. | Covered | SAST-SAML-002 | want/requireLogoutRequestSigned and LogoutResponseSigned false | G6.8 (done 15 Nov) |
| 100 | FED | P3 | The SAML assertion validity window is appropriately short and NotBefore / NotOnOrAfter conditions are ... | Covered | SAST-SAML-002 | acceptedClockSkewMs huge or -1, ruby-saml allowed_clock_drift of 5 minutes or more, skip_conditions | G6.8 (done 15 Nov) |
| 101 | FED | P1 | JWTs are validated - signature, algorithm, issuer, audience and expiry - and that alg:none, key confusion, ... | Covered | SAST-AUTH-001, SAST-JWT-001/002/004/005/006 | Verification off, alg none, no or mixed algorithms, literal keys, expiry, aud/iss off; kid/jku/x5u from the header used as a path, in SQL or as the key URL (JWT-006) | G6.1/G6.9 (done 15 Nov) |
| 102 | FED | P2 | Expired or revoked JWTs are not accepted and that logout invalidates refresh tokens server-side. | Partial | SAST-AUTH-001 | Expiry checks disabled; revocation is runtime |  |
| 103 | FED | P3 | JWTs and other tokens do not disclose sensitive information such as passwords, hashes, internal IP addresses ... | Covered | SAST-JWT-003 | Password, hash, card or similar fields (or a whole user object) put into a JWT payload |  |
| 104 | FED | P1 | OAuth 2.0 clients do not embed the client secret in shipped client-side code and do not store access/refresh ... | Covered | SAST-SECRET-001/002 | Client secrets in source and bundles (bundles are still scanned for secrets) |  |
| 105 | FED | P1 | OAuth 2.0 redirect_uri is validated against an exact-match allowlist and that authorization codes cannot be ... | Covered | SAST-REDIR-001, SAST-OAUTH-002 | Open redirects, wildcard redirect URIs, and redirect URIs accepted by prefix (startsWith, HasPrefix, strpos === 0) | G6.1/G6.9 (done 15 Nov) |
| 106 | FED | P3 | OAuth 2.0 scopes are minimal and that access tokens have short lifetimes and sufficient entropy. | Partial | SAST-JWT-004 | Token lifetimes over 30 days, no expiry, long clock skew; wildcard scopes are not checked | G6.9 |
| 107 | FED | P3 | OAuth 2.0 authorization and token endpoints enforce rate limiting. | Covered | SAST-RATE-001 | As 23, for token endpoints |  |
| 108 | FED | P2 | PKCE is enforced for public clients and that the state (or nonce) parameter is present, unpredictable and ... | Covered | SAST-OAUTH-001 | state: false, PKCE off or plain, implicit flow (passport, ASP.NET, Spring) |  |
| 109 | WS | P2 | TLS is enabled and enforced for WebSocket endpoints (wss://). | Partial | SAST-NET-001 | http:// URLs; ws:// endpoints in client code are not flagged | G6.5 |
| 110 | WS | P2 | WebSocket endpoints validate the Origin header on the handshake and are not vulnerable to Cross-Site ... | Gap (planned) |  | As 87 | G6.5 |
| 111 | WSTG-CONF | P1 | Vulnerable software versions are not in use - specifically checking for Log4j (Log4Shell CVE-2021-44228), ... | Covered | SAST-DEP-001 | Built-in advisories (Log4Shell, Spring4Shell ...) and OSV.dev |  |

## PT-API-Essential v2.0 (OWASP API Top 10 2023)

| # | Category | Pri | Test case | Status | OpenSAST rules | Notes | Plan |
|---:|---|---|---|---|---|---|---|
| 1 | API1:2023 | P1 | Object identifiers in the URL path and query string cannot be manipulated to read, update or delete records ... | Partial | SAST-ACL-003 | BOLA: an id from the URL loads a record with no owner, tenant or permission check (heuristic) | G6.1 |
| 2 | API1:2023 | P1 | Object identifiers submitted in the request body - including nested objects and arrays - are subject to the ... | Gap (planned) |  | As 1, ids in the body | G6.1 |
| 3 | API1:2023 | P1 | Authorization is enforced on state-changing methods (POST/PUT/PATCH/DELETE) and not only on read operations ... | Partial | SAST-ACL-002, SAST-ACL-003 | As 1, per method; a method left unguarded on a guarded path | G6.1 |
| 4 | API1:2023 | P2 | Unguessable identifiers (GUID/UUID/hashes) are not relied on as the sole access control. Harvest identifiers ... | Partial | SAST-ACL-003 | As 1 | G6.1 |
| 5 | API1:2023 | P1 | Tenant isolation in multi-tenant APIs. Attempt cross-tenant access by manipulating tenant/organisation ... | Partial | SAST-ACL-005 | A model the app filters by tenant in other routes, queried here with no tenant filter (heuristic; global tenant scoping and RLS are recognised) | G6.1/G6.9 (done 15 Nov) |
| 6 | API2:2023 | P1 | All non-public API endpoints must authenticate each request. Check if any API method can be invoked by an ... | Partial | SAST-ACL-001 | Routes with no authentication in an app that authenticates others | G6.1 |
| 7 | API2:2023 | P2 | Anti-automation controls are effective at mitigating breached credential testing, brute force and account ... | Covered | SAST-RATE-001 | As web 23 |  |
| 8 | API2:2023 | P3 | The API does not allow an attacker to enumerate valid users of the system via the login, registration or ... | Gap (planned) |  | As web 19 | G6.3 |
| 9 | API2:2023 | P3 | Weak credentials are not accepted and that the password policy enforces sufficient length and complexity. | Partial | SAST-AUTH-002 | As web 27 |  |
| 10 | API2:2023 | P2 | The password reset and account recovery flow: token entropy, single use, short expiry, binding to the ... | Partial | SAST-CRYPTO-003, SAST-SESS-001, SAST-RESET-001 | As web 29 | G6.3 |
| 11 | API2:2023 | P2 | Multi-factor and step-up authentication cannot be bypassed by calling the post-authentication endpoint ... | Runtime only |  | MFA bypass |  |
| 12 | API2:2023 | P3 | An expired or revoked token is not accepted by the API, and that logout invalidates the session server-side ... | Partial | SAST-AUTH-001 | As web 102 |  |
| 13 | API2:2023 | P1 | Stateless session tokens use digital signatures, encryption and other countermeasures to protect against ... | Covered | SAST-AUTH-001, SAST-JWT-001/002/006 | Unverified/unsigned tokens, algorithm list, literal keys, kid/jku/x5u from the header (JWT-006) | G6.1/G6.9 (done 15 Nov) |
| 14 | API2:2023 | P1 | A JWT with the algorithm set to 'none', or with an empty signature, is rejected by the resource server. | Covered | SAST-AUTH-001 | alg none accepted |  |
| 15 | API2:2023 | P3 | The resource server does not accept a JWT signed with HS256 using the RS256 public key as the HMAC secret ... | Covered | SAST-JWT-001 | verify()/decode()/Parse without an algorithm list, or HMAC and RSA algorithms mixed |  |
| 16 | API2:2023 | P2 | HMAC-signed JWTs use a high-entropy secret that is not recoverable by offline dictionary or brute-force ... | Covered | SAST-JWT-002 | Literal signing keys and literal fallbacks (process.env.X || 'secret', os.getenv('X', 'secret'), @Value defaults); weak keys supplied at deploy time are runtime |  |
| 17 | API2:2023 | P2 | JWT header parameters (jku, jwk, kid, x5u) are not attacker-controllable, and that kid is not vulnerable to ... | Gap (planned) |  | kid/jku/x5u from the token header used in a file path, SQL or as the JWKS URL | G6.9 |
| 18 | API2:2023 | P2 | Registered JWT claims are validated - issuer (iss), audience (aud), expiry (exp) and not-before (nbf) - and ... | Partial | SAST-JWT-005 | verify_aud/verify_iss off, ValidateAudience/ValidateIssuer = false; calls that only omit audience are not flagged | G6.9 |
| 19 | API2:2023 | P1 | The SAML assertion signature is validated by the service provider. | Covered | SAST-SAML-001 | As web 95 | G6.8 (done 15 Nov) |
| 20 | API2:2023 | P1 | The SAML signing certificate is validated against a trusted issuer and is not expired, self-signed or ... | Covered | SAST-SAML-002, SAST-SAML-003 | As web 96 | G6.8 (done 15 Nov) |
| 21 | API2:2023 | P1 | The service provider is not vulnerable to XML Signature Wrapping (XSW), where a validly signed assertion is ... | Partial | SAST-SAML-004 | As web 97 | G6.8 (done 15 Nov)|
| 22 | API2:2023 | P3 | The SAML assertion validity window is appropriately short and that NotBefore / NotOnOrAfter conditions are ... | Covered | SAST-SAML-002 | As web 100 | G6.8 (done 15 Nov) |
| 23 | API2:2023 | P2 | OAuth 2.0 token and authorization endpoints enforce rate limiting. | Covered | SAST-RATE-001 | As web 23 |  |
| 24 | API2:2023 | P3 | Handle-based OAuth 2.0 access tokens are generated with sufficient entropy and are not predictable. | Partial | SAST-CRYPTO-003 | Token generation from weak random |  |
| 25 | API2:2023 | P3 | OAuth 2.0 refresh tokens are generated with sufficient entropy and are rotated on use. | Partial | SAST-CRYPTO-003 | As 24; rotation is runtime |  |
| 26 | API2:2023 | P3 | OAuth 2.0 access token lifetimes are appropriately short for the risk of the protected resource. | Partial | SAST-JWT-004 | As web 106 | G6.9 |
| 27 | API2:2023 | P1 | Redirect_uri is validated against an exact-match allowlist. Test for open redirect, path and subdomain ... | Covered | SAST-REDIR-001, SAST-OAUTH-002 | As web 105 | G6.1/G6.9 (done 15 Nov) |
| 28 | API2:2023 | P2 | PKCE is enforced for public clients, and that the authorization code is single-use, short-lived and bound to ... | Covered | SAST-OAUTH-001 | As web 108 |  |
| 29 | API2:2023 | P2 | The state (or nonce) parameter is present, unpredictable and validated, preventing CSRF against the ... | Covered | SAST-OAUTH-001 | As web 108 |  |
| 30 | API2:2023 | P2 | API keys are not used as the sole authentication for sensitive operations, are not transmitted in the URL, ... | Covered | SAST-WEB-002 | Keys/tokens in query strings |  |
| 31 | API3:2023 | P2 | Frameworks protect against mass parameter assignment attacks, or that the application has countermeasures ... | Partial | SAST-INTEG-004 | As web 43 | G6.1 |
| 32 | API3:2023 | P2 | API responses return only the properties the caller is authorized to read. Check for generic serialisation ... | Gap (planned) |  | Excessive data exposure: whole ORM entities/users (with password, hash, internal fields) serialised to responses; serializers with fields='__all__' | G6.6 |
| 33 | API3:2023 | P2 | Property-level write authorization: a user able to read a property must not automatically be able to modify ... | Gap (planned) |  | Property-level write: privileged fields assignable on update (mass assignment variant) | G6.1 |
| 34 | API3:2023 | P3 | JWTs and other tokens do not disclose sensitive information such as passwords, password hashes, internal IP ... | Covered | SAST-JWT-003 | As web 103 |  |
| 35 | API3:2023 | P3 | API URLs do not expose sensitive information such as API keys, session tokens, passwords or PII in the path ... | Covered | SAST-WEB-002 |  |  |
| 36 | API3:2023 | P3 | Debug fields, stack traces, internal hostnames, SQL statements and framework version banners are not returned ... | Covered | SAST-DESIGN-002 |  |  |
| 37 | API4:2023 | P2 | API services have anti-automation controls to protect against excessive calls, applied per user, per token ... | Partial | SAST-RATE-001 | Authentication routes without a limiter; other expensive routes are not checked | G6.1 |
| 38 | API4:2023 | P2 | Pagination enforces a server-side maximum page size, and that limit / offset / pageSize parameters cannot be ... | Gap (planned) |  | limit/pageSize/offset from the request into a query without a maximum (CWE-770) | G6.6 |
| 39 | API4:2023 | P3 | Expensive operations (search, report generation, bulk export, PDF rendering, image processing) are throttled ... | Runtime only |  | Throttling expensive operations |  |
| 40 | API4:2023 | P3 | File uploads enforce limits on size, count, dimensions and decompressed size (zip and image bombs). | Partial | SAST-DOS-001, SAST-DOS-003 | As web 90 | G6.6 |
| 41 | API4:2023 | P3 | Operations invoking billable third-party services (SMS, email, push notification, AI inference) are rate ... | Partial |  | LLM calls without max_tokens (plan 2.5 LLM-005); SMS/email rate limits are runtime | G6.6 |
| 42 | API4:2023 | P2 | GraphQL endpoints enforce query depth, complexity and node limits, disable or throttle batching and aliasing, ... | Gap (planned) |  | As web 94 | G6.5 |
| 43 | API5:2023 | P2 | The principle of least privilege exists - users should only be able to access functions, data files, URLs, ... | Gap (planned) |  | Least privilege per route (plan 2.3) | G6.1 |
| 44 | API5:2023 | P1 | A standard user cannot invoke administrative functions by guessing or replaying admin endpoint paths, ... | Partial | SAST-ACL-004 | As web 38 | G6.1 |
| 45 | API5:2023 | P2 | Enabled RESTful HTTP methods are a valid choice for the user or action, such as preventing normal users using ... | Covered | SAST-ACL-002 | As web 40 |  |
| 46 | API5:2023 | P2 | Access to administration and management functions is limited to authorized administrators. | Partial | SAST-ACL-004 | As web 38 | G6.1 |
| 47 | API5:2023 | P3 | Method-override mechanisms (X-HTTP-Method-Override header, _method parameter) cannot be used to reach a ... | Gap (planned) |  | Method-override middleware enabled (method-override, UseHttpMethodOverride, _method) | G6.2 |
| 48 | API5:2023 | P2 | Authorization decisions cannot be bypassed through path normalisation - URL encoding, double encoding, mixed ... | Gap (planned) |  | Authorization decided on the raw path string (req.url.startsWith('/admin'), antMatchers vs mvcMatchers) | G6.1 |
| 49 | API5:2023 | P3 | RESTful web services that utilize cookies are protected from Cross-Site Request Forgery via at least one of: ... | Partial | SAST-AUTHZ-001 | As web 42 | G6.1 |
| 50 | API6:2023 | P2 | Identify business flows whose automated abuse causes harm (purchase, booking, ticket release, referral, ... | Runtime only |  | Business-flow abuse |  |
| 51 | API6:2023 | P3 | High-value flows apply anti-automation beyond simple rate limiting - device fingerprinting, CAPTCHA, ... | Runtime only |  | Anti-automation |  |
| 52 | API6:2023 | P2 | Stateful operations are not exploitable via race conditions or TOCTOU - concurrent redemption of a single-use ... | Partial | SAST-RACE-001 | As web 82 | G6.7 |
| 53 | API6:2023 | P2 | Multi-step workflows enforce server-side state, so steps cannot be skipped, replayed or executed out of order ... | Runtime only |  | Workflow state |  |
| 54 | API7:2023 | P1 | The application protects against SSRF attacks by validating or sanitizing untrusted data and HTTP file ... | Covered | SAST-SSRF-001 |  |  |
| 55 | API7:2023 | P2 | Blind SSRF is not reachable through headers, webhook targets, callback URLs, document or image import ... | Covered | SAST-SSRF-001 | Webhook and callback URLs from the request reach the same sinks |  |
| 56 | API7:2023 | P1 | Cloud instance metadata services (169.254.169.254, metadata.google.internal) are unreachable from ... | Partial | SAST-SSRF-001 | Findings do not mention metadata services; IMDSv1 settings in IaC are plan 2.8 | G6.4 |
| 57 | API7:2023 | P3 | SSRF filters cannot be bypassed via HTTP redirects, DNS rebinding, alternate IP encodings, IPv6 literals or ... | Gap (planned) |  | SSRF allow-lists checked with string operations before parsing; redirects followed for user URLs | G6.4 |
| 58 | API8:2023 | P2 | Secured TLS is used for all client connectivity, and does not fall back to insecure or unencrypted protocols. | Runtime only | SAST-NET-001 | As web 6 |  |
| 59 | API8:2023 | P2 | TLS is enforced - plaintext HTTP requests to the API are refused or redirected, and HSTS is applied where ... | Runtime only |  | As web 7 |  |
| 60 | API8:2023 | P3 | Using online or up to date TLS testing tools that only strong algorithms, ciphers and protocols are enabled, ... | Runtime only | SAST-CRYPTO-006 | As web 75 |  |
| 61 | API8:2023 | P3 | Old versions of SSL and TLS protocols, algorithms, ciphers and configuration are disabled, such as SSLv2, ... | Runtime only | SAST-CRYPTO-006 | As web 75 |  |
| 62 | API8:2023 | P3 | Connections to and from the server use trusted TLS certificates, with correct hostnames, adequate key sizes ... | Runtime only | SAST-CRYPTO-004/015 | As web 77 |  |
| 63 | API8:2023 | P2 | The CORS policy: no wildcard origin combined with credentials, no unvalidated reflection of the Origin ... | Partial | SAST-CONF-003 | As web 9 | G6.2 |
| 64 | API8:2023 | P4 | Appropriate security headers are returned (HSTS, X-Content-Type-Options, and Cache-Control / Pragma on ... | Partial | SAST-HDR-002 | As web 11 | G6.2 |
| 65 | API8:2023 | P4 | Unnecessary HTTP methods are disabled at the API and at the gateway (TRACE, and OPTIONS where it discloses ... | Partial | SAST-HDR-003 | As web 8 | G6.2 |
| 66 | API8:2023 | P3 | Error handling is consistent and does not return stack traces, framework banners, database errors or internal ... | Covered | SAST-DESIGN-002 |  |  |
| 67 | API8:2023 | P1 | Default credentials, sample accounts and default configurations have been removed from the API, its gateway, ... | Partial | SAST-SECRET-001 | As web 14 | G6.3 |
| 68 | API8:2023 | P1 | Management, diagnostic and monitoring endpoints (actuator, health, metrics, env, heapdump, debug consoles, ... | Partial | SAST-INFO-001, SAST-CONF-001 | As web 13 | G6.2 |
| 69 | API8:2023 | P2 | The API and its fronting proxies, load balancers and gateways are not vulnerable to HTTP request smuggling or ... | Runtime only |  | Request smuggling (proxies) |  |
| 70 | API8:2023 | P2 | REST services explicitly check the incoming Content-Type to be the expected one, such as application/json, ... | Partial | SAST-XXE-001 | JSON APIs that also accept XML (Jackson XML, xml body parsers) are not flagged | G6.4 |
| 71 | API9:2023 | P4 | Old or previous API versions are decommissioned and not accessible, unless explicitly required for backward ... | Partial | `opensast routes` | As web 93 | G6.1 |
| 72 | API9:2023 | P2 | Non-production environments (dev, test, UAT, staging) are not reachable from the internet and do not contain ... | Runtime only |  | Non-production exposure |  |
| 73 | API9:2023 | P3 | API documentation and schema discovery are not publicly exposed where unintended - Swagger / OpenAPI ... | Gap (planned) |  | Swagger/OpenAPI UI and specs served unconditionally (UseSwagger outside IsDevelopment, springdoc enabled, FastAPI docs_url) | G6.2 |
| 74 | API9:2023 | P2 | Enumerate undocumented and shadow endpoints via directory and parameter fuzzing, client-side JavaScript, ... | Covered | `opensast routes --openapi` | The inventory lists every endpoint (JSON/CSV); --openapi lists routes the spec does not document and operations no route serves | G6.1/G6.9 (done 15 Nov) |
| 75 | API9:2023 | P4 | A current inventory of API hosts, versions, environments and third-party integrations exists, including which ... | Partial | `opensast routes --openapi` | Route inventory diffed against the spec; hosts, environments and an SBOM (plan 2.6) are not covered | G6.1/G6.9 (done 15 Nov) |
| 76 | API10:2023 | P2 | Data received from third-party or upstream APIs is validated and sanitized before being processed, stored or ... | Gap (planned) |  | Upstream API responses as an untrusted source (like LLM output): `threat = "upstream"` | G6.4 |
| 77 | API10:2023 | P3 | Outbound integration calls use TLS with full certificate and hostname validation, and that validation is not ... | Covered | SAST-CRYPTO-004/015 |  |  |
| 78 | API10:2023 | P3 | Redirects returned by integrated services are not blindly followed, particularly where the redirect target ... | Gap (planned) |  | As 57 | G6.4 |
| 79 | API10:2023 | P2 | Inbound webhooks and callbacks are authenticated - signature verification, source allowlisting, timestamp and ... | Gap (planned) |  | Webhook routes that never verify a signature (constructEvent, HMAC compare) | G6.4 |
| 80 | SUPP-1 | P1 | The application is not vulnerable to SQL injection in any parameter, header or JSON field, including blind, ... | Covered | SAST-SQLI-001 |  |  |
| 81 | SUPP-1 | P1 | The application is not vulnerable to NoSQL injection - operator injection ($ne, $gt, $where, $regex) via the ... | Covered | SAST-NOSQL-001 |  |  |
| 82 | SUPP-1 | P1 | The application does not pass user input to operating system commands, and is not vulnerable to OS command ... | Covered | SAST-CMDI-001 |  |  |
| 83 | SUPP-1 | P1 | User input reaching a template engine cannot be evaluated as template syntax (server-side template injection). | Covered | SAST-SSTI-001 |  |  |
| 84 | SUPP-1 | P3 | The application is not vulnerable to LDAP injection where directory queries are constructed from user input. | Covered | SAST-LDAP-001 |  |  |
| 85 | SUPP-1 | P1 | The API does not deserialize untrusted data into arbitrary types - covering Java, .NET, PHP, Python pickle, ... | Covered | SAST-DESER-001/002 |  |  |
| 86 | SUPP-1 | P1 | The application correctly restricts XML parsers to only use the most restrictive configuration possible, and ... | Covered | SAST-XXE-001 |  |  |
| 87 | SUPP-1 | P1 | The XML parser limits entity expansion, preventing XML entity expansion (billion laughs) denial of service. | Covered | SAST-XXE-002 |  |  |
| 88 | SUPP-1 | P1 | The application protects against XPath injection or XML injection attacks. | Covered | SAST-XPATH-001, SAST-XMLI-001 | As web 58 |  |
| 89 | SUPP-1 | P5 | XSD schema validation takes place to ensure a properly formed XML document, followed by validation of each ... | Runtime only |  | XSD validation |  |
| 90 | SUPP-1 | P3 | Input data returned in a JSON response from the API is properly encoded and not able to change the logical ... | Gap (planned) |  | JSON built by string concatenation from request data (CWE-116/138) | G6.4 |
| 91 | SUPP-1 | P3 | User-controlled data returned by the API is encoded such that it cannot execute as script when rendered by a ... | Covered | SAST-XSS-001 | JSON responses are recognised and not reported |  |
| 92 | SUPP-1 | P1 | File path parameters cannot be manipulated to read or write files outside the intended directory (path ... | Covered | SAST-PATH-001 |  |  |
| 93 | SUPP-1 | P1 | File uploads validate type by content rather than extension, store files outside the web root, rename them, ... | Covered | SAST-DESIGN-001 |  |  |
| 94 | SUPP-1 | P2 | GraphQL endpoints disable introspection in production where appropriate, validate all resolver arguments, and ... | Partial |  | Injection in resolvers once resolver arguments are sources (plan 2.9) | G6.5 |
| 95 | SUPP-2 | P5 | Advisory only - verification is not possible in an external API penetration test. Recommend that the client ... | Partial | SAST-LOG-003 | Swallowed exceptions; security-event logging coverage is plan 2.7 |  |
