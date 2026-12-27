"""Route inventory and the access-control checks built on it.

``build(sources, config)`` lists every HTTP route it can find (method, path, handler, the guards that
apply), across Flask, FastAPI, Django/DRF, Express, NestJS, Next.js, Spring, JAX-RS, servlets,
ASP.NET Core, Laravel, Symfony, Slim, Rails and the common Go routers. ``check(inv, lines)`` reports:

* SAST-ACL-001  a state-changing or sensitive route with no authentication, in an app that
                authenticates other routes (so the check was forgotten, not absent by design);
* SAST-ACL-002  the same path is guarded for one HTTP method and not for another;
* SAST-ACL-003  an authenticated route that loads a record by an id from the URL with no owner,
                tenant or permission constraint (IDOR / BOLA);
* SAST-ACL-004  an admin route that only checks that someone is logged in, not their role;
* SAST-RATE-001 login, reset, OTP and token routes in a project with no rate limiter or lockout.

The route inventory is also what ``opensast routes`` prints, and can be diffed against an OpenAPI
file to find undocumented endpoints.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from ..models import Confidence, Finding, Severity
from .. import rules
from ..secrets.detectors import NON_PRODUCTION_PATH

# routes of examples, benchmarks and tests are listed, but nobody deploys them
_SAMPLE_ROUTES = re.compile(NON_PRODUCTION_PATH.pattern + r"|(?:^|/)integration/", re.I)
from .model import (ADMIN_PATH, AUTH_PATH, BODY_AUTH, BODY_LOOKUP, BODY_OWNER, BODY_ROLE, PUBLIC_PATH, SENSITIVE_PATH,
                    ID_PARAM, MUTATES, Inventory, Route, id_params)
from . import extract_clike, extract_js, extract_py

__all__ = ["Inventory", "Route", "build", "check", "ROUTE_EXTS"]

ROUTE_EXTS = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt", ".cs", ".php", ".rb", ".go")
CONFIG_NAMES = re.compile(r"security\.ya?ml$|packages/security\.ya?ml$", re.I)
_ROUTE_HINT = re.compile(r"route|Route|\.Group\(|\.Mount\(|Mapping|@Path|Servlet|\.get\(|\.post\(|\.put\(|\.delete\(|\.patch\(|urlpatterns|"
                         r"Controller|\.Map(?:Get|Post|Put|Delete|Patch|Group|Methods)|HandleFunc|\.GET\(|\.POST\(|"
                         r"before_action|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)|export\s+default|"
                         r"anyRequest|requestMatchers|antMatchers|pathMatchers|SecurityFilterChain|HttpSecurity|FallbackPolicy|MIDDLEWARE|DEFAULT_PERMISSION_CLASSES|APIRouter|Blueprint|ViewSet|\bDepends\(|"
                         r"APIView|add_resource|add_url_rule|\.use\(|matcher|rateLimit|RateLimit|throttle|limiter|Limiter|"
                         r"\(\s*(?:self\s*,\s*)?request\b|\breq\s*,\s*res\b|gin\.Context|echo\.Context|fiber\.Ctx|"
                         r"http\.ResponseWriter|RouteCollector|function\s+\w+\s*\(\s*(?:Request\s+)?\$request|Lockout|lockout|access_control")
ROLE_GUARD = re.compile(r"admin|\brole|Roles\s*=|hasRole|hasAnyRole|hasAuthority|staff|superuser|perm|Policy\s*=|can:|"
                        r"IsGranted|RolesAllowed|Secured|RequiresRoles|IsAdminUser|DjangoModelPermissions|owner", re.I)


def wanted(rel: str, text: str) -> bool:
    """Is this file worth keeping for the route inventory?"""
    low = rel.lower()
    if low.endswith(ROUTE_EXTS):
        return bool(_ROUTE_HINT.search(text))
    return bool(CONFIG_NAMES.search(low)) and "access_control" in text


MANIFEST = re.compile(r"(?:^|/)(?:requirements[^/]*\.txt|pyproject\.toml|setup\.py|manage\.py|Pipfile|package\.json|"
                      r"pom\.xml|build\.gradle(?:\.kts)?|[^/]+\.csproj|composer\.json|Gemfile|go\.mod|Dockerfile|"
                      r"Cargo\.toml)$", re.I)


def app_roots(paths) -> List[str]:
    """Folders that hold an application manifest: each is one app for the "other routes of this app" rule."""
    return sorted({p.rsplit("/", 1)[0] if "/" in p else "" for p in paths if MANIFEST.search(p)}, key=len, reverse=True)


def _app_of(rel: str, roots: List[str]) -> str:
    for root in roots:
        if not root or rel.startswith(root + "/"):
            return root
    return ""


def build(sources: Dict[str, str], config: Optional[Dict[str, str]] = None, roots: Optional[List[str]] = None) -> Inventory:
    inv = Inventory()
    extract_py.extract(sources, inv)
    extract_js.extract(sources, inv)
    extract_clike.extract(sources, config or {}, inv)
    _apply_globals(inv)
    roots = roots or []
    for r in inv.routes + inv.unjudged:
        r.app = _app_of(r.file, roots)
    inv.routes.sort(key=lambda r: (r.file, r.line, r.method))
    return inv


_GLOBAL_SCOPE = {"django": ("django", "drf"), "drf": ("drf",), "nestjs": ("nestjs",), "nextjs": ("nextjs",)}


def _apply_globals(inv: Inventory):
    for r in inv.routes + inv.unjudged:
        if r.guards:
            continue
        for lang, pat, why in inv.path_guards:
            if lang == r.language and pat.search(r.path):
                r.guards.append(why)
                break
        if r.guards:
            continue
        pub = next((why for pat, why in inv.global_public.get(r.language, []) if pat.search(r.path)), "")
        if pub and not r.public:
            r.public = pub
            continue
        for key, why in inv.global_guards.items():
            fws = _GLOBAL_SCOPE.get(key)
            applies = (r.framework in fws) if fws else key == r.language
            if key == "nextjs" and applies:
                applies = extract_js.next_middleware_covers(inv, r.path)
            if applies and not r.public:
                r.guards.append("global: " + why)
                break


# /{path:path}, /*, /{**slug}: the fallback for unknown addresses
_CATCH_ALL = re.compile(r"^/?(?:\{\w*:path\}|\{\*+\w*\}|<path:\w+>|\*\w*|:\w+\*|\{path\})$")


def _norm(path: str) -> str:
    p = re.sub(r":\w+|\{[^}]*\}|<[^>]*>|\[[^\]]*\]|\(\?P<\w+>[^)]*\)", "{}", path.rstrip("/") or "/")
    return p.lower()


def _describe(r: Route) -> str:
    h = f", {r.handler}" if r.handler and r.handler not in ("<inline>", "<closure>", "<func>") else ""
    return f"{r.method} {r.path} ({r.framework}{h})"


def _body_auth(r: Route) -> bool:
    v = getattr(r, "_body_auth", None)
    if v is None:
        v = r._body_auth = bool(r.body and BODY_AUTH.search(r.body))   # type: ignore[attr-defined]
    return v


_CALL = re.compile(r"([\w$.\]\)?]*)\b(\w+)\s*\(")
_REPLY = {"json", "send", "status", "end", "sendStatus", "jsonify", "Response", "NextResponse", "JSONResponse", "set", "header",
          "setHeader", "type", "text", "html", "catch", "if", "Json", "Ok", "JSON", "String", "response", "setStatus", "function"}


def _only_replies(r: Route) -> bool:
    """``res.json({ ok: true })``: the handler calls nothing but the reply and reads nothing of the request."""
    body = re.sub(r"\bcatch\s*(?:\([^)]*\))?\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "", r.body or "")
    if not body or len(body) > 1200 or re.search(r"\b(?:req|request|ctx|_req)\s*[.\[]|\bawait\b|\byield\b|(?<![=!<>])=(?![=>])|\$_|\+\+", body):
        return False
    calls = [m.group(2) for m in _CALL.finditer(body)]
    return bool(calls) and all(c in _REPLY for c in calls)


def _authenticated(r: Route) -> bool:
    return r.guarded or _body_auth(r)


def _evidence(inv: Inventory) -> Dict[str, str]:
    """(app, language) -> an example of authentication in that app, so a route without it stands out."""
    out: Dict[tuple, str] = {}
    body_auth: Dict[tuple, List[Route]] = {}
    total: Dict[tuple, int] = {}
    for r in inv.routes:
        key = (r.app, r.language)
        total[key] = total.get(key, 0) + 1
        if r.guarded and key not in out:
            g = r.guards[0]
            out[key] = (f"{r.method} {r.path} uses {g}" if not g.startswith("global: ")
                        else g[len("global: "):])
        elif _body_auth(r):
            body_auth.setdefault(key, []).append(r)
    for lang, rs in body_auth.items():
        if lang not in out and len(rs) >= 2 and len(rs) * 10 >= total[lang]:
            out[lang] = f"{rs[0].method} {rs[0].path} checks the caller in its handler"
    return out


def _uses_param(body: str, params: List[str]) -> Optional[str]:
    for m in BODY_LOOKUP.finditer(body):
        window = body[m.end():m.end() + 160]
        window = window.split("\n")[0] if "\n" in window[:100] else window
        for p in params:
            if re.search(r"(?<![\w$])\$?" + re.escape(p) + r"\b", window):
                return m.group(0).rstrip("( ")
    return None


# An id the client sends in the body or the query string, by language (the name is the last group).
_REQ_ID = re.compile(
    r"\b(?:req|request|ctx\.request)\.(?:body|query)(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])|"              # Express, Koa
    r"\brequest\.(?:form|args|values|json|data|GET|POST|query_params)(?:\.get\(\s*|\[\s*)['\"](\w+)['\"]|"  # Flask, Django, DRF
    r"\bparams\[:\w+\]\[:(\w+)\]|"                                                                     # Rails, nested
    r"\bparams\[:(\w+)\]|"                                                                             # Rails
    r"\$_(?:GET|POST|REQUEST)\[\s*['\"](\w+)['\"]|\$request->(?:input|get|query|post)\(\s*['\"](\w+)['\"]|"  # PHP
    r"\bgetParameter\(\s*\"(\w+)\"")                                                                   # servlets
# Records that belong to someone: the id's name or the model it is looked up in.
_OWNED = re.compile(r"user|account|owner|customer|member|profile|order|basket|cart|address|card|wallet|message|"
                    r"invoice|payment|document|note|memo|employee|patient|student", re.I)
# The handler ties the record to the caller: a comparison with the caller, or an authorisation call.
_OWNER_TEST = re.compile(r"==|!=|\bis\b|\bequals\(|authori[sz]e|\bcan\(|[pP]olicy|has_?perm|permission|"
                         r"check_object_permissions|Gate::|isGranted|403|Forbid", re.I)


def _request_id_lookup(body: str, path_ids: List[str]) -> Optional[tuple]:
    """(lookup call, request expression) when a lookup's arguments hold an id the client sent in the
    body or query string, and the handler does not tie that record to the caller."""
    hit = None
    for m in _REQ_ID.finditer(body):
        name = next(g for g in m.groups() if g)
        if not ID_PARAM.search(name) or name in path_ids:
            continue
        before = body[max(0, m.start() - 240):m.start()]
        calls = list(BODY_LOOKUP.finditer(before))
        if not calls:
            continue
        call = calls[-1]
        receiver = before[max(0, call.start() - 40):call.start()].split("\n")[-1]
        if not (_OWNED.search(name) or _OWNED.search(receiver)):
            continue                                       # a shared record (a product, a page): not the caller's
        between = before[call.end():]
        if between.count("(") + between.count("{") + between.count("[") + 1 <= \
                between.count(")") + between.count("}") + between.count("]"):
            continue                                       # the expression is not inside the call's arguments
        hit = (call.group(0).rstrip("( "), m.group(0))
        break
    if not hit:
        return None
    rest = _REQ_ID.sub("_", body)
    for line in rest.split("\n"):
        if BODY_OWNER.search(line) and (_OWNER_TEST.search(line) or BODY_LOOKUP.search(line)):
            return None
        if re.search(r"authori[sz]e\(|\bcan\(|check_object_permissions|Gate::|denyAccessUnlessGranted", line):
            return None
    return hit


def _snippet(lines: Dict[str, List[str]], r: Route) -> str:
    ls = lines.get(r.file) or []
    return ls[r.line - 1].strip() if 0 < r.line <= len(ls) else f"{r.method} {r.path}"


# CSRF (SAST-CSRF-002, coverage tier): frameworks that protect state-changing requests by default,
# what turns that off, what adds it where it is not built in, and what makes auth cookie-based.
CSRF_BY_DEFAULT = {"django", "rails", "laravel", "nextjs", "minimal-api"}
CSRF_OFF = re.compile(r"csrf\(\)\s*\.\s*disable\(\)|csrf\s*\(\s*\w+\s*->\s*\w+\.disable\(\)\)|"
                      r"AbstractHttpConfigurer::disable|@csrf_exempt|skip_forgery_protection|"
                      r"skip_before_action\s+:verify_authenticity_token|WTF_CSRF_ENABLED\s*=\s*False|"
                      r"IgnoreAntiforgeryToken", re.I)
CSRF_ON = re.compile(r"csurf|csrf-csrf|lusca|tiny-csrf|@fastify/csrf|koa-csrf|CSRFProtect|flask_wtf|FlaskForm|"
                     r"seasurf|gorilla/csrf|nosurf|justinas/nosurf|ValidateAntiForgeryToken|AutoValidateAntiforgery|"
                     r"EnableWebSecurity|SecurityFilterChain|WebSecurityConfigurerAdapter|csrf_?token|xsrf|"
                     r"sameSite\s*[:=]\s*['\"]?strict|SameSiteMode\.Strict|samesite\s*=\s*['\"]strict", re.I)
COOKIE_SESSION = re.compile(r"express-session|cookie-session|passport\.session|\bsession\s*\[|flask_login|"
                            r"login_user\(|HttpSession|getSession\(|formLogin|AddCookie\(|CookieAuthenticationDefaults|"
                            r"gorilla/sessions|scs\.|sessions\.NewCookieStore|req\.session\b|request\.session\b", re.I)
STATELESS = re.compile(r"SessionCreationPolicy\.STATELESS")
COMMENT_LINE = re.compile(r"^\s*(?://|#|/?\*|<!--)")
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def _csrf_context(inv: Inventory, lines: Dict[str, List[str]]) -> Dict[str, tuple]:
    """app -> (cookie sessions seen and the app is not stateless, a CSRF defence seen, where CSRF
    protection is switched off), from source files only. Comments do not count: NodeGoat ships its
    ``app.use(csrf())`` inside ``/* ... */``."""
    out: Dict[str, list] = {}
    apps = sorted({r.app for r in inv.routes}, key=len, reverse=True)
    for path, ls in lines.items():
        if not path.lower().endswith(ROUTE_EXTS):
            continue                                 # a dependency in package.json is not a defence (DVNA)
        app = next((a for a in apps if not a or path.startswith(a + "/")), None)
        if app is None:
            continue
        text = BLOCK_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), "\n".join(ls))
        text = "\n".join("" if COMMENT_LINE.match(x) else x for x in text.split("\n"))
        st = out.setdefault(app, [False, False, "", False])
        st[0] = st[0] or bool(COOKIE_SESSION.search(text))
        st[3] = st[3] or bool(STATELESS.search(text))
        st[1] = st[1] or bool(CSRF_ON.search(text))
        m = CSRF_OFF.search(text)
        if m and not st[2]:
            st[2] = f"{path}:{text.count(chr(10), 0, m.start()) + 1}"
    return {k: (v[0] and not v[3], v[1], v[2]) for k, v in out.items()}


def check(inv: Inventory, lines: Dict[str, List[str]]) -> List[Finding]:
    out: List[Finding] = []
    evidence = _evidence(inv)
    csrf = _csrf_context(inv, lines) if any(r.state_changing() for r in inv.routes) else {}
    guarded_paths: Dict[tuple, Route] = {}
    for r in inv.routes:
        if r.guarded and not any(g.startswith("global: ") for g in r.guards):
            guarded_paths.setdefault((r.app, r.language, _norm(r.path)), r)
        elif not r.guarded and _body_auth(r):
            guarded_paths.setdefault((r.app, r.language, _norm(r.path)), r)

    def add(rule_id, r: Route, msg, conf, sev=None):
        rule = rules.get(rule_id)
        f = Finding(rule, r.file, r.line, 1, msg, _snippet(lines, r), sev or rule.severity, conf)
        f.extra = {"route": f"{r.method} {r.path}", "framework": r.framework}
        out.append(f)

    login_dirs = {(r.file, r.path.rstrip("/").rsplit("/", 1)[0]) for r in inv.routes
              if re.search(r"/(?:log-?in|sign-?in)/?$", r.path, re.I)}
    for r in inv.routes:
        if r.method in ("OPTIONS", "HEAD") or _SAMPLE_ROUTES.search(r.file):
            continue
        name = r.handler.split(".")[-1].split("#")[-1]
        name = name.split("@")[0] if name.endswith("@__invoke") else name.split("@")[-1]     # LogoutController@__invoke
        public_path = bool(PUBLIC_PATH.search(r.path) or PUBLIC_PATH.search(name) or
                           re.search(r"(?i)challenge|one-?time|magic-?link|passkey-?login", r.path + " " + name) or
                           # POST /users beside /users/login creates the caller's own account
                           r.method == "POST" and (r.file, r.path.rstrip("/")) in login_dirs)
        admin = bool(ADMIN_PATH.search(r.path) or ADMIN_PATH.search(r.var or "") or
                     re.search(r"(?i)admin", r.handler.split("#")[0].split("@")[0].split(".")[0]))
        authn = _authenticated(r)

        # --- SAST-ACL-001 / 002: no authentication at all ----------------------------------------
        twin = guarded_paths.get((r.app, r.language, _norm(r.path)))
        if twin is not None and _norm(r.path) == "/" and twin.file != r.file:
            twin = None                                      # "/" of two routers whose prefixes are unknown
        if not authn and not r.public and twin is not None and twin.method != r.method and r.state_changing() \
                and r.body is not None and not public_path:
            how = f"requires {twin.guards[0]}" if twin.guards else "checks the caller in its handler"
            add("SAST-ACL-002", r,
                f"{_describe(r)} has no authentication check, but {twin.method} {twin.path} on the same path {how}.",
                Confidence.MEDIUM)
        elif not authn and not r.public and (r.app, r.language) in evidence and not public_path:
            changes = r.state_changing() and not _only_replies(r) and not (_CATCH_ALL.match(r.path) and r.body and not MUTATES.search(r.body))
            sensitive = changes or admin or bool(SENSITIVE_PATH.search(r.path))
            if sensitive and (r.body is not None or admin):
                if True:
                    conf = Confidence.MEDIUM if (changes and r.body is not None) or admin else Confidence.LOW
                    sev = Severity.HIGH if changes or admin else Severity.MEDIUM
                    what = "changes data" if changes else ("is an admin route" if admin else "returns account data")
                    add("SAST-ACL-001", r,
                        f"{_describe(r)} {what} but checks no authentication, while other routes in this app do "
                        f"({evidence[(r.app, r.language)]}).", conf, sev)

        # --- SAST-ACL-003: record loaded by an id from the URL, not tied to the caller ----------------
        params = id_params(r.path)
        if not params and r.framework == "rails" and ":id" in r.path:
            params = ["id"]
        idor = False
        if authn and params and r.body and not admin and not r.scoped:
            role_guard = any(ROLE_GUARD.search(g) for g in r.guards)
            call = _uses_param(r.body, params + [f"params[:{p}]" for p in params])
            # the URL's own id (const { userId } = req.params) is not an owner check
            rest = r.body
            for p in params:
                rest = re.sub(r"(?<![.\w$])\$?" + re.escape(p) + r"\b|(?:req|request|ctx)\.params\.\w+|params\[:\w+\]", "_", rest)
            if call and not role_guard and not BODY_OWNER.search(rest):
                add("SAST-ACL-003", r,
                    f"{_describe(r)} loads a record with {call}() using '{params[0]}' from the URL, without checking "
                    f"that it belongs to the caller (no owner, tenant or permission check in the handler).",
                    Confidence.LOW)
                idor = True                                # reported once per route
        # ... or by an id the client sends in the body or query string (forged references)
        if authn and r.body and not admin and not idor and not any(ROLE_GUARD.search(g) for g in r.guards):
            hit = _request_id_lookup(r.body, params)
            if hit:
                add("SAST-ACL-003", r,
                    f"{_describe(r)} loads a record with {hit[0]}() using {hit[1]} from the request, without checking "
                    f"that it belongs to the caller (no owner, tenant or permission check in the handler).",
                    Confidence.LOW)

        # --- SAST-ACL-004: admin route that checks only that someone is logged in -------------------
        if admin and authn and not r.public and not re.search(r"(?i)^(?:change|update)_?(?:my_?|own_?)?(?:password|pwd|profile)$", name):
            role_guard = any(ROLE_GUARD.search(g) for g in r.guards)
            if not role_guard and not (r.body and BODY_ROLE.search(r.body)):
                how = r.guards[0] if r.guards else "a login check in the handler"
                add("SAST-ACL-004", r,
                    f"{_describe(r)} is an admin route, but it only checks that the caller is logged in ({how}), not "
                    f"their role or permission.", Confidence.LOW)

        # --- SAST-RATE-001: credential endpoints without a rate limit ---------------------------------
        name = r.handler.split(".")[-1].split("#")[-1].split("@")[-1]
        signup = re.search(r"(?i)regist|sign-?up|sign_up|join|invite", r.path + " " + name)
        if not inv.limiter and not r.limited and not signup and r.method in ("POST", "PUT", "ANY") and (AUTH_PATH.search(r.path) or
                                                                     re.search(r"(?i)^(?:log_?in|sign_?in|authenticate|"
                                                                               r"reset_?password|forgot_?password|verify_?otp|"
                                                                               r"token)$", name)):
            if authn and (re.search(r"(?i)password", r.path + " " + name) or
                          not re.search(r"(?i)log-?in|sign-?in|authenticate|otp|mfa|2fa|two-?factor|verify", r.path + " " + name)):
                takes_secret = False                          # an administrator's action, or a user already logged in
            elif r.method == "ANY" and r.body and re.search(r"(?i)redirect", r.body) and \
                    not re.search(r"(?i)passw|\bpwd|\botp\b|\bpin\b|credential", r.body):
                takes_secret = False                          # sends the browser to the identity provider
            else:
                takes_secret = r.method != "ANY" or r.mutates or bool(AUTH_PATH.search(r.path))
            if takes_secret:
                add("SAST-RATE-001", r,
                    f"{_describe(r)} accepts credentials or one-time codes, and the project has no rate limiter or "
                    f"account lockout, so it can be brute-forced.", Confidence.MEDIUM)

        # --- SAST-CSRF-002: state-changing route, cookie sessions, no CSRF defence (coverage tier) --
        cookies, defended, off = csrf.get(r.app, (False, False, ""))
        if r.state_changing() and r.method != "GET" and cookies and r.framework not in ("fastapi", "nestjs") and \
                not public_path and not NON_PRODUCTION_PATH.search(r.file) and (off or (r.framework not in CSRF_BY_DEFAULT and not defended)):
            why = (f"CSRF protection is switched off ({off})" if off else
                   f"{r.framework} has no CSRF protection by default and none is added in this app")
            add("SAST-CSRF-002", r,
                f"{_describe(r)} changes state for a cookie-authenticated session, and {why}: another site can "
                f"submit it in the user's name.", Confidence.LOW)
    _tenant_isolation(inv, lines, add)
    return out


# --- SAST-ACL-005: tenant isolation (G6.1) -------------------------------------------------------
# A query on a model that the app's other routes filter by tenant, made here with no tenant filter.
_TENANT = re.compile(r"tenant\w*|Tenant\w*|\borg(?:anization|anisation)?_?[iI]d\b|organi[sz]ationId|"
                     r"\bworkspace_?[iI]d\b|workspaceId|\bcompany_?[iI]d\b|companyId")
_TENANT_GLOBAL = re.compile(r"acts_as_tenant|ActsAsTenant|set_current_tenant|BelongsToTenant|TenantScope|"
                            r"django_tenants|django-tenants|TenantMixin|TenantManager|HasQueryFilter\s*\([^)]*Tenant|"
                            r"@TenantId|@Filter\s*\(\s*name\s*=\s*\"tenant|stancl/tenancy|spatie/laravel-multitenancy|"
                            r"row_level_security|ROW LEVEL SECURITY|SET\s+app\.current_tenant", re.I)
_MODEL_CALLS = (
    re.compile(r"\b([A-Z]\w*)\.objects\.(?:all|filter|get|exclude|values|first)\s*\("),          # Django
    re.compile(r"\b([A-Z]\w*)\.query\.(?:all|filter|filter_by|get|first|order_by)\b"),           # Flask-SQLAlchemy
    re.compile(r"\bsession\.query\(\s*([A-Z]\w*)|\bselect\(\s*([A-Z]\w*)\s*\)"),                 # SQLAlchemy
    re.compile(r"\b([A-Z]\w*)\.(?:findAll|findOne|find|findByPk|findById|findMany|count|findAndCountAll)\s*\("),
    re.compile(r"\bprisma\.(\w+)\.(?:findMany|findFirst|findUnique|count)\s*\("),                 # Prisma
    re.compile(r"\b([A-Z]\w*)\.(?:all|where|find_by|find|first)\b(?!\s*=)"),                     # Rails
    re.compile(r"\b([A-Z]\w*)::(?:all|where|find|findOrFail|query|first|get)\s*\("),              # Laravel
    re.compile(r"\b_?(?:db|context|ctx|dbContext)\.(\w+)\.(?:Where|First\w*|Single\w*|Find\w*|ToList\w*)\s*\("),
    re.compile(r"\b(\w+?)Repository\.(?:findAll|findById|findBy\w+)\s*\("),                       # Spring Data
)


def _statement(body: str, start: int) -> str:
    """The call at ``start`` with its arguments and any chained calls on the lines after it."""
    depth, i, n = 0, start, min(len(body), start + 600)
    while i < n:
        c = body[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c in ";\n" and depth <= 0:
            nxt = body[i + 1:i + 120].lstrip()
            if c == "\n" and nxt.startswith("."):
                i += 1
                continue
            break
        i += 1
    return body[start:i]


def _model_queries(body: str):
    for pat in _MODEL_CALLS:
        for m in pat.finditer(body):
            model = next((g for g in m.groups() if g), "")
            if model and model.lower() not in ("json", "math", "object", "array", "promise", "date", "string", "number"):
                yield model.lower(), m.start(), _statement(body, m.start())


def _tenant_isolation(inv: Inventory, lines: Dict[str, List[str]], add) -> None:
    if any(_TENANT_GLOBAL.search("\n".join(ls)) for ls in lines.values()):
        return                                      # the ORM or the database scopes every query by tenant
    scoped: Dict[tuple, set] = {}                   # (app, model) -> routes that filter it by tenant
    queries = []
    for r in inv.routes:
        if not r.body or r.method in ("OPTIONS", "HEAD"):
            continue
        for model, pos, stmt in _model_queries(r.body):
            if _TENANT.search(stmt):
                scoped.setdefault((r.app, model), set()).add(id(r))
            else:
                queries.append((r, model, pos))
    seen = set()
    for r, model, pos in queries:
        others = scoped.get((r.app, model), set()) - {id(r)}
        if len(others) < 2 or not _authenticated(r) or _TENANT.search(r.body) or id(r) in seen:
            continue
        if any(ROLE_GUARD.search(g) for g in r.guards) or ADMIN_PATH.search(r.path):
            continue                                # an admin or role-guarded route may see every tenant
        seen.add(id(r))
        add("SAST-ACL-005", r, f"{_describe(r)} queries '{model}' with no tenant filter, while {len(others)} other "
            f"routes of this app filter '{model}' by tenant: one tenant can read or change another's records.",
            Confidence.LOW)
