"""The route inventory's data model and the text helpers every extractor shares."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass
class Route:
    method: str                 # GET, POST, ..., or ANY when the code does not say
    path: str                   # as written, with the prefixes of enclosing routers and groups
    file: str
    line: int
    framework: str
    language: str
    handler: str = ""           # handler name as written, "<inline>" for a lambda or closure
    guards: List[str] = field(default_factory=list)   # authentication/authorisation guards that apply
    public: str = ""            # why the route is explicitly public (AllowAnonymous, permitAll, ...)
    body: Optional[str] = None  # the handler's source, when it could be found
    body_file: str = ""
    body_line: int = 0
    mutates: bool = False       # an ANY route whose handler changes state (POST check, save, delete)
    var: str = ""               # router/app variable or controller class the route hangs off
    wrappers: List[str] = field(default_factory=list)   # functions the handler is passed through, and unnamed middleware
    limited: bool = False       # a rate limiter among the route's own middleware
    scoped: bool = False        # a wrapper hands the handler an object it looked up for the caller: (capture, req, res) => ...
    offset: int = 0             # position in the file, for "applies to routes registered after" rules
    app: str = ""               # the application's root folder (nearest manifest), set by routes.build

    @property
    def guarded(self) -> bool:
        return bool(self.guards)

    def state_changing(self) -> bool:
        return self.method in STATE_CHANGING or (self.method == "ANY" and self.mutates)

    def to_dict(self) -> dict:
        return {"method": self.method, "path": self.path, "file": self.file, "line": self.line,
                "framework": self.framework, "language": self.language, "handler": self.handler,
                "guards": list(self.guards), "public": self.public,
                "handler_found": self.body is not None, "state_changing": self.state_changing()}


@dataclass
class Inventory:
    routes: List[Route] = field(default_factory=list)
    # routes read in ways not yet measured against the access-control rules: only ``opensast actions`` uses them
    unjudged: List[Route] = field(default_factory=list)
    # language -> description of a guard that applies to every route of that language
    # (Spring anyRequest().authenticated(), ASP.NET FallbackPolicy, Django LoginRequiredMiddleware)
    global_guards: Dict[str, str] = field(default_factory=dict)
    # language -> (patterns, why): route paths a global guard leaves public (permitAll, ...)
    global_public: Dict[str, List[Tuple["re.Pattern", str]]] = field(default_factory=dict)
    limiter: str = ""            # where a rate limiter or lockout was seen, "" if none
    # (language, path regex, why): guards configured by path (Spring requestMatchers, Symfony access_control)
    path_guards: List[Tuple[str, "re.Pattern", str]] = field(default_factory=list)
    next_matchers: List[str] = field(default_factory=list)     # Next.js middleware matcher patterns
    py_mounts: list = field(default_factory=list)
    py_hooks: list = field(default_factory=list)

    def add(self, routes):
        self.routes.extend(routes)


# --- names --------------------------------------------------------------------------------------
# A middleware, decorator, filter or attribute name that authenticates or authorises the caller.
GUARD_NAME = re.compile(
    r"auth(?!or(?:s|ed|ing)?\b)|login|logged|signed_?in|jwt|passport|protect|permission|perm_|\broles?\b|roles?_?required|"
    r"req(?:uire)?_?sign_?in|has_?(?:any_?)?role|require\w*role|admin|staff|superuser|is_?(?:user|member|owner)\b|requir\w*user|current_?(?:active_?|verified_?|super_?)?user|"
    r"ensure\w*(?:auth|log|user|sign)|verify_?(?:token|jwt|user|session|auth|id_?token)|check_?(?:token|jwt|auth|log|session|user|perm|role)|"
    r"(?:require|verify|check|validate)_?(?:\w+_)?(?:api|access|admin|auth|service|bearer)_?(?:token|key)|require_?token|token_?required|bearer|api_?key|guard|\bacl\b|authori[sz]|secured|\bcan:|sanctum|is_?authenticated|"
    r"validate_?token|must_?be|only_?admin|PreAuthorize|PostAuthorize|RolesAllowed|IsGranted|Authorize\b|"
    r"user_passes_test|staff_member_required|LoginRequired|PermissionRequired|UserPassesTest|IsAuthenticated|IsAdminUser|"
    r"DjangoModelPermissions|HasRole|\bsecure_?(?:fnc?|func(?:tion)?|route|handler|endpoint|middleware)\b|session_?required|require_?session|require_?login|logged_?in", re.I)
NOT_GUARD = re.compile(
    r"csrf|rate_?limit|ratelimit|limiter|throttle|\bcors\b|helmet|\bsession\s*\(|cookie|body_?parser|express\.(?:json|urlencoded|static)|"
    r"\blogger\b|morgan|compression|multer|upload|guest|optional|AllowAny|IsAuthenticatedOrReadOnly|AllowAnonymous|"
    r"permitAll|PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY|authorization_?code|authorize_?url|oauth_?callback", re.I)


# require_api_token_no_rate_limit is a guard whose name also says what it leaves out
_LIMIT_NOTE = re.compile(r"(?<=[a-z0-9])_?(?:no|without|with|and|skip)_?rate_?limit\w*", re.I)
# A function that turns callers away: the check itself, whatever the function is called.
TURNS_AWAY = re.compile(r"\.status\(\s*40[13]\b|sendStatus\(\s*40[13]\b|status\s*:\s*40[13]\b|\bstatus(?:Code)?\s*=\s*40[13]\b|"
                        r"throw\(\s*40[13]\b|\bstatus_code\s*=\s*(?:status\.HTTP_)?40[13]|HTTPException\(\s*(?:status_code\s*=\s*)?(?:status\.HTTP_)?40[13]|abort\(\s*40[13]|"
                        r"\bPermissionDenied\b|\bNotAuthenticated\b|new\s+(?:Unauthori[sz]ed|Forbidden)\w*\(|"
                        # the project's own reply: fail(c, "forbidden"), .status(auth.status || 401)
                        r"\.status\([^()\n]{0,60}\|\|\s*40[13]\s*\)|"
                        r"(?:return|\?|:|=>)\s*(?:await\s+)?[\w$.]+\([^()\n]{0,80}['\"](?:un-?authori[sz]ed|unauthenticated|not_?authenticated|forbidden|"
                        r"access_?denied|not_?logged_?in|login_?required)['\"]")
# ... for a reason other than who is calling
NOT_ABOUT_CALLER = re.compile(r"csrf|xsrf|cors|origin|referer|content_?type|captcha|user_?agent|geo|country|maintenance|feature", re.I)


ABOUT_CALLER = re.compile(r"session|token|\bme\b|auth|\brole|jwt|log(?:ged)?_?in|account|\buser|\bcan\(|permission|principal|identity|admin|"
                          r"api_?key", re.I)


def turns_away(name: str, body: Optional[str]) -> bool:
    return bool(body and TURNS_AWAY.search(body)) and not NOT_ABOUT_CALLER.search(name)


def refuses_strangers(body: Optional[str]) -> bool:
    """An unnamed middleware that answers 401 or 403 because of who is calling (not a CSRF, origin or blocklist check)."""
    if not body:
        return False
    for m in TURNS_AWAY.finditer(body):
        near = body[max(0, m.start() - 400):m.end() + 80]
        if ABOUT_CALLER.search(near) and not (NOT_ABOUT_CALLER.search(near) and "401" not in m.group(0) and
                                              not re.search(r"(?i)unauthenticated|not_?logged", m.group(0))):
            return True
    return False


_HANDED = re.compile(r"(?:(?:const|let|var)\s+(?:\{[^{}]*\}|([\w$]+))\s*=\s*|(if)\s*\(\s*(!?)\s*|(return)\s+)?(?:await\s+)?"
                     r"((?:[\w$]+\.)*)([A-Za-z_$][\w$]*)\s*\(\s*(?:req|request|ctx|context|c|event)\b")


def asked_helpers(body: str) -> List[str]:
    """Functions the handler hands the request to and whose answer decides whether it goes on: ``const no = need(c, "x"); if (no)
    return no;`` and ``if (!isStaff(req, res)) return;``. An answer nobody looks at does not count."""
    out = []
    for m in _HANDED.finditer(body):
        var, cond, _, _, _, name = m.groups()
        if name in ("if", "for", "while", "switch", "function", "return", "catch", "next"):
            continue
        rest = body[m.end():m.end() + 700]
        handed_on = re.search(r"(?:const|let|var)\s+([\w$]+)\s*=\s*" + re.escape(var) + r"\s*&&", rest) if var else None
        if handed_on:                                        # const entry = user && find(user); if (!entry) return;
            var = handed_on.group(1)
        if cond and re.search(r"\)\s*(?:\{\s*)?(?:return|throw)\b", rest[:200]) or \
                var and re.search(r"\bif\s*\([^\n]{0,60}(?<![\w$.])" + re.escape(var) + r"\b[^\n]*\)\s*(?:\{\s*)?(?:return|throw)\b", rest):
            out.append(name)
    return out


def is_guard(text: str) -> bool:
    text = _LIMIT_NOTE.sub("", text)
    return bool(GUARD_NAME.search(text)) and not NOT_GUARD.search(text)


# The handler itself checks who is calling.
BODY_AUTH = re.compile(
    r"is_authenticated|current_user|request\.user\b|\bg\.user\b|session\[\s*['\"](?:user|logged|uid|username|auth|account)|"
    r"session\.get\(\s*['\"](?:user|logged|uid|username|auth|account)|['\"]user_?id['\"]\s+(?:not\s+)?in\s+session|"
    r"\breq\.user\b|req\.session\.\w*(?:user|auth|logged|uid)|\.isAuthenticated\(\)|res\.locals\.user|getServerSession|"
    r"auth\.api\.getSession\(|!\s*session\??\.user\b|session\?\.user\b|"
    r"\bauth\(\)|currentUser|getCurrentUser|get_current_user|User\.Identity|HttpContext\.User|ClaimsPrincipal|"
    r"\bUser\.(?:IsInRole|FindFirst\w*|Claims)|GetUserAsync\(|AuthorizeAsync\(|Auth::(?:check|user|id|guard)|auth\(\)->|"
    r"\$request->user\(|Gate::|\$this->authorize\(|denyAccessUnlessGranted|isGranted\(|->getUser\(\)|"
    r"SecurityContextHolder|@AuthenticationPrincipal|\bPrincipal\b|getUserPrincipal\(|isUserInRole\(|getRemoteUser\(|"
    r"getSession\(\)\.getAttribute\(\s*\"(?:user|login|auth|account)|\$_SESSION\[\s*['\"](?:user|logged|uid|auth|admin|login)|"
    r"abort\(\s*40[13]|\.status\(\s*40[13]\)|\.status\([^()\n]{0,60}\|\|\s*40[13]\s*\)|sendStatus\(\s*40[13]|\{\s*status\s*:\s*40[13]\s*[,}]|HttpStatus\.(?:UNAUTHORIZED|FORBIDDEN)|"
    r"\b(?:Unauthorized|Forbid|Challenge)\(|HttpServletResponse\.SC_(?:UNAUTHORIZED|FORBIDDEN)|"
    r"\bcurrent_user\b|\blogged_in\?|\bauthenticate\w*!?|verify_?(?:jwt|token)|jwt\.verify\(|decode_?token|getToken\(|"
    r"c\.Get\(\s*\"user|r\.Context\(\)\.Value\(|session\.Values\[\s*\"(?:user|auth|logged)|authenticatedUsers|"
    r"loggedInUser|isLoggedIn|requireLogin|ensureLoggedIn|"
    r"^[ \t]*authorize!?[ (]\s*[:@\w]|"                       # CanCan, Pundit, Action Policy: authorize! :update, @team
    # the project's own helper: _check_auth(request), self.require_permission("x"), verifyApiKey(req)
    r"(?<![\w$])_*(?:check|require|verify|ensure|assert|enforce|validate)\w*?(?:auth(?!ors?\s*\()|log(?:ged_?)?in|sign_?in|"
    r"permission|admin|access|api_?key|role|session)\w*!?\s*\(|"
    r"HTTPException\(\s*(?:status_code\s*=\s*)?(?:status\.HTTP_)?40[13]|\bPermissionDenied\b|\bNotAuthenticated\b|"
    r"\bAuthenticationFailed\b", re.I | re.M)
# The handler checks a role or permission, not only that someone is logged in.
BODY_ROLE = re.compile(
    r"is_?admin|\brole|hasRole|IsInRole|is_staff|is_superuser|has_perm|permission|authori[sz]e|\bcan\(|Gate::|isGranted|"
    r"(?:require|ensure|assert|verify|check|must|only)\w*admin|admin_(?:emails|users|ids)\b|"
    r"admin\?|superuser|\.admin\b|\[\s*['\"]admin['\"]\s*\]", re.I)
# The lookup is tied to the caller: an owner, tenant or user constraint, or an authorisation call.
BODY_OWNER = re.compile(
    r"(?<![A-Za-z])(?:owner\w*|[oO]wner\w*|user_?id|userId|UserId|author_?id|AuthorId|created_?by|CreatedBy|tenant\w*|Tenant\w*|"
    r"org(?:anization|anisation)?_?[iI]d|account_?[iI]d|AccountId|customer_?[iI]d|CustomerId)(?![a-z])|"
    r"And(?:Owner|User|Tenant|Account|Customer)|"
    r"request\.user|req\.user|current_user|currentUser|User\.Identity|GetUserId|Auth::|auth\(\)|->user\(\)|"
    r"[pP]rincipal|authori[sz]e|\bcan\(|[pP]olicy|has_?perm|has_object_permission|check_object_permissions|get_queryset|"
    r"\bsession\??\.(?:user\b|userId)|(?:For|By|Of)(?:User|Owner|Account|Tenant)\(|"
    r"res\.locals\.user|\bclaims?\b|[cC]laims|session(?:\[|\.get\()\s*['\"](?:user|uid|account|login)|req\.session\.\w+|"
    r"\bauthenticated[A-Z_]\w*|"
    r"\$_SESSION\[\s*['\"](?:user|uid|id|account|login)|getSession\(\)\.getAttribute|\bg\.user\b|GetString\(\s*\"user")
# A lookup, update or delete of a record (followed by its argument text).
BODY_LOOKUP = re.compile(
    r"\b(?:(?:get|find|load|fetch|select|read|delete|remove|update|destroy)[A-Z_]\w*|findById|findByPk|findByIdAnd\w+|findOne(?:AndUpdate|AndDelete|AndRemove)?|findUnique|findFirst|getById|get_by_id|"
    r"getOne|findOrFail|find|Find|FindAsync|SingleOrDefault(?:Async)?|FirstOrDefault(?:Async)?|get_object_or_404|get_or_404|"
    r"get|filter|filter_by|where|Where|load|fetch|delete|destroy|update|deleteOne|updateOne|findByIdOrNull|getReferenceById|"
    r"findAllById|selectById|queryForObject|query|execute|first|First|Take|Delete|Remove)\s*\(", re.I)
MUTATES = re.compile(
    r"request\.method\s*==\s*['\"](?:POST|PUT|PATCH|DELETE)|req\.method\s*===?\s*['\"](?:POST|PUT|PATCH|DELETE)|"
    r"request\.POST\b|\.save\(|\.delete\(|\.objects\.create\(|\.update\(|\.destroy\(|\.insert\w*\(|\bINSERT\s+INTO|\bUPDATE\s+\w+\s+SET|"
    r"\bDELETE\s+FROM|doPost|\$_POST\b|getMethod\(\)\.equals\(\s*\"POST", re.I)

SENSITIVE_PATH = re.compile(
    r"admin|manage|internal|account|profile|setting|\busers?\b|member|billing|payment|invoice|order|checkout|wallet|transfer|"
    r"export|import|delete|remove|config|dashboard|report|secret|key|credential|role|permission|tenant", re.I)
ADMIN_PATH = re.compile(r"(?:^|[/_\-.#:])(?:admin|administrator|manage|management|superuser|staff|internal|ops|backoffice)"
                        r"(?:$|[/_\-.#:A-Z])", re.I)
PUBLIC_PATH = re.compile(
    r"log-?in|log-?o(?:ut|ff)|sign-?(?:in|out|up|off)|sign_(?:in|out|up)|register|forgot|reset|recover|verify|confirm|activate|"
    r"unsubscribe|health|ready|live|status|\bping\b|version|metrics|public|static|assets|favicon|robots|sitemap|webhook|"
    r"\bhooks?\b|callback|oauth|openid|saml|\bsso\b|\bauth\b|\bauth/|/auth|token|csrf|captcha|contact|newsletter|subscribe|"
    r"feedback|search|\bhome\b|about|faq|terms|privacy|\bdocs?\b|swagger|openapi|graphql|\blogin|session[s]?$|^/?$|"
    r"index$|welcome|landing|signup|join|invite|accept|\.well-known|manifest|service-worker", re.I)
AUTH_PATH = re.compile(
    r"log-?in|sign-?in|sign_in|authenticate|\bsessions?\b/?$|\btoken|\botp\b|\bmfa\b|2fa|two-?factor|verify-?code|"
    r"forgot|reset|recover|passw", re.I)
ID_PARAM = re.compile(r"(?:^|_)(?:id|pk|uuid|guid|key|slug|no|number|num)$|[a-z0-9](?:Id|ID|Uuid|Key|No)$")
PATH_PARAMS = re.compile(r":(\w+)|\{(\w+)(?::[^}]*)?\??\}|<(?:\w+:)?(\w+)>|\(\?P<(\w+)>|\[\.{0,3}(\w+)\]")

# Anywhere in the project: a rate limiter or an account lockout.
LIMITER = re.compile(
    r"express-rate-limit|rate-limiter-flexible|express-slow-down|express-brute|\brateLimit\s*\(|RateLimiter|rate_limit|"
    r"ratelimit|\bLimiter\s*\(|flask_limiter|slowapi|django_ratelimit|django-ratelimit|\baxes\b|AXES_|throttle|Throttle|"
    r"bucket4j|Bucket4j|resilience4j\.ratelimiter|AddRateLimiter|EnableRateLimiting|RequireRateLimiting|rack-attack|"
    r"Rack::Attack|limit_req|@nestjs/throttler|ThrottlerGuard|lockoutOnFailure\s*:\s*true|MaxFailedAccessAttempts|"
    r"failed_attempts|failedAttempts|lock_?out|LockoutEnabled|Lockable|:lockable|tollbooth|golang\.org/x/time/rate|"
    r"ulule/limiter|didip/tollbooth", re.I)


def path_params(path: str) -> List[str]:
    return [next(g for g in m.groups() if g) for m in PATH_PARAMS.finditer(path)]


def id_params(path: str) -> List[str]:
    return [p for p in path_params(path) if ID_PARAM.search(p)]


def join_path(*parts: str) -> str:
    out = ""
    for p in parts:
        if not p:
            continue
        p = p.strip()
        if p.startswith("^"):
            p = p[1:]
        p = p.rstrip("$")
        if not out:
            out = p
        else:
            out = out.rstrip("/") + "/" + p.lstrip("/")
    if out and not out.startswith(("/", "<")) and "#" not in out:
        out = "/" + out
    return out or "/"


# --- source helpers -----------------------------------------------------------------------------
_PAIRS = {"(": ")", "[": "]", "{": "}"}


def match_close(masked: str, i: int) -> int:
    """Index just after the bracket that closes masked[i] (which is (, [ or {); len(masked) if
    unbalanced. Run on the masked view so brackets inside strings and comments do not count."""
    open_ch = masked[i]
    close = _PAIRS[open_ch]
    depth = 0
    n = len(masked)
    j = i
    while j < n:
        c = masked[j]
        if c == open_ch:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def split_args(code: str, masked: str, start: int, end: int) -> List[Tuple[int, int]]:
    """(start, end) spans of the top-level comma-separated arguments between start and end."""
    out, depth, s = [], 0, start
    for j in range(start, end):
        c = masked[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((s, j))
            s = j + 1
    if code[s:end].strip():
        out.append((s, end))
    return [(a + (len(code[a:b]) - len(code[a:b].lstrip())), b) for a, b in out]


_STR = re.compile(r"""\s*(?:[rRuUbBfF@$]{0,2})(['"`])((?:\\.|(?!\1).)*)\1""", re.S)


def literal_at(code: str, start: int, end: int) -> Optional[str]:
    """The string literal that starts the span, if it is one."""
    m = _STR.match(code, start, end)
    return m.group(2) if m else None


def strings_in(text: str) -> List[str]:
    return [m.group(2) for m in _STR.finditer(text)]


class Lines:
    """Offset -> 1-based line number."""

    def __init__(self, text: str):
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def line(self, offset: int) -> int:
        from bisect import bisect_right
        return bisect_right(self.starts, offset)


def body_after(code: str, masked: str, i: int) -> Tuple[Optional[str], int]:
    """The {...} block (or => expression) that starts at or after i; (text, start offset)."""
    j = i
    n = len(masked)
    while j < n and masked[j] not in "{;":
        if masked.startswith("=>", j):
            k = j + 2
            while k < n and masked[k] in " \t\r\n":
                k += 1
            if k < n and masked[k] == "{":
                e = match_close(masked, k)
                return code[k:e], k
            e = k
            depth = 0
            while e < n and not (depth == 0 and masked[e] in ",;)\n"):
                if masked[e] in "([{":
                    depth += 1
                elif masked[e] in ")]}":
                    depth -= 1
                    if depth < 0:
                        break
                e += 1
            return code[k:e], k
        j += 1
    if j < n and masked[j] == "{":
        e = match_close(masked, j)
        return code[j:e], j
    return None, i
