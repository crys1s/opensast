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
from .model import (ADMIN_PATH, AUTH_PATH, BODY_AUTH, BODY_LOOKUP, BODY_OWNER, BODY_ROLE, PUBLIC_PATH, SENSITIVE_PATH,
                    Inventory, Route, id_params)
from . import extract_clike, extract_js, extract_py

__all__ = ["Inventory", "Route", "build", "check", "ROUTE_EXTS"]

ROUTE_EXTS = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt", ".cs", ".php", ".rb", ".go")
CONFIG_NAMES = re.compile(r"security\.ya?ml$|packages/security\.ya?ml$", re.I)
_ROUTE_HINT = re.compile(r"route|Route|Mapping|@Path|Servlet|\.get\(|\.post\(|\.put\(|\.delete\(|\.patch\(|urlpatterns|"
                         r"Controller|\.Map(?:Get|Post|Put|Delete|Patch|Group|Methods)|HandleFunc|\.GET\(|\.POST\(|"
                         r"before_action|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)|export\s+default|"
                         r"anyRequest|FallbackPolicy|MIDDLEWARE|DEFAULT_PERMISSION_CLASSES|APIRouter|Blueprint|ViewSet|"
                         r"APIView|add_resource|add_url_rule|\.use\(|matcher|rateLimit|RateLimit|throttle|limiter|Limiter|"
                         r"\(\s*(?:self\s*,\s*)?request\b|\breq\s*,\s*res\b|gin\.Context|echo\.Context|fiber\.Ctx|"
                         r"http\.ResponseWriter|function\s+\w+\s*\(\s*(?:Request\s+)?\$request|Lockout|lockout|access_control")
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
    for r in inv.routes:
        r.app = _app_of(r.file, roots)
    inv.routes.sort(key=lambda r: (r.file, r.line, r.method))
    return inv


_GLOBAL_SCOPE = {"django": ("django", "drf"), "drf": ("drf",), "nestjs": ("nestjs",), "nextjs": ("nextjs",)}


def _apply_globals(inv: Inventory):
    for r in inv.routes:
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


def _snippet(lines: Dict[str, List[str]], r: Route) -> str:
    ls = lines.get(r.file) or []
    return ls[r.line - 1].strip() if 0 < r.line <= len(ls) else f"{r.method} {r.path}"


def check(inv: Inventory, lines: Dict[str, List[str]]) -> List[Finding]:
    out: List[Finding] = []
    evidence = _evidence(inv)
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

    for r in inv.routes:
        if r.method in ("OPTIONS", "HEAD"):
            continue
        public_path = bool(PUBLIC_PATH.search(r.path) or PUBLIC_PATH.search(r.handler.split(".")[-1].split("#")[-1]
                                                                                .split("@")[-1]))
        admin = bool(ADMIN_PATH.search(r.path) or ADMIN_PATH.search(r.var or "") or
                     re.search(r"(?i)admin", r.handler.split("#")[0].split("@")[0].split(".")[0]))
        authn = _authenticated(r)

        # --- SAST-ACL-001 / 002: no authentication at all ----------------------------------------
        twin = guarded_paths.get((r.app, r.language, _norm(r.path)))
        if not authn and not r.public and twin is not None and twin.method != r.method and r.state_changing() \
                and r.body is not None:
            how = f"requires {twin.guards[0]}" if twin.guards else "checks the caller in its handler"
            add("SAST-ACL-002", r,
                f"{_describe(r)} has no authentication check, but {twin.method} {twin.path} on the same path {how}.",
                Confidence.MEDIUM)
        elif not authn and not r.public and (r.app, r.language) in evidence and not public_path:
            changes = r.state_changing()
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
        if authn and params and r.body and not admin:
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

        # --- SAST-ACL-004: admin route that checks only that someone is logged in -------------------
        if admin and authn and not r.public:
            role_guard = any(ROLE_GUARD.search(g) for g in r.guards)
            if not role_guard and not (r.body and BODY_ROLE.search(r.body)):
                how = r.guards[0] if r.guards else "a login check in the handler"
                add("SAST-ACL-004", r,
                    f"{_describe(r)} is an admin route, but it only checks that the caller is logged in ({how}), not "
                    f"their role or permission.", Confidence.LOW)

        # --- SAST-RATE-001: credential endpoints without a rate limit ---------------------------------
        name = r.handler.split(".")[-1].split("#")[-1].split("@")[-1]
        signup = re.search(r"(?i)regist|sign-?up|sign_up|join|invite", r.path + " " + name)
        if not inv.limiter and not signup and r.method in ("POST", "PUT", "ANY") and (AUTH_PATH.search(r.path) or
                                                                     re.search(r"(?i)^(?:log_?in|sign_?in|authenticate|"
                                                                               r"reset_?password|forgot_?password|verify_?otp|"
                                                                               r"token)$", name)):
            if r.method != "ANY" or r.mutates or AUTH_PATH.search(r.path):
                add("SAST-RATE-001", r,
                    f"{_describe(r)} accepts credentials or one-time codes, and the project has no rate limiter or "
                    f"account lockout, so it can be brute-forced.", Confidence.MEDIUM)
    return out
