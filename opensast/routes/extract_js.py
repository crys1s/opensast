"""Routes in JavaScript and TypeScript: Express, Koa/Fastify-style routers, NestJS and Next.js."""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..analyzers.lexer import LexConfig, prepare
from .model import (Inventory, Lines, Route, body_after, is_guard, join_path, literal_at, match_close, split_args,
                    turns_away, asked_helpers, refuses_strangers, BODY_ROLE, MUTATES)

LEX = LexConfig(("//",), True, "\"'`", re.compile(r"\$\{[^}]*\}"))
EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_ROUTE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|del|all|options|head)\s*\(")
_CHAIN = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*route\s*\(")
_USE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*(?:use|register)\s*\(")
_REQUIRE = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)|"
                      r"import\s+([A-Za-z_$][\w$]*)\s+from\s+['\"](\.{1,2}/[^'\"]+)['\"]")
_FUNC = re.compile(r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:exports|module\.exports|this|self|[A-Za-z_$][\w$]*\.prototype)\.([A-Za-z_$][\w$]*)\s*=|"
                   r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)|"
                   r"^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\((?:req|request|ctx|c)\b[^)]*\)\s*\{|"
                   r"\b([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>))", re.M)
_NEST_CTRL = re.compile(r"@Controller\s*\(([^)]*)\)")
_NEST_METHOD = re.compile(r"@(Get|Post|Put|Patch|Delete|All|Options|Head)\s*\(([^)]*)\)")
_NEXT_APP = re.compile(r"(?:^|/)app/(.*/)?route\.(?:js|jsx|ts|tsx|mjs)$")
_NEXT_PAGES = re.compile(r"(?:^|/)pages/(api/.*)\.(?:js|jsx|ts|tsx)$")
_NEXT_EXPORT = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(|"
                          r"export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=")
_LIMITER_PKG = re.compile(r"(?:require\(\s*|from\s+|import\s+)['\"](?:express-rate-limit|rate-limiter-flexible|express-slow-down|"
                          r"express-brute|@nestjs/throttler|koa-ratelimit|@fastify/rate-limit|fastify-rate-limit|"
                          r"next-rate-limit|@upstash/ratelimit|limiter)['\"]|ThrottlerGuard|ThrottlerModule")
_NOT_ROUTER = {"axios", "http", "https", "fetch", "request", "superagent", "got", "client", "api", "$", "jQuery", "map", "cache",
               "localStorage", "sessionStorage", "params", "query", "headers", "searchParams", "formData", "res", "req",
               "Object", "Reflect", "Map", "WeakMap", "store", "redis", "db", "knex", "session", "cookies", "config", "env",
               "process", "window", "document", "this", "self", "_", "lodash", "R", "map", "set", "url", "URL", "cy", "page"}


@dataclass
class _File:
    rel: str
    code: str
    masked: str
    lines: Lines
    routes: List[Route] = field(default_factory=list)
    guards: List[Tuple[str, int, str]] = field(default_factory=list)          # (var, offset, guard)
    mounts: List[Tuple[str, int, str, List[str], str]] = field(default_factory=list)   # (var, offset, prefix, guards, target)
    requires: Dict[str, str] = field(default_factory=dict)                    # var -> file


def _resolve(rel: str, spec: str, files: Dict[str, _File]) -> Optional[str]:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
    for cand in [base] + [base + e for e in EXTS] + [base + "/index" + e for e in EXTS]:
        if cand in files:
            return cand
    return None


def _callee_text(code: str, a: int, b: int) -> str:
    text = " ".join(code[a:b].split())
    return text[:1500] if text.startswith("{") or _WRAPPED_STEP.match(text) else text[:120]


# asyncHandler(async (req, res, next) => ...) between the path and the handler
_WRAPPED_STEP = re.compile(r"([\w$.]+)\s*\(\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*(?::[^=()]*)?=>|[\w$]+\s*=>)")


# { preHandler: [verifyJWT], schema: {...} }: a header called X-Admin in the schema is no guard
_HOOK = re.compile(r"\b(?:preHandler|onRequest|preValidation|preParsing|beforeHandler|beforeEnter|auth|security|config)\s*:\s*"
                   r"(\[[^\]]*\]|\{[^{}]*\}|[^,{}]+)")


def _guards_in(texts) -> List[str]:
    out = []
    for t in texts:
        w = _WRAPPED_STEP.match(t)
        if t.startswith("[") and t.endswith("]"):
            out.extend(x.strip() for x in t[1:-1].split(",") if is_guard(x))
        elif t.startswith("{"):
            out.extend(m.group(0)[:80] for m in _HOOK.finditer(t)
                       if (is_guard(m.group(1)) or m.group(0).startswith("auth")) and
                       not re.search(r":\s*(?:false|null|undefined)\b", m.group(0)))
        elif w and not is_guard(w.group(1)):                 # asyncHandler(async (req, res, next) => {...}): what the function does
            if refuses_strangers(t):
                out.append(w.group(1) + "()")
        elif is_guard(t) and not re.match(r"^(?:async\s+)?(?:function\b|\()", t):
            out.append(t.split("(")[0] if t.count("(") and len(t) > 60 else t)
    return out


_FN_HEAD = re.compile(r"\s*(?:async\s+)?(?:function\b\s*\*?\s*[\w$]*\s*)?(?:<[^()]*?>\s*)?\(")
_ARROW1 = re.compile(r"\s*(?:async\s+)?[A-Za-z_$][\w$]*\s*=>")
_WRAP = re.compile(r"\s*([\w$.]+)\s*(?:<[^()]*?>\s*)?\(")


# wrapper((capture, req, res) => ...): the first parameter is not the request
_SCOPED = re.compile(r"\s*[\w$.]+\s*(?:<[^()]*?>\s*)?\(\s*(?:async\s*)?\(\s*(?!_?(?:req|request|ctx|context|c|_)\b)[\w$]+\s*(?::[^,()]*)?,"
                     r"\s*_?(?:req|request|ctx|context)\b")


def function_body(code: str, masked: str, a: int) -> Tuple[Optional[str], int]:
    """The body of the function written at ``a``. Its parameter list and return type are skipped first: in
    ``(req: Request<{ id: string }>, res) => {...}`` the first brace is a type."""
    if _ARROW1.match(masked, a):
        return body_after(code, masked, a)
    m = _FN_HEAD.match(masked, a)
    if not m:
        return None, a
    j = match_close(masked, m.end() - 1)
    arrow = "function" not in masked[a:m.end()]
    depth, n = 0, len(masked)
    while j < n:                                            # ): Promise<{ ok: boolean }> => {
        if masked.startswith("=>", j) and depth <= 0:
            return body_after(code, masked, j)
        c = masked[j]
        if c == "{" and depth <= 0 and not arrow:
            return body_after(code, masked, j)
        if c in "([{":
            j = match_close(masked, j)
            continue
        if c in "<>":
            depth += 1 if c == "<" else -1
        elif c in ",;)" and depth <= 0:
            return None, a
        j += 1
    return None, a


def wrapped_function(code: str, masked: str, a: int, b: int) -> Tuple[Optional[str], int, List[str]]:
    """(body, start, wrappers) of a function given directly or through wrappers: ``withUser(apiHandler(async (req) => {...}))``."""
    wrappers: List[str] = []
    for _ in range(4):
        body, start = function_body(code, masked, a)
        if body is not None:
            return body, start, wrappers
        m = _WRAP.match(masked, a, b)
        if not m:
            break
        wrappers.append(m.group(1).split(".")[-1])
        end = match_close(masked, m.end() - 1)
        inner = [s for s, e in split_args(code, masked, m.end(), end - 1)
                 if function_body(code, masked, s)[0] is not None or _WRAP.match(masked, s, e) and "=>" in masked[s:e]]
        if not inner:
            break
        a, b = inner[-1], end - 1
    return None, a, wrappers


def _handler(code: str, masked: str, a: int, b: int):
    t = code[a:b].strip()
    body, start, wrappers = wrapped_function(code, masked, a, b)
    if body is not None:
        return "<inline>", body, start, wrappers
    if re.match(r"(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)", t) or "=>" in t or re.search(r"\bfunction\b", t):
        body, start = body_after(code, masked, a)
        return "<inline>", body, start, wrappers
    # wrappers: asyncHandler(update), catchAsync(ctrl.update), profileImageUpload() -> the innermost name
    m = re.match(r"([\w$.]+)\s*\(\s*([\w$.]+)", t)
    while m and not re.match(r"(?i)^(?:passport\.authenticate)$", m.group(1)):
        t = t[m.start(2):]
        m = re.match(r"([\w$.]+)\s*\(\s*([\w$.]+)", t)
    m = re.match(r"([\w$.]+)", t)
    return (m.group(1) if m else t[:40]), None, 0, wrappers


def _scan_express(f: _File):
    code, masked = f.code, f.masked
    for m in _REQUIRE.finditer(code):
        var, spec = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        f.requires[var] = spec
    calls = []
    for m in _ROUTE.finditer(masked):
        calls.append((m.start(), m.group(1), m.group(2), m.end() - 1, None))
    for m in _CHAIN.finditer(masked):
        po = m.end() - 1
        pe = match_close(masked, po)
        path = literal_at(code, po + 1, pe)
        if path is None:
            continue
        j = pe
        while True:
            c = re.compile(r"\s*\.\s*(get|post|put|patch|delete|all)\s*\(").match(masked, j)
            if not c:
                break
            calls.append((c.start(), m.group(1), c.group(1), c.end() - 1, path))
            j = match_close(masked, c.end() - 1)
    for start, var, verb, po, chained_path in sorted(calls):
        if var in _NOT_ROUTER:
            continue
        pe = match_close(masked, po)
        args = split_args(code, masked, po + 1, pe - 1)
        if chained_path is None:
            if len(args) < 2:
                continue
            path = literal_at(code, *args[0])
            if path is None or not path.startswith("/"):
                continue
            rest = args[1:]
        else:
            path, rest = chained_path, args
            if not rest:
                continue
        mids = [_callee_text(code, a, b) for a, b in rest[:-1]]
        name, body, bstart, wrappers = _handler(code, masked, *rest[-1])
        limited = any(re.search(r"(?i)limit|throttl|slow_?down|brute", t[:120]) for t in mids)
        wrappers = wrappers + [w.group(0) for w in (re.match(r"[\w$.]+", t) for t in mids) if w and not is_guard(w.group(0))]
        method = {"del": "DELETE", "all": "ANY"}.get(verb, verb.upper())
        f.routes.append(Route(method, path, f.rel, f.lines.line(start), "express", "javascript", name,
                              _guards_in(mids) + [w + "()" for w in wrappers if is_guard(w)], body=body, body_file=f.rel if body else "",
                              body_line=f.lines.line(bstart) if body else 0, var=var, offset=start,
                              wrappers=[w.split(".")[-1] for w in wrappers], scoped=bool(_SCOPED.match(code[slice(*rest[-1])])), limited=limited))
    for m in _USE.finditer(masked):
        var = m.group(1)
        if var in _NOT_ROUTER:
            continue
        po = m.end() - 1
        pe = match_close(masked, po)
        args = split_args(code, masked, po + 1, pe - 1)
        if not args:
            continue
        prefix = literal_at(code, *args[0]) or ""
        everywhere = prefix in ("*", "/*", "/**")            # Hono
        prefix = "" if everywhere else re.sub(r"/\*+$", "", prefix)
        rest = args[1:] if prefix or everywhere else args
        texts = [_callee_text(code, a, b) for a, b in rest]
        gs = _guards_in(texts)
        for a, b in rest:                                    # app.use("/api/*", async (c, next) => { if (!session) return fail(...) })
            if refuses_strangers(wrapped_function(code, masked, a, b)[0]):
                gs = gs + [f"the middleware at {f.rel}:{f.lines.line(m.start())}"]
        target = None
        for t in texts:
            r = re.match(r"require\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)", t)
            if r:
                target = "spec:" + r.group(1)
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", t) and t in f.requires:
                target = "spec:" + f.requires[t]
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", t):
                target = target or "var:" + t
        if target and (prefix or gs):
            f.mounts.append((var, m.start(), prefix, gs, target))
        elif gs and not prefix:
            for g in gs:
                f.guards.append((var, m.start(), g))
        elif gs and prefix:
            f.mounts.append((var, m.start(), prefix, gs, "path:" + prefix))


def _scan_nest(f: _File, inv: Inventory):
    code, masked = f.code, f.masked
    if "@nestjs" not in code and "@Controller" not in code:
        return
    for cm in _NEST_CTRL.finditer(code):
        cls_m = re.compile(r"\bclass\s+(\w+)").search(code, cm.end())
        if not cls_m:
            continue
        brace = masked.find("{", cls_m.end())
        if brace < 0:
            continue
        cend = match_close(masked, brace)
        prefix = (re.findall(r"['\"`]([^'\"`]*)['\"`]", cm.group(1)) or [""])[0]
        head = code[max(0, cm.start() - 600):cls_m.start()]
        head = head[head.rfind(";") + 1:] if ";" in head else head
        cls_guards = re.findall(r"@UseGuards\s*\(([^)]*)\)", code[cm.start() - 400 if cm.start() > 400 else 0:cls_m.start()])
        cls_guards = [g.strip() for g in cls_guards if is_guard(g)]
        cls_public = bool(re.search(r"@(?:Public|AllowAnonymous|SkipAuth|IsPublic)\s*\(", head))
        for mm in _NEST_METHOD.finditer(code, brace, cend):
            sub = (re.findall(r"['\"`]([^'\"`]*)['\"`]", mm.group(2)) or [""])[0]
            sig = re.compile(r"(?:async\s+)?(\w+)\s*\(").search(code, mm.end())
            if not sig:
                continue
            k = mm.start() - 1
            while k > brace and masked[k] not in ";{}":
                k -= 1
            deco = code[k + 1:sig.start()]
            guards = cls_guards + [g.strip() for g in re.findall(r"@UseGuards\s*\(([^)]*)\)", deco) if is_guard(g)]
            guards += [d for d in re.findall(r"@(\w+)\s*\(", deco) if d not in ("UseGuards",) and is_guard(d)]
            public = "@Public()" if cls_public or re.search(r"@(?:Public|AllowAnonymous|SkipAuth|IsPublic)\s*\(", deco) else ""
            body, bstart = body_after(code, masked, match_close(masked, sig.end() - 1))
            f.routes.append(Route(mm.group(1).upper().replace("ALL", "ANY"), join_path(prefix, sub), f.rel,
                                  f.lines.line(mm.start()), "nestjs", "javascript", sig.group(1), guards, public, body,
                                  f.rel if body else "", f.lines.line(bstart) if body else 0, var=cls_m.group(1),
                                  offset=mm.start()))
    if re.search(r"useGlobalGuards\s*\(|provide\s*:\s*APP_GUARD", code):
        g = re.search(r"useGlobalGuards\s*\(([^)]*)\)|provide\s*:\s*APP_GUARD\s*,\s*useClass\s*:\s*(\w+)", code)
        name = (g.group(1) or g.group(2) or "").strip() if g else ""
        if not name or is_guard(name):
            inv.global_guards["nestjs"] = f"global guard {name or 'APP_GUARD'} ({f.rel})"


def _next_path(dirs: str) -> str:
    segs = [s for s in dirs.strip("/").split("/") if s and not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
    out = []
    for s in segs:
        m = re.fullmatch(r"\[{1,2}(?:\.\.\.)?(\w+)\]{1,2}", s)
        out.append(":" + m.group(1) if m else s)
    return "/" + "/".join(out)


def _refuses_here(code: str, masked: str, name: str) -> bool:
    """``name`` is a function of this file that answers 401 to strangers."""
    m = re.search(r"\bfunction\s+" + re.escape(name) + r"\s*\(", masked)
    if not m:
        return False
    body, _ = function_body(code, masked, m.start())
    return bool(body and re.search(r"\bstatus\s*:\s*401\b", body) and re.search(r"\breturn\b", body))


def _answer_used(body: str, name: str) -> bool:
    """``const { failure } = await name(request); if (failure) return failure;``: the handler stops on what ``name`` says."""
    m = re.search(r"(?:const|let|var)\s+(\{[^{}]*\}|[\w$]+)\s*=\s*await\s+" + re.escape(name) + r"\s*\(", body)
    names = re.findall(r"[A-Za-z_$][\w$]*", m.group(1)) if m else []
    return any(re.search(r"\bif\s*\([^\n]{0,60}(?<![\w$.])" + re.escape(n) + r"\b[^\n]*\)\s*(?:\{\s*)?(?:return|throw)\b",
                         body[m.end():]) for n in names)


def _scan_next(f: _File):
    code, masked = f.code, f.masked
    m = _NEXT_APP.search(f.rel)
    if m:
        path = _next_path(m.group(1) or "")
        for e in _NEXT_EXPORT.finditer(code):
            method = e.group(1) or e.group(2)
            wrappers: List[str] = []
            if e.group(1):                                  # from the function keyword: its parameters may hold braces
                body, bstart = function_body(code, masked, code.index("function", e.start()))
            else:
                body, bstart, wrappers = wrapped_function(code, masked, e.end(), len(masked))
            if body is None:
                body, bstart = body_after(code, masked, match_close(masked, e.end() - 1) if e.group(1) else e.end())
            # const { failure, user } = await findContext(request): a function of this file that refuses strangers
            checks = [n + "()" for n in dict.fromkeys(re.findall(r"\bawait\s+([\w$]+)\s*\(", body or ""))
                      if _answer_used(body, n) and _refuses_here(code, masked, n)]
            f.routes.append(Route(method, path, f.rel, f.lines.line(e.start()), "nextjs", "javascript", method,
                                  [w + "()" for w in wrappers if is_guard(w)] + checks, wrappers=wrappers,
                                  body=body, body_file=f.rel if body else "",
                                  body_line=f.lines.line(bstart) if body else 0, offset=e.start()))
        return
    m = _NEXT_PAGES.search(f.rel)
    if m and re.search(r"export\s+default\b", code):
        path = _next_path(m.group(1).removesuffix("/index") if hasattr(str, "removesuffix") else m.group(1))
        f.routes.append(Route("ANY", path, f.rel, 1, "nextjs", "javascript", "default", [], body=code, body_file=f.rel,
                              body_line=1, mutates=bool(MUTATES.search(code))))


def _next_middleware(files: Dict[str, _File], inv: Inventory):
    for rel, f in files.items():
        if not re.search(r"(?:^|/)(?:src/)?middleware\.(?:js|ts)$", rel):
            continue
        if not re.search(r"getToken|\bauth\b|withAuth|NextAuth|clerkMiddleware|authMiddleware|jwtVerify|session|"
                         r"cookies\(\)|\.cookies\.get\(", f.code):
            continue
        mt = re.search(r"matcher\s*:\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", f.code)
        pats = re.findall(r"['\"]([^'\"]+)['\"]", mt.group(1)) if mt else []
        inv.global_guards["nextjs"] = f"middleware ({rel})"
        inv.next_matchers = pats      # type: ignore[attr-defined]


def next_middleware_covers(inv: Inventory, path: str) -> bool:
    pats = getattr(inv, "next_matchers", [])
    if not pats:
        return True
    for p in pats:
        neg = re.match(r"^/\(\(\?!([^)]*)\)\.\*\)", p)
        if neg:
            excluded = [x.strip("/").split("/")[0] for x in neg.group(1).split("|")]
            first = path.strip("/").split("/")[0]
            if not any(first.startswith(x.rstrip(".*\\")) for x in excluded if x):
                return True
            continue
        lit = re.split(r"[:(*]", p, 1)[0].rstrip("/")
        if path.startswith(lit or "/"):
            return True
    return False


def _function_index(files: Dict[str, _File]) -> Dict[str, List[Tuple[str, str, int]]]:
    idx: Dict[str, List[Tuple[str, str, int]]] = {}
    for rel, f in files.items():
        for m in _FUNC.finditer(f.masked):
            name = next((g for g in m.groups() if g), None)
            if not name:
                continue
            head = f.masked.rfind("function", m.start(), m.end())
            body, start = function_body(f.code, f.masked, head) if head >= 0 else (None, 0)
            if body is None and "=" in m.group(0):           # const f = (a: { b: c }) => {
                body, start = function_body(f.code, f.masked, f.masked.index("=", m.start()) + 1)
            if body is None:
                body, start = body_after(f.code, f.masked, m.end() - 1 if f.masked[m.end() - 1] in "({" else m.end())
            if body:
                idx.setdefault(name, []).append((rel, body, f.lines.line(start)))
    return idx


def extract(sources: Dict[str, str], inv: Inventory):
    files: Dict[str, _File] = {}
    for rel, text in sources.items():
        if not rel.lower().endswith(EXTS) or rel.endswith(".d.ts"):
            continue
        code, masked = prepare(text, LEX)
        files[rel] = _File(rel, code, masked, Lines(text))
    for f in files.values():
        if not _NEXT_APP.search(f.rel) and not _NEXT_PAGES.search(f.rel):
            _scan_express(f)
        _scan_nest(f, inv)
        _scan_next(f)
    _next_middleware(files, inv)

    # positional guards: X.use(auth) guards the routes and mounts registered on X after it
    for f in files.values():
        for r in f.routes:
            r.guards += [g for v, off, g in f.guards if v == r.var and off < r.offset and g not in r.guards]
    # mounts: app.use("/api", auth, apiRouter) adds the prefix and the guards to apiRouter's routes
    for _ in range(3):
        for f in files.values():
            for var, off, prefix, gs, target in f.mounts:
                gs = gs + [g for v, o, g in f.guards if v == var and o < off]
                if target.startswith("spec:"):
                    tf = _resolve(f.rel, target[5:], files)
                    targets = [r for r in files[tf].routes if not getattr(r, "_mounted", False)] if tf else []
                elif target.startswith("var:"):
                    targets = [r for r in f.routes if r.var == target[4:] and not getattr(r, "_mounted", False)]
                else:   # app.use("/admin", requireAdmin): guards every route under that path
                    pre = target[5:].rstrip("/")
                    for g in files.values():
                        for r in g.routes:
                            if (r.path == pre or r.path.startswith(pre + "/")) and r.offset > (off if g is f else -1):
                                r.guards += [x for x in gs if x not in r.guards]
                    continue
                for r in targets:
                    r.path = join_path(prefix, r.path)
                    r.guards += [x for x in gs if x not in r.guards]
                    r._mounted = True  # type: ignore[attr-defined]
    idx = None
    for f in files.values():
        for r in f.routes:
            if r.body is None and r.handler and r.handler != "<inline>":
                idx = idx if idx is not None else _function_index(files)
                name = r.handler.split(".")[-1]
                cands = idx.get(name, [])
                pick = next((c for c in cands if c[0] == f.rel), None)
                if pick is None and r.handler.count("."):
                    obj = r.handler.split(".")[0]
                    spec = f.requires.get(obj)
                    tf = _resolve(f.rel, spec, files) if spec else None
                    pick = next((c for c in cands if c[0] == tf), None) if tf else None
                    if pick is None:
                        stem = re.sub(r"(?i)controller|ctrl|handlers?|routes?|service", "", obj)
                        pick = next((c for c in cands if stem and stem.lower() in c[0].lower()), None)
                if pick is None and len(cands) == 1:
                    pick = cands[0]
                if pick:
                    r.body_file, r.body, r.body_line = pick
            if not r.guards and r.wrappers:                  # a wrapper or middleware that answers 401/403 itself
                idx = idx if idx is not None else _function_index(files)
                for w in r.wrappers:
                    cands = idx.get(w, [])
                    pick = next((c for c in cands if c[0] == f.rel), None) or (cands[0] if len(cands) == 1 else None)
                    if pick and turns_away(w, pick[1]):
                        r.guards.append(w + "()")
                        break
            if not r.guards and r.body:                      # the handler asks a helper of the project, and stops when it says no
                asked = asked_helpers(r.body)
                if asked:
                    idx = idx if idx is not None else _function_index(files)
                for w in asked:
                    cands = idx.get(w, [])
                    near = [c for c in cands if c[0] == f.rel] or cands
                    if near and all(turns_away(w, c[1]) for c in near):
                        r.guards.append(w + "()" + (" (checks a role)" if any(BODY_ROLE.search(c[1]) for c in near) else ""))
                        break
            if r.method == "ANY" and r.body:
                r.mutates = r.mutates or bool(MUTATES.search(r.body))
            inv.routes.append(r)
    lim = next((f.rel for f in files.values() if _LIMITER_PKG.search(f.code)), "")
    if lim and not inv.limiter:
        inv.limiter = lim
