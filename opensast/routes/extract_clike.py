"""Routes in Java (Spring, JAX-RS, servlets), C# (ASP.NET Core controllers and minimal APIs), PHP (Laravel,
Symfony, Slim), Ruby (Rails controllers) and Go (gin, echo, fiber, chi, gorilla/mux, net/http)."""
from __future__ import annotations

import posixpath
import re
from typing import Dict, List, Optional, Tuple

from ..analyzers.lexer import LexConfig, prepare
from .model import (BODY_AUTH, Inventory, Lines, Route, body_after, is_guard, join_path, literal_at, match_close, split_args,
                    strings_in, MUTATES)

C_LEX = LexConfig(("//",), True, "\"'")
CS_LEX = LexConfig(("//",), True, "\"'")
PHP_LEX = LexConfig(("//", "#"), True, "\"'")
GO_LEX = LexConfig(("//",), True, "\"'`")
RB_LEX = LexConfig(("#",), False, "\"'")


def _prep(text, lex):
    code, masked = prepare(text, lex)
    return code, masked, Lines(text)


def _ann_block(code: str, pos: int) -> str:
    """Annotations/attributes written before pos: back to the previous ; { or } outside brackets."""
    j = pos - 1
    depth = 0
    while j >= 0:
        c = code[j]
        if c in ")]":
            depth += 1
        elif c in "([":
            depth -= 1
        elif depth <= 0 and c in ";{}":
            break
        j -= 1
    return code[j + 1:pos]


def _ant_regex(pat: str) -> "re.Pattern":
    out, i = "", 0
    while i < len(pat):
        if pat.startswith("**", i):
            out += ".*"
            i += 2
        elif pat[i] == "*":
            out += "[^/]*"
            i += 1
        elif pat[i] == "{":
            j = pat.find("}", i)
            out += "[^/]+"
            i = j + 1 if j > 0 else i + 1
        else:
            out += re.escape(pat[i])
            i += 1
    return re.compile("^" + out + "/?$")


def _norm_template(path: str) -> str:
    return re.sub(r"\{(\w+)[^}]*\}", r"{\1}", path)


# ==============================================================================================
# Java
# ==============================================================================================
_J_CLASS = re.compile(r"\b(?:class|interface)\s+(\w+)")
_J_MAP = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b")
_J_JAXRS = re.compile(r"@(GET|POST|PUT|DELETE|PATCH)\b(?!\s*\()")
_J_GUARD = re.compile(r"@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|IsAuthenticated|RequiresAuthentication|"
                      r"RequiresRoles|RequiresPermissions|RequiresUser)\b(\s*\((?:[^()]|\([^()]*\))*\))?")
_J_PUBLIC = re.compile(r"@(?:PermitAll|AnonymousAllowed)\b|@PreAuthorize\s*\(\s*\"permitAll\(\)\"")
_J_METHOD = re.compile(r"(\w+)\s*\(")


def _java_mapping_args(code: str, masked: str, at: int) -> Tuple[List[str], str, int]:
    """(paths, method, end) of the annotation argument list that starts at code[at] == '('."""
    if at >= len(masked) or masked[at] != "(":
        return [""], "", at
    e = match_close(masked, at)
    inner = code[at + 1:e - 1]
    vm = re.search(r"\b(?:value|path)\s*=\s*(\{[^}]*\}|\"[^\"]*\")", inner)
    paths = strings_in(vm.group(1)) if vm else []
    if not paths:
        first = re.match(r"\s*(\{[^}]*\}|\"[^\"]*\")", inner)
        paths = strings_in(first.group(1)) if first else [""]
    meth = re.search(r"RequestMethod\.(\w+)", inner)
    return paths or [""], (meth.group(1) if meth else ""), e


def _java_method_after(code: str, masked: str, i: int):
    """Skip annotations and modifiers from i; return (name, name_offset, body, body_offset)."""
    n = len(code)
    while i < n:
        m = re.compile(r"\s*@\w+(?:\.\w+)*").match(code, i)
        if m:
            i = m.end()
            k = i
            while k < n and code[k] in " \t\r\n":
                k += 1
            if k < n and masked[k] == "(":
                i = match_close(masked, k)
            continue
        break
    mm = _J_METHOD.search(code, i)
    while mm and mm.group(1) in ("new", "if", "for", "while", "switch", "catch", "return"):
        mm = _J_METHOD.search(code, mm.end())
    if not mm:
        return None, i, None, i
    pe = match_close(masked, mm.end() - 1)
    body, bstart = body_after(code, masked, pe)
    return mm.group(1), mm.start(1), body, bstart


def _java(rel: str, text: str, inv: Inventory):
    if not re.search(r"Mapping\b|@Path\b|@WebServlet|HttpServlet|anyRequest|anyExchange|SecurityFilterChain|"
                     r"WebSecurityConfigurerAdapter", text):
        return
    code, masked, lines = _prep(text, C_LEX)
    # global security configuration
    g = re.search(r"any(?:Request|Exchange)\(\)\s*\.\s*(authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|"
                  r"hasAnyAuthority|access)\b", code)
    if g:
        inv.global_guards["java"] = f"anyRequest().{g.group(1)}() ({rel})"
    for pm in re.finditer(r"(?:requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers)\s*\(([^)]*)\)\s*\.\s*"
                          r"(permitAll|anonymous)\b", code):
        for p in strings_in(pm.group(1)):
            inv.global_public.setdefault("java", []).append((_ant_regex(p), f"{pm.group(2)}() for {p} ({rel})"))
    for pm in re.finditer(r"(?:requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers)\s*\(([^)]*)\)\s*\.\s*"
                          r"(hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|authenticated|fullyAuthenticated|access)\s*\(([^)]*)\)", code):
        for p in strings_in(pm.group(1)):
            inv.path_guards.append(("java", _ant_regex(p), f"{pm.group(2)}({pm.group(3).strip()}) for {p} ({rel})"))  # type: ignore[attr-defined]
    for pm in re.finditer(r"ignoring\(\)\s*\.\s*(?:requestMatchers|antMatchers|mvcMatchers)\s*\(([^)]*)\)", code):
        for p in strings_in(pm.group(1)):
            inv.global_public.setdefault("java", []).append((_ant_regex(p), f"web.ignoring() {p} ({rel})"))
    for cm in _J_CLASS.finditer(code):
        brace = masked.find("{", cm.end())
        if brace < 0:
            continue
        cend = match_close(masked, brace)
        head = _ann_block(code, cm.start())
        prefix = ""
        rm = re.search(r"@(?:RequestMapping|Path)\s*(?=\()", head)
        if rm:
            ps, _m, _e = _java_mapping_args(head, head, rm.end())
            prefix = ps[0]
        cls_guards = [m.group(0).strip() for m in _J_GUARD.finditer(head)]
        cls_public = "@PermitAll" if _J_PUBLIC.search(head) else ""
        servlet = re.search(r"@WebServlet\s*\(([^)]*)\)", head)
        is_servlet = servlet or re.search(r"extends\s+HttpServlet\b", code[cm.start():brace])
        found_any = False
        for am in list(_J_MAP.finditer(code, brace, cend)) + list(_J_JAXRS.finditer(code, brace, cend)):
            # skip annotations of nested classes' members only when they are outside this class
            kind = am.group(1)
            if am.re is _J_MAP:
                k = am.end()
                while k < len(code) and code[k] in " \t":
                    k += 1
                paths, meth, end = _java_mapping_args(code, masked, k)
                verb = (meth or ("ANY" if kind == "Request" else kind)).upper()
            else:
                verb = kind
                after = code[am.end():am.end() + 400]
                pm = re.match(r"(?:\s*@\w+(?:\s*\((?:[^()]|\([^()]*\))*\))?)*?\s*@Path\s*\(\s*\"([^\"]*)\"", after)
                if not pm:
                    before = _ann_block(code, am.start())
                    pm = re.search(r"@Path\s*\(\s*\"([^\"]*)\"", before)
                paths, end = [pm.group(1) if pm else ""], am.end()
            name, npos, body, bstart = _java_method_after(code, masked, end)
            if not name:
                continue
            block = _ann_block(code, npos)
            guards = cls_guards + [m.group(0).strip() for m in _J_GUARD.finditer(block)]
            public = cls_public or ("@PermitAll" if _J_PUBLIC.search(block) else "")
            fw = "spring" if am.re is _J_MAP else "jax-rs"
            for p in paths[:1]:
                inv.routes.append(Route(verb, join_path(prefix, p), rel, lines.line(am.start()), fw, "java", name, guards,
                                        public, body, rel if body else "", lines.line(bstart) if body else 0,
                                        mutates=bool(body and MUTATES.search(body)), var=cm.group(1), offset=am.start()))
            found_any = True
        if is_servlet and not found_any:
            path = (strings_in(servlet.group(1)) or [cm.group(1)])[0] if servlet else "<web.xml> " + cm.group(1)
            for sm in re.finditer(r"\b(?:public|protected)\s+void\s+(doGet|doPost|doPut|doDelete|service)\s*\(", code[brace:cend]):
                st = brace + sm.start()
                pe = match_close(masked, brace + sm.end() - 1)
                body, bstart = body_after(code, masked, pe)
                verb = {"doGet": "GET", "doPost": "POST", "doPut": "PUT", "doDelete": "DELETE"}.get(sm.group(1), "ANY")
                inv.routes.append(Route(verb, path, rel, lines.line(st), "servlet", "java", sm.group(1), list(cls_guards),
                                        cls_public, body, rel if body else "", lines.line(bstart) if body else 0,
                                        mutates=bool(body and MUTATES.search(body)), var=cm.group(1), offset=st))


# ==============================================================================================
# C#
# ==============================================================================================
_CS_CLASS = re.compile(r"\bclass\s+(\w+)\s*(?:<[^>{]*>)?\s*(?::\s*([^{]+))?\{")
_CS_HTTP = re.compile(r"\bHttp(Get|Post|Put|Patch|Delete)\b(?:\s*\(\s*(?:template\s*:\s*)?\"([^\"]*)\")?")
_CS_ROUTE = re.compile(r"\bRoute\s*\(\s*(?:template\s*:\s*)?\"([^\"]*)\"")
_CS_AUTH = re.compile(r"\[\s*(?:[\w.]*(?:\([^)\]]*\))?\s*,\s*)*(Authorize(?:\s*\([^)]*\))?)")
# a filter class or the project's own attribute: [TypeFilter(typeof(PermissionCheckAttribute))], [ServiceFilter<ApiKeyFilter>],
# [RequirePermission("x")]
_CS_FILTER = re.compile(r"\b(?:Type|Service)Filter(?:Attribute)?\s*(?:\(\s*typeof\s*\(\s*([\w.]+)\s*\)|<\s*([\w.]+)\s*>)")
_CS_OWN_ATTR = re.compile(r"\[\s*([A-Z]\w*)\s*[\](,]")
_CS_ANON = re.compile(r"\bAllowAnonymous\b")
_CS_ACTION_RET = re.compile(r"public\s+(?:virtual\s+|override\s+|async\s+|new\s+)*(?:Task\s*<\s*)?(?:IActionResult|ActionResult|"
                            r"ActionResult\s*<[^>]*>|JsonResult|ViewResult|ContentResult|IResult|RedirectResult|"
                            r"RedirectToActionResult|PartialViewResult|FileResult|string)\s*>?\s+(\w+)\s*\(")
_CS_MAP = re.compile(r"\b(\w+)\s*\.\s*Map(Get|Post|Put|Patch|Delete|Methods)\s*\(")
_CS_GROUP = re.compile(r"\b(?:var|RouteGroupBuilder)\s+(\w+)\s*=\s*(\w+)\s*\.\s*MapGroup\s*\(\s*\"([^\"]*)\"\s*\)")


def _cs_guards(block: str) -> List[str]:
    out = [m.group(1) for m in _CS_AUTH.finditer(block)]
    names = [m.group(1) or m.group(2) for m in _CS_FILTER.finditer(block)] + \
        [m.group(1) for m in _CS_OWN_ATTR.finditer(block) if not m.group(1).startswith(("Authorize", "Http", "Route"))]
    return out + [n for n in names if is_guard(n.split(".")[-1])]


def _cs_chain(code: str, masked: str, i: int) -> str:
    out = ""
    while True:
        m = re.compile(r"\s*\.\s*(\w+)\s*(?:<[^>]*>)?\s*\(").match(masked, i)
        if not m:
            return out
        e = match_close(masked, m.end() - 1)
        out += code[m.start():e]
        i = e


def _csharp(rel: str, text: str, inv: Inventory):
    if not re.search(r"Controller|\.Map(?:Get|Post|Put|Patch|Delete|Methods|Group)\s*\(|FallbackPolicy|AuthorizeFilter", text):
        return
    code, masked, lines = _prep(text, CS_LEX)
    if re.search(r"FallbackPolicy\s*=|\.MapControllers\(\)\s*\.\s*RequireAuthorization\(|Filters\.Add\s*\(\s*new\s+AuthorizeFilter|"
                 r"Filters\.Add\s*<\s*AuthorizeFilter", code):
        inv.global_guards["csharp"] = f"global authorization policy ({rel})"
    for cm in _CS_CLASS.finditer(masked):
        bases = (cm.group(2) or "")
        head = _ann_block(code, cm.start())
        if not re.search(r"\bController(?:Base)?\b|Controller\s*<", bases) and "ApiController" not in head:
            continue
        brace = cm.end() - 1
        cend = match_close(masked, brace)
        cls = cm.group(1)
        ctl = re.sub(r"Controller$", "", cls)
        rm = _CS_ROUTE.search(head)
        prefix = (rm.group(1) if rm else "").replace("[controller]", ctl.lower())
        cls_guards = _cs_guards(head)
        cls_public = "[AllowAnonymous]" if _CS_ANON.search(head) else ""
        seen = set()
        for hm in list(_CS_HTTP.finditer(code, brace, cend)):
            mm = re.compile(r"(\w+)\s*\(").search(code, hm.end())
            while mm and (code[mm.start() - 1:mm.start()] in ("[", ",") or mm.group(1) in ("Http" + hm.group(1),
                                                                                              "Route", "Authorize",
                                                                                              "ProducesResponseType",
                                                                                              "typeof", "Produces",
                                                                                              "Consumes", "FromBody")):
                mm = re.compile(r"(\w+)\s*\(").search(code, match_close(masked, mm.end() - 1))
            if not mm or mm.start() in seen:
                continue
            seen.add(mm.start())
            block = _ann_block(code, mm.start())
            sub = hm.group(2)
            if sub is None:
                r2 = _CS_ROUTE.search(block)
                sub = r2.group(1) if r2 else ""
            path = join_path(prefix if not sub.startswith("/") and not sub.startswith("~") else "",
                             sub.lstrip("~")).replace("[action]", mm.group(1).lower())
            pe = match_close(masked, mm.end() - 1)
            body, bstart = body_after(code, masked, pe)
            guards = cls_guards + _cs_guards(block)
            public = cls_public or ("[AllowAnonymous]" if _CS_ANON.search(block) else "")
            inv.routes.append(Route(hm.group(1).upper(), _norm_template(path), rel, lines.line(hm.start()), "aspnetcore",
                                    "csharp", mm.group(1), guards, public, body, rel if body else "",
                                    lines.line(bstart) if body else 0, var=cls, offset=hm.start()))
        # conventional routing: public action methods without an [Http*] attribute
        for am in _CS_ACTION_RET.finditer(code, brace, cend):
            if am.start(1) in seen:
                continue
            block = _ann_block(code, am.start())
            if _CS_HTTP.search(block) or re.search(r"\bNonAction\b", block):
                continue
            pe = match_close(masked, am.end() - 1)
            body, bstart = body_after(code, masked, pe)
            guards = cls_guards + _cs_guards(block)
            public = cls_public or ("[AllowAnonymous]" if _CS_ANON.search(block) else "")
            path = join_path(prefix or ctl, am.group(1)) if not prefix else join_path(prefix, am.group(1))
            inv.routes.append(Route("ANY", path, rel, lines.line(am.start()), "aspnetcore-mvc", "csharp", am.group(1), guards,
                                    public, body, rel if body else "", lines.line(bstart) if body else 0,
                                    mutates=bool(body and MUTATES.search(body)), var=cls, offset=am.start()))
    groups: Dict[str, Tuple[str, List[str], str]] = {}
    for gm in _CS_GROUP.finditer(code):
        chain = _cs_chain(code, masked, gm.end())
        parent = groups.get(gm.group(2), ("", [], ""))
        guards = parent[1] + (["RequireAuthorization()"] if "RequireAuthorization" in chain else [])
        groups[gm.group(1)] = (join_path(parent[0], gm.group(3)), guards,
                               "AllowAnonymous()" if "AllowAnonymous" in chain else parent[2])
    for mm in _CS_MAP.finditer(masked):
        po = mm.end() - 1
        pe = match_close(masked, po)
        args = split_args(code, masked, po + 1, pe - 1)
        if len(args) < 2:
            continue
        path = literal_at(code, *args[0])
        if path is None:
            continue
        verbs = [mm.group(2).upper()]
        hidx = 1
        if mm.group(2) == "Methods":
            verbs = [v.upper() for v in strings_in(code[args[1][0]:args[1][1]])] or ["ANY"]
            hidx = 2
            if len(args) < 3:
                continue
        chain = _cs_chain(code, masked, pe)
        g = groups.get(mm.group(1), ("", [], ""))
        a, b = args[hidx]
        htext = code[a:b]
        guards = list(g[1]) + (["RequireAuthorization()"] if "RequireAuthorization" in chain else [])
        guards += [m.group(1) for m in _CS_AUTH.finditer(htext)]
        public = "AllowAnonymous()" if "AllowAnonymous" in chain or "[AllowAnonymous" in htext else g[2]
        if "=>" in htext or "delegate" in htext:
            body, bstart, hname = htext, a, "<inline>"
        else:
            hname = htext.strip().split("(")[0]
            body, bstart = None, 0
            fm = re.search(r"\b" + re.escape(hname.split(".")[-1]) + r"\s*\([^)]*\)\s*(?=\{|=>)", code)
            if fm:
                body, bstart = body_after(code, masked, fm.end())
        for v in verbs:
            inv.routes.append(Route(v, _norm_template(join_path(g[0], path)), rel, lines.line(mm.start()), "minimal-api",
                                    "csharp", hname, list(guards), public, body, rel if body else "",
                                    lines.line(bstart) if body else 0, var=mm.group(1), offset=mm.start()))


# ==============================================================================================
# PHP
# ==============================================================================================
_PHP_ROUTE = re.compile(r"(?:Route::|->)\s*(get|post|put|patch|delete|any|options|match|resource|apiResource)\s*\(", re.I)
_PHP_SLIM = re.compile(r"\$(\w+)\s*->\s*(get|post|put|patch|delete|any|map)\s*\(", re.I)
_RESOURCE = [("index", "GET", ""), ("create", "GET", "create"), ("store", "POST", ""), ("show", "GET", "{id}"),
             ("edit", "GET", "{id}/edit"), ("update", "PUT", "{id}"), ("destroy", "DELETE", "{id}")]


def _php_mw(text: str) -> List[str]:
    out = []
    for m in re.finditer(r"middleware\s*\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", text):
        out += strings_in(m.group(1))
    for m in re.finditer(r"['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", text):
        out += strings_in(m.group(1))
    return out


def _php_prefix(text: str) -> str:
    out = ""
    for m in re.finditer(r"prefix\s*\(\s*['\"]([^'\"]*)['\"]|['\"]prefix['\"]\s*=>\s*['\"]([^'\"]*)['\"]", text):
        out = join_path(out, m.group(1) or m.group(2))
    return out if out != "/" else ""


def _stmt_start(masked: str, i: int) -> int:
    j = i - 1
    depth = 0
    while j >= 0:
        c = masked[j]
        if c in ")]":
            depth += 1
        elif c in "([":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and c in ";{}":
            break
        j -= 1
    return j + 1


def _php_classes(sources: Dict[str, str]) -> Dict[str, Tuple[str, str, str, Lines]]:
    out = {}
    for rel, text in sources.items():
        if not rel.lower().endswith(".php"):
            continue
        for m in re.finditer(r"\bclass\s+(\w+)", text):
            out.setdefault(m.group(1), (rel,) + _prep(text, PHP_LEX))   # type: ignore[assignment]
    return out


def _php_method(cls_info, method: str):
    rel, code, masked, lines = cls_info
    m = re.search(r"function\s+" + re.escape(method) + r"\s*\(", code)
    if not m:
        return None, 0
    pe = match_close(masked, m.end() - 1)
    body, bstart = body_after(code, masked, pe)
    return body, lines.line(bstart)


def _php_ctor_guards(cls_info, method: str) -> List[str]:
    rel, code, masked, lines = cls_info
    out = []
    for m in re.finditer(r"\$this->middleware\s*\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])\s*\)"
                         r"(?:\s*->\s*(only|except)\s*\(\s*(\[[^\]]*\]|['\"][^'\"]*['\"])\s*\))?|"
                         r"new\s+Middleware\s*\(\s*['\"]([^'\"]+)['\"](?:\s*,\s*(only|except)\s*:\s*(\[[^\]]*\]))?", code):
        names = strings_in(m.group(1)) if m.group(1) else [m.group(4)]
        mode = m.group(2) or m.group(5)
        lst = strings_in(m.group(3) or m.group(6) or "")
        if mode == "only" and method not in lst or mode == "except" and method in lst:
            continue
        out += [n for n in names if is_guard(n)]
    return out


def _laravel_files(sources: Dict[str, str]) -> Dict[str, List[Tuple[str, List[str]]]]:
    """Route files that another file loads inside a group: ``Route::middleware('auth')->group(base_path('routes/admin.php'))``
    in bootstrap/app.php or a service provider. {file: [(prefix, middleware) of each place that loads it]}"""
    out: Dict[str, List[Tuple[str, List[str]]]] = {}
    for rel, text in sources.items():
        if not rel.lower().endswith(".php") or "group" not in text or ".php" not in text:
            continue
        code, masked, _ = _prep(text, PHP_LEX)
        for gm in re.finditer(r"->\s*group\s*\(", masked):
            arg = code[gm.end():match_close(masked, gm.end() - 1)]
            fm = re.match(r"\s*(base_path\s*\(|__DIR__\s*\.)\s*['\"]/?([\w./-]+\.php)['\"]", arg)
            if not fm:
                continue
            base = "" if fm.group(1).startswith("base_path") else rel.replace("\\", "/").rpartition("/")[0]
            if fm.group(1).startswith("base_path"):          # the application's folder, which may not be the scanned one
                base = re.split(r"(?:^|/)(?:bootstrap|app|routes)/", rel.replace("\\", "/"))[0]
            target = posixpath.normpath(posixpath.join(base, fm.group(2)))
            head = code[_stmt_start(masked, gm.start()):gm.start()]
            out.setdefault(target, []).append((_php_prefix(head), _php_mw(head)))
    return out


def _laravel(rel: str, text: str, inv: Inventory, classes, loaded=()):
    code, masked, lines = _prep(text, PHP_LEX)
    groups = []   # (start, end, prefix, middleware)
    if loaded:                                               # loaded in several places: only what all of them check counts
        shared = [m for m in loaded[0][1] if all(m in mw for _, mw in loaded[1:])]
        groups.append((0, len(code) + 1, loaded[0][0] if len(loaded) == 1 else "", shared))
    for gm in re.finditer(r"->\s*group\s*\(|Route::group\s*\(", masked):
        po = gm.end() - 1
        pe = match_close(masked, po)
        st = _stmt_start(masked, gm.start())
        head = code[st:po] + code[po:pe][:400]
        fn = re.compile(r"function\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?(?::\s*\??[\w\\|]+\s*)?\{|fn\s*\(").search(masked, po, pe)
        if not fn:
            continue
        groups.append((fn.end(), pe, _php_prefix(head.split("function")[0]), _php_mw(head.split("function")[0])))
    for rm in _PHP_ROUTE.finditer(masked):
        st = _stmt_start(masked, rm.start())
        if not re.match(r"\s*(?:<\?php\s*)?(?:Route::|\$router->|\$route->)", code[st:rm.start() + 8]):
            continue
        po = rm.end() - 1
        pe = match_close(masked, po)
        semi = masked.find(";", pe)
        stmt = code[st:semi if semi > 0 else pe]
        before = code[st:rm.start()]
        args = split_args(code, masked, po + 1, pe - 1)
        verb = rm.group(1).lower()
        if verb == "match" and args:
            verbs = [v.upper() for v in strings_in(code[args[0][0]:args[0][1]])] or ["ANY"]
            args = args[1:]
        else:
            verbs = [verb.upper()]
        if not args:
            continue
        path = literal_at(code, *args[0])
        if path is None:
            continue
        pre = "".join(g[2] for g in groups if g[0] <= rm.start() < g[1])
        mws = [m for g in groups if g[0] <= rm.start() < g[1] for m in g[3]] + _php_mw(before) + _php_mw(code[pe:semi])
        pre = join_path(pre, _php_prefix(before)) if _php_prefix(before) else pre
        public = "withoutMiddleware" if re.search(r"withoutMiddleware\s*\(\s*\[?\s*['\"]auth", stmt) else ""
        guards = [m for m in mws if is_guard(m)]
        if any(m == "guest" for m in mws):
            public = public or "guest middleware"
        htext = code[args[1][0]:args[1][1]] if len(args) > 1 else ""
        ctl, act = None, None
        hm = re.search(r"\[\s*\\?([\w\\]+)::class\s*,\s*['\"](\w+)['\"]\s*\]|['\"]([\w\\]+)@(\w+)['\"]|\\?([\w\\]+)::class", htext)
        if hm:
            ctl = (hm.group(1) or hm.group(3) or hm.group(5)).split("\\")[-1]
            act = hm.group(2) or hm.group(4) or ("__invoke" if verb not in ("resource", "apiresource") else None)
        if verb in ("resource", "apiresource"):
            # ->only([...]) and ['only' => [...]] say the same; both also take a single name or several
            only, exc = (re.search(rf"->\s*{w}\s*\(\s*([^()]*)\)|['\"]{w}['\"]\s*=>\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", stmt)
                         for w in ("only", "except"))
            only, exc = (re.findall(r"['\"](\w+)['\"]", m.group(1) or m.group(2) or "") if m else None for m in (only, exc))
            for action, v, sub in _RESOURCE:
                if verb == "apiresource" and action in ("create", "edit"):
                    continue
                if only and action not in only or exc and action in exc:
                    continue
                info = classes.get(ctl) if ctl else None
                body, bl = _php_method(info, action) if info else (None, 0)
                g2 = guards + (_php_ctor_guards(info, action) if info else [])
                inv.routes.append(Route(v, join_path(pre, path, sub), rel, lines.line(rm.start()), "laravel", "php",
                                        f"{ctl}@{action}", g2, public, body, info[0] if info and body else "", bl,
                                        offset=rm.start()))
            continue
        body, bl, bfile = None, 0, ""
        if ctl and act and ctl in classes:
            body, bl = _php_method(classes[ctl], act)
            bfile = classes[ctl][0] if body else ""
            guards = guards + _php_ctor_guards(classes[ctl], act)
        elif re.search(r"\bfunction\b|\bfn\s*\(", htext):
            body, bstart = body_after(code, masked, args[1][0])
            bl, bfile = (lines.line(bstart), rel) if body else (0, "")
        for v in verbs:
            inv.routes.append(Route(v, join_path(pre, path), rel, lines.line(rm.start()), "laravel", "php",
                                    f"{ctl}@{act}" if ctl else "<closure>", list(guards), public, body, bfile, bl,
                                    mutates=bool(body and MUTATES.search(body)), offset=rm.start()))


def _symfony(rel: str, text: str, inv: Inventory):
    code, masked, lines = _prep(text, PHP_LEX)
    cls = re.search(r"\bclass\s+(\w+)", text)
    if not cls:
        return
    head = text[:cls.start()]
    pm = re.findall(r"(?:#\[Route|@Route)\s*\(\s*(?:path\s*:\s*)?['\"]([^'\"]*)['\"]", head)
    prefix = pm[-1] if pm else ""
    cls_guard = re.findall(r"(?:#\[(?:[^\]]*,\s*)?|@)(?:\w+\\)*(?:IsGranted|Security)\s*\(([^)]*)\)", head)
    for m in re.finditer(r"(?:#\[Route|@Route)\s*\(\s*(?:path\s*:\s*)?['\"]([^'\"]*)['\"]([^\n]*)", text[cls.start():]):
        at = cls.start() + m.start()
        fn = re.compile(r"function\s+(\w+)\s*\(").search(text, at)
        if not fn:
            continue
        block = text[at:fn.start()]
        meths = re.search(r"methods\s*[:=]\s*[\[{]([^\]}]*)[\]}]", m.group(2) + block)
        verbs = [v.upper() for v in strings_in(meths.group(1))] if meths else ["ANY"]
        guards = [g for g in cls_guard + re.findall(r"(?:#\[(?:[^\]]*,\s*)?|@)(?:\w+\\)*(?:IsGranted|Security)\s*\(([^)]*)\)",
                                                    block)]
        guards = ["IsGranted(" + g.strip() + ")" for g in guards]
        pe = match_close(masked, fn.end() - 1)
        body, bstart = body_after(code, masked, pe)
        for v in verbs:
            inv.routes.append(Route(v, join_path(prefix, m.group(1)), rel, lines.line(at), "symfony", "php", fn.group(1),
                                    list(guards), "", body, rel if body else "", lines.line(bstart) if body else 0,
                                    mutates=bool(body and MUTATES.search(body)), offset=at))


def _slim(rel: str, text: str, inv: Inventory):
    code, masked, lines = _prep(text, PHP_LEX)
    for m in _PHP_SLIM.finditer(masked):
        if m.group(1) in ("this", "request", "response", "db", "pdo", "stmt", "client", "http", "cache", "redis"):
            continue
        po = m.end() - 1
        pe = match_close(masked, po)
        args = split_args(code, masked, po + 1, pe - 1)
        if len(args) < 2:
            continue
        path = literal_at(code, *args[0])
        if path is None or not path.startswith("/"):
            continue
        chain = code[pe:masked.find(";", pe) if masked.find(";", pe) > 0 else pe]
        guards = [x.strip() for x in re.findall(r"->\s*add\s*\(\s*([^;]*?)\)\s*(?=->|$)", chain) if is_guard(x)]
        body, bstart = body_after(code, masked, args[1][0]) if re.search(r"\bfunction\b|\bfn\s*\(", code[args[1][0]:args[1][1]]) else (None, 0)
        inv.routes.append(Route(m.group(2).upper().replace("MAP", "ANY"), path, rel, lines.line(m.start()), "slim", "php",
                                "<closure>" if body else code[args[1][0]:args[1][1]].strip()[:40], guards, "", body,
                                rel if body else "", lines.line(bstart) if body else 0, var=m.group(1), offset=m.start()))


_SLIM_CALL = re.compile(r"\$(\w+)\s*->\s*(group|get|post|put|patch|delete|any|map)\s*\(")


def _slim_groups(rel: str, text: str, inv: Inventory):
    """Slim's nested groups: a route takes the paths and the middleware of every group around it."""
    code, masked, lines = _prep(text, PHP_LEX)
    groups: List[Tuple[int, int, str, List[str]]] = []

    def added(at: int) -> List[str]:
        """The guards of ->add(...) after a call that ends at ``at``."""
        out = []
        while True:
            m = re.compile(r"\s*->\s*(\w+)\s*\(").match(masked, at)
            if not m:
                return out
            end = match_close(masked, m.end() - 1)
            arg = code[m.end():end - 1].strip()
            if m.group(1) == "add" and is_guard(arg):
                out.append(arg)
            at = end
    for m in _SLIM_CALL.finditer(masked):
        end = match_close(masked, m.end() - 1)
        args = split_args(code, masked, m.end(), end - 1)
        if m.group(2) == "map" and len(args) > 2:
            verbs, args = [v.upper() for v in strings_in(code[args[0][0]:args[0][1]])], args[1:]
        else:
            verbs = ["ANY" if m.group(2) in ("any", "map") else m.group(2).upper()]
        path = literal_at(code, *args[0]) if len(args) >= 2 else None
        if path is None or path and not path.startswith(("/", "[", "{")):
            continue
        around = [g for g in groups if g[0] < m.start() < g[1]]
        if m.group(2) == "group":
            groups.append((m.start(), end, path, added(end)))
            continue
        handler = code[args[1][0]:args[1][1]].strip()
        inline = bool(re.match(r"(?:static\s+)?(?:function|fn)\b", handler))
        body, start = body_after(code, masked, args[1][0]) if inline else (None, 0)
        guards = [x for g in around for x in g[3]] + added(end)
        for v in verbs or ["ANY"]:
            inv.unjudged.append(Route(v, "".join(g[2] for g in around) + path or "/", rel, lines.line(m.start()), "slim", "php",
                                    "<closure>" if body else re.sub(r"::class\s*\.\s*['\"]:?|::class|['\"]", ":", handler).strip(": ")[:90],
                                    list(guards), "", body, rel if body else "", lines.line(start) if body else 0,
                                    var=m.group(1), offset=m.start()))


def _symfony_access_control(config: Dict[str, str], inv: Inventory):
    for rel, text in config.items():
        if "access_control" not in text:
            continue
        for m in re.finditer(r"path\s*:\s*['\"]?([^,'\"}\s]+)['\"]?\s*,\s*roles\s*:\s*\[?\s*['\"]?(\w+)", text):
            role = m.group(2)
            try:
                pat = re.compile(m.group(1))
            except re.error:
                continue
            if role in ("PUBLIC_ACCESS", "IS_AUTHENTICATED_ANONYMOUSLY"):
                inv.global_public.setdefault("php", []).append((pat, f"access_control {role} ({rel})"))
            else:
                inv.path_guards.append(("php", pat, f"access_control {m.group(1)} {role} ({rel})"))  # type: ignore[attr-defined]


# ==============================================================================================
# Ruby on Rails
# ==============================================================================================
_RB_CLASS = re.compile(r"^([ \t]*)class\s+([\w:]+)\s*<\s*([\w:]+)", re.M)
_RB_FILTER = re.compile(r"^\s*(before_action|before_filter|prepend_before_action|skip_before_action|skip_before_filter|"
                        r"skip_filter)\s+(.+)$", re.M)
_RB_DEF = re.compile(r"^([ \t]*)def\s+(\w+[!?]?)", re.M)
_RB_VERB = {"index": ("GET", ""), "show": ("GET", ":id"), "new": ("GET", "new"), "create": ("POST", ""),
            "edit": ("GET", ":id/edit"), "update": ("PATCH", ":id"), "destroy": ("DELETE", ":id")}


def _rb_names(arg: str) -> Tuple[List[str], str, List[str]]:
    head = re.split(r",\s*(?:only|except|if|unless)\s*:", arg)[0]
    names = re.findall(r":(\w+[!?]?)", head)
    mode, lst = "", []
    m = re.search(r"\b(only|except)\s*:\s*(\[[^\]]*\]|%[iw]\[[^\]]*\]|:\w+[!?]?)", arg)
    if m:
        mode = m.group(1)
        lst = re.findall(r":?(\w+[!?]?)", m.group(2).replace("%i[", "").replace("%w[", ""))
    return names, mode, lst


def _rails(sources: Dict[str, str], inv: Inventory):
    classes: Dict[str, dict] = {}
    for rel, text in sources.items():
        if not rel.endswith("_controller.rb"):
            continue
        code = prepare(text, RB_LEX)[0]
        for cm in _RB_CLASS.finditer(code):
            info = {"rel": rel, "parent": cm.group(3).split("::")[-1], "filters": [], "actions": [], "code": code,
                    "lines": text.split("\n"), "name": cm.group(2)}
            for fm in _RB_FILTER.finditer(code, cm.end()):
                names, mode, lst = _rb_names(fm.group(2))
                info["filters"].append((fm.group(1).startswith("skip"), names, mode, lst))
            private = re.search(r"^\s*(?:private|protected)\s*$", code[cm.end():], re.M)
            limit = cm.end() + private.start() if private else len(code)
            for dm in _RB_DEF.finditer(code, cm.end(), limit):
                info["actions"].append((dm.group(2), code.count("\n", 0, dm.start()) + 1, len(dm.group(1))))
            classes[cm.group(2).split("::")[-1]] = info
    for name, info in classes.items():
        if name == "ApplicationController" and not info["actions"]:
            continue
        chain = []
        cur, seen = name, set()
        while cur in classes and cur not in seen:
            seen.add(cur)
            chain.append(classes[cur])
            cur = classes[cur]["parent"]
        chain.reverse()
        base = "/" + re.sub(r"(?<!^)(?=[A-Z])", "_", re.sub(r"Controller$", "", info["name"].replace("::", "/"))).lower() \
            .replace("/_", "/")
        lines = info["lines"]
        for action, line, indent in info["actions"]:
            active: List[str] = []
            for c in chain:
                for skip, names, mode, lst in c["filters"]:
                    applies = not mode or (mode == "only") == (action in lst)
                    if not applies:
                        continue
                    for n in names:
                        if skip:
                            active = [a for a in active if a != n]
                        elif n not in active:
                            active.append(n)
            guards = [":" + a for a in active if is_guard(a)]
            end = next((i for i in range(line, len(lines)) if re.match(r"^\s{%d}end\b" % indent, lines[i])), len(lines))
            body = "\n".join(lines[line:end])
            verb, sub = _RB_VERB.get(action, ("ANY", action))
            inv.routes.append(Route(verb, join_path(base, sub), info["rel"], line, "rails", "ruby",
                                    f"{info['name']}#{action}", guards, "", body, info["rel"], line + 1,
                                    mutates=bool(MUTATES.search(body) or re.search(r"\.(?:save|update|destroy|create)\b", body)),
                                    var=info["name"]))
    lim = next((r for r, t in sources.items() if re.search(r"rack[-_]attack|Rack::Attack|:lockable", t)), "")
    if lim and not inv.limiter:
        inv.limiter = lim


# ==============================================================================================
# Go
# ==============================================================================================
_GO_VERBS = "GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete|Handle|HandleFunc"
_GO_ROUTE = re.compile(r"(?:\b(\w+)|\))\s*\.\s*(" + _GO_VERBS + r")\s*\(")
_GO_NEST = re.compile(r"(?:\b(\w+)|\))\s*\.\s*(Route|Group|Party|Mount)\s*\(")
_GO_ASSIGN = re.compile(r"\b(\w+)\s*:?=\s*(\w+)\s*\.\s*(Group|With|PathPrefix|Party|Route)\s*\(")
_GO_USE = re.compile(r"\b(\w+)\s*\.\s*Use\s*\(")
_GO_FUNC = re.compile(r"\bfunc\s+(?:\(\s*\w+\s+\*?[\w\[\]]+\s*\)\s*)?(\w+)\s*\(")
_GO_ROUTER_TYPE = re.compile(r"Router|Group|Engine|Echo|Mux|\bApp\b|Macaron|Party", re.I)
# a middleware whose body refuses the caller, whatever its name
_GO_REFUSES = re.compile(r"StatusUnauthorized|StatusForbidden|\b40[13]\b|ErrUnauthorized|ErrForbidden")


class _GoFile:
    """One Go file: where routers are nested, assigned, given middleware and passed to functions."""

    def __init__(self, rel: str, prep):
        self.rel = rel
        self.code, self.masked, self.lines = prep
        self.funcs: List[Tuple[str, int, int, List[str]]] = []      # name, body start, end, router parameters by position
        self.scopes: List[dict] = []
        self.assigns: List[dict] = []
        self.uses: List[Tuple[str, int, str]] = []
        self.mounts: List[Tuple[str, int, str, str]] = []            # router, offset, prefix, what is mounted

    def args(self, open_paren: int) -> Tuple[List[Tuple[int, int]], int]:
        end = match_close(self.masked, open_paren)
        return split_args(self.code, self.masked, open_paren + 1, end - 1), end


class _GoRouters:
    def __init__(self, files: Dict[str, tuple], bodies: Dict[str, Tuple[str, str, int]]):
        self.bodies = bodies
        self.files = {rel: _GoFile(rel, prep) for rel, prep in files.items()}
        for f in self.files.values():
            self._scan(f)
        self.calls: Dict[str, List[Tuple[_GoFile, int, List[Tuple[int, int]]]]] = {}
        names = {fn[0] for f in self.files.values() for fn in f.funcs if any(fn[3])}
        for f in self.files.values():
            for m in re.finditer(r"\b(\w+)\s*\(", f.masked):
                if m.group(1) in names and not re.search(r"\bfunc\s+(?:\([^)]*\)\s*)?$", f.masked[max(0, m.start() - 80):m.start()]):
                    self.calls.setdefault(m.group(1), []).append((f, m.start(), f.args(m.end() - 1)[0]))

    def is_guard(self, text: str) -> bool:
        if text.startswith("func"):
            return bool(BODY_AUTH.search(text) or _GO_REFUSES.search(text))
        if is_guard(text):
            return True
        name = re.match(r"(?:\w+\.)*(\w+)", text)
        body = self.bodies.get(name.group(1)) if name else None
        return bool(body and _GO_REFUSES.search(body[1]) and re.search(r"http\.Handler|HandlerFunc|gin\.|echo\.|fiber\.", body[1]))

    def receiver(self, f: _GoFile, m) -> Tuple[Optional[str], List[str]]:
        """The router variable a call hangs off, and the guards of ``r.With(auth).Get(...)`` between."""
        if m.group(1):
            return m.group(1), []
        i, depth = m.start(), 0
        while i >= 0:
            depth += {")": 1, "(": -1}.get(f.masked[i], 0)
            if depth == 0:
                break
            i -= 1
        w = re.search(r"\b(\w+)\s*\.\s*With\s*$", f.masked[max(0, i - 80):i])
        if not w:
            return None, []
        return w.group(1), [f.code[a:b].strip() for a, b in f.args(i)[0] if self.is_guard(f.code[a:b].strip())]

    def _scan(self, f: _GoFile):
        code, masked = f.code, f.masked
        for m in _GO_FUNC.finditer(masked):
            params, pe = f.args(m.end() - 1)
            brace = masked.find("{", pe)
            if brace < 0:
                continue
            texts = [code[a:b].split() for a, b in params]
            names = [t[0] if len(t) > 1 and _GO_ROUTER_TYPE.search(" ".join(t[1:])) else "" for t in texts]
            f.funcs.append((m.group(1), brace, match_close(masked, brace), names))
        for m in _GO_NEST.finditer(masked):
            var, chain = self.receiver(f, m)
            if var is None:
                continue
            args, _end = f.args(m.end() - 1)
            texts = [code[a:b].strip() for a, b in args]
            prefix = (literal_at(code, *args[0]) or "") if args else ""
            if m.group(2) == "Mount":
                if len(args) > 1:
                    f.mounts.append((var, m.start(), prefix, texts[1]))
                continue
            k = next((i for i, t in enumerate(texts) if t.startswith("func")), None)
            if k is None:
                continue
            po = masked.index("(", args[k][0])
            param = re.match(r"\s*(\w+)\s+\S", code[po + 1:match_close(masked, po) - 1])
            brace = masked.find("{", match_close(masked, po))
            if brace < 0:
                continue
            guards = chain + [t for i, t in enumerate(texts) if i != k and not (i == 0 and prefix) and self.is_guard(t)]
            f.scopes.append({"start": brace, "end": match_close(masked, brace), "parent": var, "at": m.start(),
                             "prefix": prefix, "guards": guards, "param": param.group(1) if param else None})
        for m in _GO_ASSIGN.finditer(masked):
            args, end = f.args(m.end() - 1)
            texts = [code[a:b].strip() for a, b in args]
            if any(t.startswith("func") for t in texts):
                continue
            prefix = (literal_at(code, *args[0]) or "") if args else ""
            f.assigns.append({"var": m.group(1), "at": m.start(), "parent": m.group(2), "prefix": prefix,
                              "guards": [t for t in texts[1 if prefix else 0:] if self.is_guard(t)]})
        for m in _GO_USE.finditer(masked):
            for a, b in f.args(m.end() - 1)[0]:
                t = code[a:b].strip()
                if self.is_guard(t):
                    f.uses.append((m.group(1), m.start(), t if len(t) < 80 else t.split("(")[0]))

    @staticmethod
    def _scope(f: _GoFile, var: str, at: int) -> Optional[dict]:
        inside = [s for s in f.scopes if s["start"] < at < s["end"] and (
            s["param"] == var or s["param"] is None and s["parent"] == var)]
        return max(inside, key=lambda s: s["start"]) if inside else None

    def resolve(self, f: _GoFile, var: str, at: int, depth: int = 0) -> Tuple[str, List[str]]:
        """(path prefix, guards) of the router ``var`` at an offset: from the blocks it is nested in,
        what it was assigned from, ``Use`` before the offset, and, for a parameter, every caller."""
        if depth > 8:
            return "", []
        s = self._scope(f, var, at)
        fn = next((x for x in f.funcs if x[1] < at < x[2]), None)
        begin = s["start"] if s else fn[1] if fn else 0
        made = [a for a in f.assigns if a["var"] == var and begin <= a["at"] < at and self._scope(f, var, a["at"]) is s]
        since = made[-1]["at"] if made else begin
        uses = [g for v, off, g in f.uses if v == var and since <= off < at and self._scope(f, var, off) is s and
                (fn is None or fn[1] < off < fn[2])]
        if made:
            a = made[-1]
            base, guards = self.resolve(f, a["parent"], a["at"], depth + 1)
            return _go_join(base, a["prefix"]), guards + a["guards"] + uses
        if s:
            base, guards = self.resolve(f, s["parent"], s["at"], depth + 1)
            return _go_join(base, s["prefix"]), guards + s["guards"] + uses
        if fn and var in fn[3]:
            sites = [self.resolve_expr(g, args[fn[3].index(var)], off, depth + 1)
                     for g, off, args in self.calls.get(fn[0], []) if len(args) == len(fn[3])]
            if sites:                                        # guarded only if every caller guards it
                return sites[0][0], (sites[0][1] if all(x[1] for x in sites) else []) + uses
        for g in ([f] if not fn else self.files.values()):    # r.Mount("/admin", adminRouter()) / Mount("/x", sub)
            for parent, off, prefix, what in g.mounts:
                if (g is f and what == var and (fn is None or fn[1] < off < fn[2])) or \
                        (fn and re.match(r"(?:\w+\.|\w+\{\}\.)*" + re.escape(fn[0]) + r"\(", what)):
                    base, guards = self.resolve(g, parent, off, depth + 1)
                    return _go_join(base, prefix), guards + uses
        return "", uses

    def resolve_expr(self, f: _GoFile, span: Tuple[int, int], at: int, depth: int) -> Tuple[str, List[str]]:
        text = f.code[span[0]:span[1]].strip()
        if re.fullmatch(r"&?\w+", text):
            return self.resolve(f, text.lstrip("&"), at, depth)
        m = re.match(r"(\w+)\s*\.\s*(?:Group|With|PathPrefix|Party)\s*\(", text)
        if not m:
            return "", []
        args = f.args(f.masked.index("(", span[0] + m.end() - 1))[0]
        prefix = (literal_at(f.code, *args[0]) or "") if args else ""
        base, guards = self.resolve(f, m.group(1), at, depth)
        texts = [f.code[a:b].strip() for a, b in args[1 if prefix else 0:]]
        return _go_join(base, prefix), guards + [t for t in texts if self.is_guard(t)]


def _go_join(a: str, b: str) -> str:
    return join_path(a, b) if a and b else a or b


def _go(sources: Dict[str, str], inv: Inventory):
    files = {}
    for rel, text in sources.items():
        if rel.endswith(".go") and re.search(r"\.(?:" + _GO_VERBS + r"|Group|Route|Mount|Use)\s*\(", text):
            files[rel] = _prep(text, GO_LEX)
    funcs: Dict[str, Tuple[str, str, int]] = {}
    for rel, text in sources.items():
        if not rel.endswith(".go"):
            continue
        code, masked, lines = files.get(rel) or _prep(text, GO_LEX)
        for fm in _GO_FUNC.finditer(masked):
            pe = match_close(masked, fm.end() - 1)
            body, bs = body_after(code, masked, pe)
            if body:
                funcs.setdefault(fm.group(1), (rel, body, lines.line(bs)))
    routers = _GoRouters(files, funcs)
    for rel, f in routers.files.items():
        code, masked, lines = f.code, f.masked, f.lines
        for rm in _GO_ROUTE.finditer(masked):
            var, chain_guards = routers.receiver(f, rm)
            if var is None:
                continue
            args, pe = f.args(rm.end() - 1)
            if len(args) < 2:
                continue
            path = literal_at(code, *args[0])
            into = inv.routes
            if path is None or not (path.startswith("/") or path == "" and rm.group(2).isupper()):
                into = inv.unjudged
                # gin joins a path without a slash to its group: oauth.POST("signin", ...)
                if not path or not rm.group(2).isupper() or not re.match(r"[\w:*][\w:*./-]*$", path) or \
                        not routers.resolve(f, var, rm.start())[0]:
                    continue
            verb = rm.group(2).upper()
            mm = re.match(r"\s*\.\s*Methods\s*\(([^)]*)\)", code[pe:pe + 80])
            if verb in ("HANDLE", "HANDLEFUNC", "ANY"):
                verb = (strings_in(mm.group(1)) or ["ANY"])[0].upper() if mm else "ANY"
            mids = [code[a:b].strip() for a, b in args[1:-1]]
            htext = code[args[-1][0]:args[-1][1]].strip()
            guards = chain_guards + [m for m in mids if routers.is_guard(m)]
            wrap = re.match(r"([\w.]+)\s*\((.+)\)$", htext, re.S)
            while wrap and routers.is_guard(wrap.group(1)):
                guards.append(wrap.group(1))
                htext = wrap.group(2).strip()
                wrap = re.match(r"([\w.]+)\s*\((.+)\)$", htext, re.S)
            prefix, inherited = routers.resolve(f, var, rm.start())
            guards = inherited + guards
            body, bl, bfile = None, 0, ""
            hname = (re.findall(r"[\w.]+", htext.split("(")[-1]) or [htext[:40]])[0] if "(" in htext and \
                not htext.startswith("func") else htext[:40]
            if htext.startswith("func"):
                body, bs = body_after(code, masked, match_close(masked, masked.find("(", args[-1][0])))
                bl, bfile, hname = lines.line(bs), rel, "<func>"
            else:
                h = funcs.get(htext.split(".")[-1])
                if h:
                    bfile, body, bl = h
            into.append(Route(verb, join_path(prefix, path), rel, lines.line(rm.start()), "go", "go", hname, guards, "",
                                    body, bfile, bl, mutates=bool(body and MUTATES.search(body)), var=var, offset=rm.start()))


def extract(sources: Dict[str, str], config: Dict[str, str], inv: Inventory):
    classes = loaded = None
    for rel, text in sources.items():
        low = rel.lower()
        if low.endswith(".java") or low.endswith(".kt"):
            _java(rel, text, inv)
        elif low.endswith(".cs"):
            _csharp(rel, text, inv)
        elif low.endswith(".php"):
            if re.search(r"Route::|\$router->(?:get|post)", text):
                classes = classes if classes is not None else _php_classes(sources)
                loaded = loaded if loaded is not None else _laravel_files(sources)
                _laravel(rel, text, inv, classes, loaded.get(rel.replace("\\", "/"), ()))
            if re.search(r"#\[Route\s*\(|@Route\s*\(", text):
                _symfony(rel, text, inv)
            if "RouteCollector" in text and re.search(r"->\s*group\s*\(", text):
                _slim_groups(rel, text, inv)
            if re.search(r"\$app\s*->\s*(?:get|post|put|delete|patch)\s*\(\s*['\"]/", text):
                _slim(rel, text, inv)
    _rails(sources, inv)
    _go(sources, inv)
    _symfony_access_control(config, inv)
    lim = next((r for r, t in sources.items() if r.lower().endswith((".java", ".cs", ".php", ".go", ".kt")) and
                re.search(r"bucket4j|Bucket4j|resilience4j\.ratelimiter|AddRateLimiter|EnableRateLimiting|RequireRateLimiting|"
                          r"MaxFailedAccessAttempts|lockoutOnFailure\s*:\s*true|ThrottleRequests|throttle:|RateLimiter::|"
                          r"tollbooth|x/time/rate|ulule/limiter|LoginThrottl", t)), "")
    if not lim:
        lim = next((r for r, t in {**sources, **config}.items() if re.search(r"throttle:|ThrottleRequests|limit_req|"
                                                                            r"login_throttling|RateLimiter", t)), "")
    if lim and not inv.limiter:
        inv.limiter = lim
