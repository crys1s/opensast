"""Routes in Python: Flask (and Flask-RESTful), FastAPI, Django and Django REST framework."""
from __future__ import annotations

import ast
import posixpath
import re
from typing import Dict, List, Optional, Tuple

from .model import Inventory, Route, is_guard, join_path, MUTATES, refuses_strangers, turns_away, ABOUT_CALLER, NOT_ABOUT_CALLER

_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
_VIEWSET_ACTIONS = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT", "partial_update": "PATCH",
                    "destroy": "DELETE"}
_MODEL_VIEWSET = re.compile(r"ModelViewSet|(?:Create|Update|Destroy)ModelMixin|(?:ListCreate|RetrieveUpdate\w*|"
                            r"RetrieveDestroy|Create|Update|Destroy)APIView")
_DRF_BASE = re.compile(r"APIView|ViewSet|GenericAPIView|GenericViewSet")


def _name(node) -> str:
    try:
        return ast.unparse(node)
    except Exception:   # pragma: no cover - very old Python
        return ""


def _str(node) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _strings(node) -> List[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [s for s in (_str(e) for e in node.elts) if s]
    s = _str(node)
    return [s] if s else []


def _depends(node) -> List[str]:
    """Names inside Depends(...)/Security(...) anywhere in node."""
    out = []
    for c in ast.walk(node) if node is not None else []:
        if isinstance(c, ast.Call) and _name(c.func).split(".")[-1] in ("Depends", "Security") and c.args:
            out.append(_name(c.args[0]))
    return out


class _Mod:
    def __init__(self, rel: str, text: str, tree: ast.Module):
        self.rel, self.text, self.tree = rel, text, tree
        self.lines = text.split("\n")
        self.defs: Dict[str, ast.AST] = {}
        self.imports: Dict[str, Tuple[str, str]] = {}    # local name -> (module, attr or "")
        self.turns_away: set = set()                     # functions of the project that answer 401 or 403
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.defs[n.name] = n
            elif isinstance(n, ast.ImportFrom):
                mod = ("." * n.level) + (n.module or "")
                for a in n.names:
                    self.imports[a.asname or a.name] = (mod, a.name)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    self.imports[a.asname or a.name.split(".")[0]] = (a.name, "")
        self.fastapi = "fastapi" in text
        self.mods: Dict[str, "_Mod"] = {}
        self.values: Dict[str, ast.AST] = {}             # NAME = value at the top of the module
        for n in tree.body:
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if isinstance(t, ast.Name):
                        self.values[t.id] = n.value

    def depends(self, node, depth: int = 0) -> List[str]:
        """Names inside ``Depends(...)``, also behind a name: ``_auth = [Depends(require_auth)]`` and
        ``CurrentUser = Annotated[User, Depends(get_current_user)]``, in this module or one it imports from."""
        out = _depends(node)
        if node is None or depth > 3:
            return out
        for c in ast.walk(node):
            if isinstance(c, ast.Name):
                if c.id in self.values:
                    out += self.depends(self.values[c.id], depth + 1)
                elif c.id in self.imports and self.mods:
                    m, attr = self.imports[c.id]
                    f = _module_file(self.mods, self.rel, m) if attr else None
                    if f and f != self.rel and attr in self.mods[f].values:
                        out += self.mods[f].depends(self.mods[f].values[attr], depth + 1)
                    elif f and f != self.rel and attr in self.mods[f].imports:       # re-exported by the package
                        out += self.mods[f].depends(ast.Name(attr), depth + 1)
        return list(dict.fromkeys(out))

    def guards_with(self, name: str) -> bool:
        """A dependency that checks the caller: its name says so, or its body answers 401 or 403."""
        return is_guard(name) or name.split(".")[-1] in self.turns_away

    def body(self, fn) -> Tuple[Optional[str], int]:
        if not getattr(fn, "body", None):
            return None, 0
        start = fn.body[0].lineno
        end = getattr(fn, "end_lineno", None) or start
        return "\n".join(self.lines[start - 1:end]), start


def _module_file(mods: Dict[str, "_Mod"], rel: str, mod: str, attr: str = "") -> Optional[str]:
    """The file a module reference in rel points at: '.views' -> sibling views.py, 'app.views' -> app/views.py."""
    here = posixpath.dirname(rel)
    if mod.startswith("."):
        dots = len(mod) - len(mod.lstrip("."))
        base = here
        for _ in range(dots - 1):
            base = posixpath.dirname(base)
        parts = [p for p in mod.lstrip(".").split(".") if p]
        cands = [posixpath.join(base, *parts)] if parts else [base]
    else:
        parts = mod.split(".")
        cands = [posixpath.join(*parts)]
    out = []
    for c in cands:
        if attr:
            out += [posixpath.join(c, attr) + ".py", posixpath.join(c, attr, "__init__.py")]
        out += [c + ".py", posixpath.join(c, "__init__.py")]
    for c in out:
        for r in mods:
            if r == c or r.endswith("/" + c):
                return r
    return None


def _decorator_guards(decos) -> Tuple[List[str], str]:
    guards, public = [], ""
    for d in decos:
        t = _name(d.func if isinstance(d, ast.Call) else d)
        full = _name(d)
        if re.search(r"login_not_required|public_route|\bpublic\b|allow_anonymous|csrf_exempt", t):
            if "csrf" not in t:
                public = "@" + t
        elif t.endswith("method_decorator") and isinstance(d, ast.Call) and d.args:
            inner = _name(d.args[0])
            if is_guard(inner):
                guards.append("@" + inner)
        elif is_guard(t) or (t.endswith(("permission_classes", "api_view")) and is_guard(full)):
            guards.append("@" + t)
    return guards, public


def _function_methods(fn) -> Tuple[List[str], bool]:
    """Django function view: methods from require_POST/require_http_methods/api_view."""
    for d in fn.decorator_list:
        t = _name(d.func if isinstance(d, ast.Call) else d).split(".")[-1]
        if t in ("require_POST", "require_GET", "require_safe"):
            return (["POST"] if t == "require_POST" else ["GET"]), True
        if t in ("require_http_methods", "api_view") and isinstance(d, ast.Call) and d.args:
            ms = [m.upper() for m in _strings(d.args[0])]
            if ms:
                return ms, True
        if t == "api_view":
            return ["GET"], True
    return ["ANY"], False


def _class_info(cls: ast.ClassDef) -> Tuple[List[str], str, Dict[str, ast.AST], List[str]]:
    guards, public = _decorator_guards(cls.decorator_list)
    bases = [_name(b) for b in cls.bases]
    guards += [b for b in bases if is_guard(b)]
    methods: Dict[str, ast.AST] = {}
    for n in cls.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            methods[n.name] = n
            if n.name == "dispatch":
                g, _p = _decorator_guards(n.decorator_list)
                guards += g
        elif isinstance(n, ast.Assign) and any(_name(t) in ("permission_classes", "login_url") for t in n.targets):
            if any(_name(t) == "permission_classes" for t in n.targets):
                vals = [_name(e) for e in getattr(n.value, "elts", [n.value])]
                if any(re.search(r"AllowAny", v) for v in vals):
                    public = "permission_classes = [AllowAny]"
                guards += [v for v in vals if is_guard(v)]
    return guards, public, methods, bases


def _class_routes(mod: _Mod, cls: ast.ClassDef, path: str, line: int, fw: str, extra_guards: List[str],
                  viewset: bool = False) -> List[Route]:
    guards, public, methods, bases = _class_info(cls)
    guards += extra_guards
    out = []
    if viewset or any("ViewSet" in b for b in bases):
        acts = dict((m, _VIEWSET_ACTIONS[m]) for m in methods if m in _VIEWSET_ACTIONS)
        if any(_MODEL_VIEWSET.search(b) for b in bases):
            acts = dict(_VIEWSET_ACTIONS, **acts)
        if any("ReadOnly" in b for b in bases):              # ReadOnlyModelViewSet: list and retrieve, unless written out
            acts = {k: v for k, v in acts.items() if k in methods or k in ("list", "retrieve")}
        for name, verb in acts.items():
            p = join_path(path, ":pk") if name in ("retrieve", "update", "partial_update", "destroy") else path
            fn = methods.get(name)
            body, bl = mod.body(fn) if fn else (None, 0)
            g, pub = _decorator_guards(fn.decorator_list) if fn else ([], "")
            out.append(Route(verb, p, mod.rel, line, fw, "python", f"{cls.name}.{name}", guards + g, pub or public,
                             body if fn else _name(cls), mod.rel, bl or cls.lineno, var=cls.name))
        for name, fn in methods.items():
            for d in fn.decorator_list:
                if isinstance(d, ast.Call) and _name(d.func).split(".")[-1] == "action":
                    ms = [m.upper() for m in _strings(_kw(d, "methods") or ast.Constant("get"))] or ["GET"]
                    detail = _kw(d, "detail")
                    sub = join_path(path, ":pk", name) if isinstance(detail, ast.Constant) and detail.value else join_path(path, name)
                    body, bl = mod.body(fn)
                    g, pub = _decorator_guards(fn.decorator_list)
                    for m in ms:
                        out.append(Route(m, sub, mod.rel, line, fw, "python", f"{cls.name}.{name}", guards + g,
                                         pub or public, body, mod.rel, bl, var=cls.name))
        return out
    verbs = [v for v in _VERBS if v in methods]
    if not verbs and any(_MODEL_VIEWSET.search(b) for b in bases):
        verbs = ["post", "put", "delete"]
    for v in verbs or ["get"]:
        fn = methods.get(v)
        body, bl = mod.body(fn) if fn else (None, 0)
        g, pub = _decorator_guards(fn.decorator_list) if fn else ([], "")
        out.append(Route(v.upper(), path, mod.rel, line, fw, "python", f"{cls.name}.{v}", guards + g, pub or public,
                         body if fn else _name(cls), mod.rel, bl or cls.lineno, var=cls.name))
    return out


def _flask_fastapi(mod: _Mod, inv: Inventory, routers: Dict[Tuple[str, str], dict], mods_all=None):
    fw = "fastapi" if mod.fastapi else "flask"
    for node in ast.walk(mod.tree):
        # router objects: APIRouter(prefix=..., dependencies=[...]), Blueprint(..., url_prefix=...)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and len(node.targets) == 1:
            ctor = _name(node.value.func).split(".")[-1]
            if ctor in ("APIRouter", "Blueprint", "FastAPI", "Flask"):
                pre = _str(_kw(node.value, "prefix") or _kw(node.value, "url_prefix") or ast.Constant(None)) or ""
                deps = [d for d in mod.depends(_kw(node.value, "dependencies")) if mod.guards_with(d)]
                routers[(mod.rel, _name(node.targets[0]))] = {"prefix": pre, "guards": deps, "app": ctor in ("FastAPI", "Flask")}
        if isinstance(node, ast.Call) and _name(node.func).endswith(("include_router", "register_blueprint")) and node.args:
            target = _name(node.args[0])
            pre = _str(_kw(node, "prefix") or _kw(node, "url_prefix") or ast.Constant(None)) or ""
            deps = [d for d in mod.depends(_kw(node, "dependencies")) if mod.guards_with(d)]
            inv.py_mounts.append((mod.rel, target, pre, deps))      # type: ignore[attr-defined]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                node.func.attr in ("add_get", "add_post", "add_put", "add_patch", "add_delete", "add_route", "add_view"):
            args = node.args
            if node.func.attr == "add_route" and len(args) >= 3:
                verb, path, view = (_str(args[0]) or "ANY").upper().replace("*", "ANY"), _str(args[1]), args[2]
            elif len(args) >= 2:
                verb, path, view = node.func.attr[4:].upper().replace("VIEW", "ANY"), _str(args[0]), args[1]
            else:
                continue
            if path is not None:
                ref = _name(view)
                found = _resolve_view(mod, mods_all, view) if mods_all is not None else None
                body, bl, bfile, g = None, 0, "", []
                if found and isinstance(found[1], (ast.FunctionDef, ast.AsyncFunctionDef)):
                    body, bl = found[0].body(found[1])
                    bfile = found[0].rel
                    g, _p = _decorator_guards(found[1].decorator_list)
                inv.routes.append(Route(verb, path, mod.rel, node.lineno, "aiohttp", "python", ref, g, "", body, bfile, bl,
                                        mutates=bool(body and MUTATES.search(body))))
        if isinstance(node, ast.Call) and _name(node.func).endswith("add_resource") and len(node.args) >= 2:
            cls = mod.defs.get(_name(node.args[0]))
            path = _str(node.args[1])
            if isinstance(cls, ast.ClassDef) and path:
                inv.routes.extend(_class_routes(mod, cls, path, node.lineno, "flask-restful", []))
        if isinstance(node, ast.Call) and _name(node.func).endswith("add_url_rule") and node.args:
            path = _str(node.args[0])
            view = _kw(node, "view_func") or (node.args[2] if len(node.args) > 2 else None)
            fn = mod.defs.get(_name(view)) if view is not None else None
            if path and isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ms = [m.upper() for m in _strings(_kw(node, "methods"))] or ["GET"]
                g, pub = _decorator_guards(fn.decorator_list)
                body, bl = mod.body(fn)
                for m in ms:
                    inv.routes.append(Route(m, path, mod.rel, node.lineno, fw, "python", fn.name, g, pub, body, mod.rel, bl,
                                            var=_name(node.func).rsplit(".", 1)[0]))
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in node.decorator_list:
            if not isinstance(d, ast.Call) or not isinstance(d.func, ast.Attribute):
                continue
            verb = d.func.attr
            if verb not in _VERBS + ("route", "api_route", "websocket"):
                continue
            path = _str(d.args[0]) if d.args else _str(_kw(d, "path") or _kw(d, "rule") or ast.Constant(None))
            if path is None or not path.startswith("/") and path != "":
                continue
            var = _name(d.func.value)
            if verb in ("route", "api_route"):
                ms = [m.upper() for m in _strings(_kw(d, "methods"))] or ["GET"]
            else:
                ms = ["GET" if verb == "websocket" else verb.upper()]
            others = [x for x in node.decorator_list if x is not d]
            g, pub = _decorator_guards(others)
            g += [x for x in mod.depends(_kw(d, "dependencies")) if mod.guards_with(x)]
            args = node.args
            for a, default in zip(args.args[len(args.args) - len(args.defaults):], args.defaults):
                g += [x for x in mod.depends(default) if mod.guards_with(x)]
            for a in args.args + args.kwonlyargs:
                if a.annotation is not None:
                    g += [x for x in mod.depends(a.annotation) if mod.guards_with(x)]
            for default in args.kw_defaults:
                g += [x for x in mod.depends(default) if mod.guards_with(x)]
            body, bl = mod.body(node)
            for m in ms:
                inv.routes.append(Route(m, path or "/", mod.rel, d.lineno, fw, "python", node.name, list(g), pub, body,
                                        mod.rel, bl, var=var))
        # Flask before_request hooks that check the caller guard the whole app or blueprint
        for d in node.decorator_list:
            t = _name(d.func if isinstance(d, ast.Call) else d)
            if t.endswith(".middleware") and isinstance(d, ast.Call) and d.args and _str(d.args[0]) == "http":
                body, _ = mod.body(node)                     # Starlette and FastAPI: runs before every route
                if refuses_strangers(body):
                    inv.py_hooks.append((mod.rel, "*", f"@{t}('http') {node.name}"))   # type: ignore[attr-defined]
            if t.endswith(".before_request") or t.endswith(".before_app_request"):
                body, _ = mod.body(node)
                from .model import BODY_AUTH
                if body and BODY_AUTH.search(body) and re.search(r"redirect|abort|return|raise", body):
                    inv.py_hooks.append((mod.rel, t.rsplit(".", 1)[0], f"@{t} {node.name}"))   # type: ignore[attr-defined]


def _django_urls(mod: _Mod, mods: Dict[str, _Mod], inv: Inventory, includes: List[Tuple[str, str, str]]):
    for node in ast.walk(mod.tree):
        if not isinstance(node, ast.Call):
            continue
        fname = _name(node.func).split(".")[-1]
        if fname == "register" and len(node.args) >= 2 and _str(node.args[0]) is not None:
            cls = _resolve_view(mod, mods, node.args[1])
            if cls is not None and isinstance(cls[1], ast.ClassDef):
                path = join_path(_str(node.args[0]).strip("^$"))
                inv.routes.extend(_class_routes(cls[0], cls[1], path, node.lineno, "drf", [], viewset=True))
            continue
        if fname not in ("path", "re_path", "url") or len(node.args) < 2:
            continue
        route = _str(node.args[0])
        if route is None:
            continue
        view = node.args[1]
        if isinstance(view, ast.Call) and _name(view.func).split(".")[-1] == "include":
            target = _str(view.args[0]) if view.args else None
            if target is None and view.args and isinstance(view.args[0], ast.Tuple) and view.args[0].elts:
                target = _str(view.args[0].elts[0])
            if target:
                f = _module_file(mods, mod.rel, target)
                if f:
                    includes.append((mod.rel, route, f))
            continue
        if _name(view).endswith((".urls", "site.urls")):
            continue
        wrappers = []
        while isinstance(view, ast.Call) and _name(view.func).split(".")[-1] != "as_view" and view.args:
            w = _name(view.func)
            if is_guard(w):
                wrappers.append(w + "()")
            view = view.args[0]
        if isinstance(view, ast.Call) and _name(view.func).endswith("as_view"):
            view = view.func.value
        found = _resolve_view(mod, mods, view)
        path = join_path(re.sub(r"\(\?P<(\w+)>[^)]*\)", r"<\1>", route.strip("^$")))
        if found is None:
            inv.routes.append(Route("ANY", path, mod.rel, node.lineno, "django", "python", _name(view), wrappers))
            continue
        vm, vdef = found
        if isinstance(vdef, ast.ClassDef):
            inv.routes.extend(_class_routes(vm, vdef, path, node.lineno, "django", wrappers))
        else:
            g, pub = _decorator_guards(vdef.decorator_list)
            ms, _explicit = _function_methods(vdef)
            body, bl = vm.body(vdef)
            for m in ms:
                inv.routes.append(Route(m, path, mod.rel, node.lineno, "django", "python", vdef.name, g + wrappers, pub,
                                        body, vm.rel, bl, mutates=bool(body and MUTATES.search(body)),
                                        var="drf" if any("api_view" in x for x in g) else ""))


def _resolve_view(mod: _Mod, mods: Dict[str, _Mod], node) -> Optional[Tuple[_Mod, ast.AST]]:
    ref = _name(node)
    parts = ref.split(".")
    name = parts[-1]
    if len(parts) == 1:
        if name in mod.defs:
            return mod, mod.defs[name]
        if name in mod.imports:
            m, attr = mod.imports[name]
            f = _module_file(mods, mod.rel, m)
            if f and attr in mods[f].defs:
                return mods[f], mods[f].defs[attr]
    else:
        head = parts[0]
        if head in mod.imports:
            m, attr = mod.imports[head]
            f = _module_file(mods, mod.rel, m, attr)
            if f and name in mods[f].defs:
                return mods[f], mods[f].defs[name]
    here = posixpath.dirname(mod.rel)
    cands = [(m, m.defs[name]) for m in mods.values() if name in m.defs]
    near = [c for c in cands if posixpath.dirname(c[0].rel) == here]
    if near:
        return near[0]
    return cands[0] if len(cands) == 1 else None


_REFUSES = re.compile(r"return\s+[\w.]+\((?:[^()]|\([^()]*\))*?\b40[13]\s*,?\s*\)|return\s+(?:redirect|HttpResponseRedirect)\([^\n]*login", re.I)
_ONLY_UNDER = re.compile(r"if\s+not\s+request\.path(?:_info)?\.startswith\(\s*['\"]([^'\"]+)['\"]\s*\)\s*:\s*\n\s*return\b")


def _django_middleware(mods: Dict[str, _Mod], routes: List[Route]):
    """A middleware class of the project, listed in MIDDLEWARE, that answers 401 or 403 or sends the caller to the login page."""
    listed = {n for m in mods.values() if "MIDDLEWARE" in m.text
              for block in re.findall(r"\bMIDDLEWARE(?:_CLASSES)?\s*\+?=\s*[\[(]([^\])]*)", m.text)
              for n in re.findall(r"['\"][\w.]+\.(\w+)['\"]", block)}
    for m in mods.values():
        for n in m.tree.body:
            if not isinstance(n, ast.ClassDef) or n.name not in listed:
                continue
            body = "\n".join(m.lines[n.lineno - 1:n.end_lineno])
            if not (refuses_strangers(body) or _REFUSES.search(body) and ABOUT_CALLER.search(body) and not NOT_ABOUT_CALLER.search(n.name)):
                continue
            only = _ONLY_UNDER.search(body)
            for r in routes:
                if r.framework in ("django", "drf") and (only is None or r.path.startswith(only.group(1))):
                    r.guards.append(f"{n.name} ({m.rel})")


def _django_globals(mods: Dict[str, _Mod], inv: Inventory):
    for m in mods.values():
        if "MIDDLEWARE" in m.text and re.search(r"LoginRequiredMiddleware|login_required_middleware|"
                                                r"LoginRequired\w*Middleware", m.text):
            inv.global_guards["django"] = f"LoginRequiredMiddleware ({m.rel})"
        dm = re.search(r"DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)", m.text)
        own = dm is not None and re.search(r"['\"][\w.]*[Pp]ermission\w*(?:\.\w+)*['\"]", dm.group(1)) and \
            not re.search(r"AllowAny|rest_framework\.permissions\.IsAuthenticatedOrReadOnly", dm.group(1))   # the project's own class
        if dm and (own or re.search(r"IsAuthenticated\b|IsAdminUser|DjangoModelPermissions", dm.group(1))):
            inv.global_guards["drf"] = f"DEFAULT_PERMISSION_CLASSES ({m.rel})"


def extract(sources: Dict[str, str], inv: Inventory):
    mods: Dict[str, _Mod] = {}
    for rel, text in sources.items():
        if not rel.endswith(".py"):
            continue
        if not re.search(r"\.route\(|\.(?:get|post|put|patch|delete|api_route)\(|urlpatterns|add_resource|add_url_rule|\.add_\w+\(|"
                         r"APIRouter|Blueprint|View\b|ViewSet|APIView|def\s+(?:get|post)\s*\(|MIDDLEWARE|REST_FRAMEWORK|"
                         r"before_request|include_router|register_blueprint|HTTPException|\bDepends\(|DEFAULT_PERMISSION|\.middleware\(|\(\s*(?:self\s*,\s*)?request\b", text):
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            continue
        mods[rel] = _Mod(rel, text, tree)
    for m in mods.values():
        m.mods = mods
    if any(m.fastapi for m in mods.values()):
        away = {n for m in mods.values() for n, d in m.defs.items() if turns_away(n, "\n".join(m.lines[d.lineno - 1:d.end_lineno]))}
        for m in mods.values():
            m.turns_away = away
    routers: Dict[Tuple[str, str], dict] = {}
    start = len(inv.routes)
    includes: List[Tuple[str, str, str]] = []
    for m in mods.values():
        if re.search(r"\.route\(|\.(?:get|post|put|patch|delete|api_route|websocket)\(|add_resource|add_url_rule|"
                     r"include_router|register_blueprint|before_request|APIRouter|Blueprint|\.add_(?:get|post|route|put|delete|patch|view)\(",
                     m.text):
            _flask_fastapi(m, inv, routers, mods)
        if "urlpatterns" in m.text:
            _django_urls(m, mods, inv, includes)
    _django_globals(mods, inv)
    _django_middleware(mods, inv.routes[start:])
    mine = inv.routes[start:]
    # router prefixes and dependencies
    for r in mine:
        info = routers.get((r.file, r.var))
        if info:
            r.path = join_path(info["prefix"], r.path)
            r.guards += [g for g in info["guards"] if g not in r.guards]
            if info.get("app") and info["guards"]:
                r.guards += [g for g in info["guards"] if g not in r.guards]
    for rel, target, pre, deps in inv.py_mounts:     # type: ignore[attr-defined]
        mod = mods.get(rel)
        parts = target.split(".")
        var = parts[-1]
        tfile = None
        if mod is not None:
            if len(parts) > 1 and parts[0] in mod.imports:
                tfile = _module_file(mods, rel, *mod.imports[parts[0]])
            elif parts[0] in mod.imports:
                m_, attr = mod.imports[parts[0]]
                tfile = _module_file(mods, rel, m_)
                var = attr or var
            else:
                tfile = rel
        for r in mine:
            if r.file == tfile and r.var == var and not getattr(r, "_mounted", False):
                r.path = join_path(pre, r.path)
                r.guards += [g for g in deps if g not in r.guards]
                r._mounted = True    # type: ignore[attr-defined]
    for rel, var, why in inv.py_hooks:               # type: ignore[attr-defined]
        info = routers.get((rel, var), {})
        for r in mine:
            if var == "*" and r.framework == "fastapi" and _same_top(rel, r.file) and why not in r.guards:
                r.guards.append(why)
            if r.framework.startswith("flask") and (info.get("app") or (r.file == rel and r.var == var)):
                if why not in r.guards:
                    r.guards.append(why)
    # include("app.urls") prefixes, applied from the outermost urls file inwards
    for _ in range(3):
        for parent, pre, child in includes:
            for r in mine:
                if r.file == child and not getattr(r, "_inc", False):
                    r.path = join_path(pre.strip("^$"), r.path)
                    r._inc = True    # type: ignore[attr-defined]
    for r in mine:
        if r.framework == "drf" or r.var == "drf" or (r.framework == "django" and r.body is not None and
                                                      any(_DRF_BASE.search(b) for b in _bases_of(mods, r))):
            r.framework = "drf"
    flask_lim = next((m.rel for m in mods.values() if re.search(r"flask_limiter|slowapi|django_ratelimit|\baxes\b|"
                                                                r"ratelimit", m.text)), "")
    if flask_lim and not inv.limiter:
        inv.limiter = flask_lim


def _same_top(a: str, b: str) -> bool:
    """In one Python package: the folder of the file with the application holds the other file's folder or its parent does."""
    up = posixpath.dirname(posixpath.dirname(a))
    return not up or b.startswith(up + "/")


def _bases_of(mods, r: Route) -> List[str]:
    cls = r.handler.split(".")[0]
    m = mods.get(r.body_file)
    d = m.defs.get(cls) if m else None
    return [_name(b) for b in d.bases] if isinstance(d, ast.ClassDef) else []
