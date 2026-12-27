"""JavaScript/TypeScript taint engine: tree-sitter parse, IL, the v2 solver.

The typed engine (``java_taint``) with JavaScript's meaning:

* **Modules.** ``require("child_process")`` and ``import ... from "child_process"`` give a
  value of the module's type, so ``cp.exec(cmd)``, ``exec(cmd)`` after ``const {exec} =
  require("child_process")`` and ``axios(url)`` are matched against the packs by module and
  member. ``require("./utils")`` is the project's own module: ``utils.run(x)`` and
  ``const {run} = require("./utils")`` resolve to the exported function and use its summary,
  across files.
* **Types** come from modules and their ``[[returns]]`` (``express()`` is an
  ``express.Application``, ``mysql.createConnection()`` a ``mysql.Connection``), ``new``,
  TypeScript annotations resolved through the imports (``req: Request`` with ``Request``
  from ``express``), class fields, and parameter names the packs know (``req``, ``res``,
  ``ctx``) when nothing else types them. Free variables are module-level variables
  (typed in the file's top-level code) or globals the packs know (``document``,
  ``location``).
* **Receivers of unknown type** still match the packs' ``<any>`` entries: method names
  distinctive enough to be a sink on anything (``.query(sql)``, ``.innerHTML = x``).
* **Callbacks** are lowered in place (see ``lower_js``): an Express handler's ``req`` is
  typed by its name, a ``(err, rows)`` callback gets what the call returned.
* **JavaScript's values**: ``+`` concatenates (constants fold), other arithmetic and unary
  ``+``/``-`` give numbers, ``.length`` is a number; ``{k: v}`` is tracked per key.
* **Checks**: a NoSQL query object with ``$where`` built from request data, or whose
  top-level field is request data (an object can carry ``{"$ne": ...}``); an object or
  array sent with ``res.send()`` is JSON, not HTML; a URL whose scheme and host are
  constant is not a server-side request forgery.
"""
from __future__ import annotations

import re
import copy
from typing import Dict, List, Optional, Set

from .. import rules
from ..ir import il
from ..ir import lower_js
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit
from ..models import Confidence
from ..packs import js_model
from .checks import ALL_SAFE
from .java_taint import QUOTED_CATEGORIES, JavaFunctionAnalysis, JavaProject
from .python_analyzer import Taint, merge
from .python_taint_v2 import _NO, PASS_THROUGH_SINKS

FUNCTIONS = js_model.FUNCTIONS
ANY = js_model.ANY
ARITHMETIC = {"-", "*", "/", "%", "**", "<<", ">>", ">>>", "&", "|", "^"}
NOSQL_METHODS = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndRemove", "findOneAndReplace",
                 "update", "updateOne", "updateMany", "deleteOne", "deleteMany", "remove", "count", "countDocuments",
                 "replaceOne", "where", "exists"}
# methods that fetch one record by its id, and array methods whose function only chooses among the items
RECORD_LOOKUP = re.compile(r"(?:get|find|fetch|load)\w*By(?:Id|Pk|Uuid)$")
RECORD_VERB = re.compile(r"(?:get|find|fetch|load|remove|delete)[A-Z]\w*$")
NOT_A_RECORD = re.compile(r"(?:Path|Url|URL|Uri|URI|Name|File|Folder|Dir|Key|Query|Sql|SQL|Html|HTML|Text|String|Link|Header|Param|Value)s?$")
AN_ID = re.compile(r"(?:id|uuid|pk|\w+(?:Id|ID|Uuid|_id))$")
PICKS = {"find", "findLast", "findIndex", "findLastIndex", "filter", "some", "every"}
# methods that read or write a database by a query object: what they return is stored data
DB_CALLS = NOSQL_METHODS | {"findAll", "findByPk", "findAndCountAll", "findOrCreate", "findById", "create", "bulkCreate",
                            "destroy", "upsert", "aggregate", "insert", "insertOne", "insertMany", "save"}
NOSQL_READS = {"find", "findOne", "count", "countDocuments", "deleteOne", "deleteMany", "remove", "exists",
               "findOneAndUpdate", "findOneAndDelete", "findOneAndRemove"}
_COLLECTION = re.compile(r"(?:^|[._])(?:\w*coll(?:ection)?s?|\w*Col|\w*Collection|db\.\w+)$", re.I)
# request values that are always strings (path segments, the URL): no {"$ne": ...} in them
_STRING_SOURCES = ("req.params", "req.path", "req.url", "req.originalUrl", "req.baseUrl", "ctx.params", "ctx.path",
                   "ctx.url")
_NOT_HTML = re.compile(r"json|text/plain|event-stream|octet-stream|image/|text/csv|application/(?!xhtml)", re.I)
# string methods -> the argument positions whose text can reach the result (others are numbers or patterns)
TEXT_ARGS = {"repeat": (), "slice": (), "substring": (), "substr": (), "charAt": (), "at": (), "trim": (),
             "trimStart": (), "trimEnd": (), "toLowerCase": (), "toUpperCase": (), "toLocaleLowerCase": (),
             "toLocaleUpperCase": (), "normalize": (), "split": (), "replace": (1,), "replaceAll": (1,),
             "padStart": (1,), "padEnd": (1,), "toString": ()}
# property assignments that are sinks on a receiver of unknown type (el.innerHTML = x)
ANY_PROPERTIES = {"innerHTML", "outerHTML", "srcdoc"}
_HOST_FIXED = re.compile(r"^\s*(?:https?:)?//[^/?#]+[/?#]", re.I)
_HOST_ONLY = re.compile(r"^\s*https?://[^/?#\s]+/?$", re.I)
_SIGNED_URL = re.compile(r"(?i)^(?:get|create|generate|build|make)?_?(?:pre)?_?signed\w*url|presign|^get\w*downloadurl$")
_ORIGIN_PATTERN = re.compile(r"^/\^https?\??:")                 # a regex literal anchored at the scheme
_WHOLE_PAGE_URL = {"the page URL (location.href)", "the page URL (document.URL)",
                   "the page URL (document.documentURI)"}  # not .hash or .search: no origin to swap
_PRIMS = {"string", "number", "boolean", "any", "unknown", "void", "never", "object", "undefined", "null", "bigint",
          "symbol", "String", "Number", "Boolean", "Object"}


UPLOAD_OWN = frozenset({"path", "destination", "size", "filename", "tempFilePath", "filepath", "fieldname"})


def js_str(v) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, float):
        return str(int(v)) if v.is_integer() else repr(v)
    return str(v)


def js_binop(op: str, a, b):
    if op == "+" and (isinstance(a, str) or isinstance(b, str)):
        r = js_str(a) + js_str(b)
        return r if len(r) <= 10_000 else _NO
    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b)):
        return _NO
    try:
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
    except (OverflowError, ValueError):
        return _NO
    return _NO


class JSProject(JavaProject):
    LANG = "javascript"
    SPEC_EXT = ".js"
    PRIMITIVES = _PRIMS
    LIST_TYPES: set = set()
    MAP_TYPES: set = set()
    NUMERIC_TYPES = {"number", "boolean", "bigint", "Number", "Boolean"}
    NORMALISING = ("resolve", "normalize", "realpathSync", "realpath")
    LOOKUP_TYPES = frozenset({"Map", "WeakMap"})
    STRING_TYPE = "string"
    OBJECT_TYPE = "any"
    PROPERTIES_TYPE = "<none>"
    EQUALS: tuple = ()
    CONTAINS = ("includes",)
    STRING_RESULTS = ("toString", "substring", "substr", "slice", "trim", "trimStart", "trimEnd", "toLowerCase",
                      "toUpperCase", "concat", "replace", "replaceAll", "padStart", "padEnd", "normalize", "repeat",
                      "join", "toLocaleLowerCase", "toLocaleUpperCase")

    parse = staticmethod(lower_js.parse_unit)
    has_body = staticmethod(lower_js.has_body)

    def __init__(self, model: Optional[js_model.JSModel] = None, local_sources: bool = False):
        self.modules: Dict[str, JavaClass] = {}
        self.main_of: Dict[str, JavaMethod] = {}             # module id -> its {main}
        self.module_types: Set[str] = set()                  # library modules seen in require()
        super().__init__(model or js_model.default(), local_sources)

    def add_file(self, path: str, source: str):
        super().add_file(path, source)
        unit = self.units[-1] if self.units and self.units[-1].path == path else None
        if unit is None:
            return
        mod = unit.module
        if mod.fqn in self.modules and self.modules[mod.fqn] is not mod:
            return                                           # a.js and a.ts: keep the first
        self.modules[mod.fqn] = mod
        for c in unit.classes:
            if c.kind == "file":
                self.main_of[mod.fqn] = c.methods[0]

    # -- names -------------------------------------------------------------------------------

    def _module_of(self, unit: JavaUnit, spec: str) -> Optional[str]:
        mid = lower_js.resolve_spec(unit.path, spec)
        if mid is None:
            return None
        return mid if mid in self.modules else (mid if mid else None)

    def export_type(self, modfqn: str, name: str) -> Optional[str]:
        """What ``require("./m").name`` is: a class, a function reference, or a value's type."""
        mod = self.modules.get(modfqn)
        if mod is None:
            return None
        local = mod.exports.get(name)
        if local is None and name == "default" and "@object" in mod.exports:
            return modfqn                                    # module.exports = {...}: the module itself
        if local is None:
            if name == "default":
                return modfqn
            return f"{modfqn}#{name}"
        if local.startswith("@reexport:"):
            unit = self.unit_of[id(mod)]
            spec, member = unit.js_imports.get(local, (None, None))
            return self.import_type(unit, spec, member) if spec else None
        if f"{modfqn}.{local}" in self.classes:
            return f"{modfqn}.{local}"
        if any(m.name == local for m in mod.methods):
            return f"{modfqn}#{local}"
        main = self.main_of.get(modfqn)
        if main is not None and local != name:
            t = self.method_types(main).get(local)
            if t:
                return t
        return f"{modfqn}#{local}"

    def import_type(self, unit: JavaUnit, spec: str, member: Optional[str]) -> Optional[str]:
        modfqn = lower_js.resolve_spec(unit.path, spec)
        if modfqn is not None:
            if member is None:
                return modfqn
            return self.export_type(modfqn, member)
        pkg = lower_js.package_name(spec)
        self.module_types.add(pkg)
        if member is None or member == "default":
            return pkg
        r = self.model.returns.get((pkg, member))
        return r or f"{pkg}#{member}"

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        if name.endswith("[]"):
            return None
        if name in _PRIMS:
            return {"String": "string", "Number": "number", "Boolean": "boolean", "Object": "any"}.get(name, name)
        head, _, rest = name.partition(".")
        imports = getattr(unit, "js_imports", {})
        if head in imports:
            spec, member = imports[head]
            base = self.import_type(unit, spec, member)
            if not rest:
                return self.ref_to_type(base)
            return f"{base}.{rest}" if base else name
        if f"{unit.package}.{name}" in self.classes:
            return f"{unit.package}.{name}"
        if name in self.model.known_types or name in self.classes:
            return name
        found = self.by_simple.get(name, [])
        if len(found) == 1:
            return found[0].fqn
        return name

    def ref_to_type(self, t: Optional[str]) -> Optional[str]:
        """An imported name used as a type: ``Request`` from express is ``express.Request``."""
        if t and "#" in t:
            mod, _, member = t.partition("#")
            return f"{mod}.{member}"
        return t

    def is_module_type(self, t: Optional[str]) -> bool:
        return bool(t) and (t in self.module_types or t in self.modules)

    # -- types -------------------------------------------------------------------------------

    def method_types(self, m: JavaMethod) -> Dict[str, str]:
        key = id(m)
        if key in self._types:
            return self._types[key]
        unit, cls, fn = self.unit_of[id(m.cls)], m.cls, m.fn
        types: Dict[str, str] = {}
        if cls.kind == "class":
            types["this"] = cls.fqn
        declared = {n: self.resolve(unit, cls, t) for n, t in fn.decl_types.items() if t}
        types.update({k: v for k, v in declared.items() if v and v not in ("any", "unknown", "object")})
        for actual, written in getattr(fn, "params_js", {}).items():
            if written == lower_js.TOOL_CALL:
                types[actual] = "mcp.Request"
            if actual not in types and written in self.model.param_types:
                types[actual] = self.model.param_types[written]
        free = {o.name for ins in fn.instructions() for o in ins.uses()
                if isinstance(o, il.Var) and not o.is_temp and o.name not in fn.declared}
        free |= {ins.name for ins in fn.instructions() if isinstance(ins, il.Call) and ins.receiver is None and
                 ins.name and ins.name not in fn.declared}
        main = self.main_of.get(unit.package)
        main_types = self.method_types(main) if main is not None and main is not m else {}
        for name in free:
            if name in main_types and name not in types:
                types[name] = main_types[name]
            elif name in self.model.globals and name not in types:
                types[name] = self.model.globals[name]
        self._types[key] = types
        refined: Dict[str, Set[str]] = {}
        for _ in range(3):
            for ins in fn.instructions():
                if isinstance(ins, il.Call):
                    callees = self.callees(m, ins, types)
                    if callees:
                        self._calls[id(ins)] = callees
                        self.cg.calls[id(ins)] = callees
                        for c in callees:
                            self.called.add(id(c))
                    rt = self.call_type(m, ins, types, callees)
                    if rt:
                        types[ins.dst] = rt
                elif isinstance(ins, il.LoadAttr):
                    ft = self.field_type(m, ins, types) or self.member_type(m, ins.obj, ins.attr, types)
                    if ft:
                        types[ins.dst] = ft
                elif isinstance(ins, il.LoadSub) and isinstance(ins.obj, il.Var):
                    it = self.member_type(m, ins.obj, "[]", types)
                    if it:
                        types[ins.dst] = it
                elif isinstance(ins, il.Build) and ins.kind in ("select", "or"):
                    callees = self.callees(m, ins.inlined, types) if ins.inlined is not None else ()
                    if callees:                              # its body ran in place; what it proves still counts
                        self._calls[id(ins)] = self._calls[id(ins.inlined)] = callees
                        self.called.update(id(c) for c in callees)
                    pts = {types.get(p.name) for p in ins.parts if isinstance(p, il.Var)}
                    pts.discard(None)
                    if len(pts) == 1:
                        types[ins.dst] = pts.pop()
                elif isinstance(ins, il.Assign) and isinstance(ins.src, il.Var):
                    st = types.get(ins.src.name)
                    if st:
                        refined.setdefault(ins.dst, set()).add(st)
            for var, ts in refined.items():
                if len(ts) == 1 and var not in declared:
                    types[var] = next(iter(ts))
        return types

    def receiver_type(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        if isinstance(op, il.Const):
            return "string" if isinstance(op.value, str) else None
        if isinstance(op, il.Var):
            if op.name in types:
                return types[op.name]
            if op.name.startswith("::"):
                return op.name[2:]
        return None

    def static_class(self, m: JavaMethod, op, types) -> Optional[str]:
        if isinstance(op, il.Var) and op.name.startswith("::"):
            return op.name[2:]
        return None

    def _is_value(self, m: JavaMethod, name: str, types) -> bool:
        return not name.startswith("::")

    def field_type(self, m: JavaMethod, ins: il.LoadAttr, types) -> Optional[str]:
        ot = types.get(ins.obj.name) if isinstance(ins.obj, il.Var) else None
        owner = self.classes.get(ot) if ot else None
        while owner is not None:
            if ins.attr in owner.fields and owner.fields[ins.attr]:
                return self.resolve(self.unit_of[id(owner)], owner, owner.fields[ins.attr])
            sup = owner.superclass
            owner = self.classes.get(self.resolve(self.unit_of[id(owner)], owner, sup)) if sup else None
        return None

    def member_type(self, m: JavaMethod, obj, member: str, types) -> Optional[str]:
        rt = self.receiver_type(m, obj, types)
        if not rt:
            return None
        if rt in self.modules:                               # a project module's export
            if member == "[]":
                return None
            return self.export_type(rt, member)
        if "#" in rt:
            return None
        for anc in self.model.ancestors(rt):
            r = self.model.returns.get((anc, member))
            if r:
                return r
        if rt in self.module_types and member != "[]":
            return rt if member == "default" else f"{rt}#{member}"
        return None

    def new_type(self, m: JavaMethod, ins: il.Call, types) -> Optional[str]:
        name = ins.name or ""
        head, _, rest = name.partition(".")
        unit = self.unit_of[id(m.cls)]
        t = types.get(head)
        if t is None and head not in m.fn.declared:
            t = self.resolve(unit, m.cls, head) if head else None
            if t == head and head not in self.model.known_types and head not in self.classes:
                t = self.model.globals.get(head, head)
        if t is None:
            return None
        if rest:
            t = self.ref_to_type(t)
            return f"{t}.{rest}"
        if "#" in t:
            mod, _, member = t.partition("#")
            if mod in self.modules:
                et = self.export_type(mod, member)
                return et if et and "#" not in et else None
            return self.model.returns.get((mod, member)) or f"{mod}.{member}"
        if t in self.modules:
            et = self.export_type(t, "default")
            return et if et in self.classes else None
        if t in self.module_types:
            return self.model.returns.get((t, "new")) or t
        return t

    def call_type(self, m: JavaMethod, ins: il.Call, types, callees) -> Optional[str]:
        if ins.new:
            return self.new_type(m, ins, types)
        if ins.method == "require" and ins.receiver is None and ins.args and isinstance(ins.args[0], il.Const) and \
                isinstance(ins.args[0].value, str) and ins.name == "require":
            return self.import_type(self.unit_of[id(m.cls)], ins.args[0].value, None)
        if ins.method in ("@cbarg", "@keys"):
            return None
        rets = {self.resolve(self.unit_of[id(c.cls)], c.cls, c.returns) for c in callees if c.returns}
        rets.discard(None)
        if len(rets) == 1:
            r = rets.pop()
            return r if r not in ("any", "void", "unknown") else None
        if callees:
            return None
        if ins.receiver is None:
            t = types.get(ins.name or "")
            if t and "#" in t:
                mod, _, member = t.partition("#")
                return self.model.returns.get((mod, member))
            if t and self.is_module_type(t):
                return self.model.returns.get((t, "()"))
            imported = getattr(self.unit_of[id(m.cls)], "js_imports", {}).get(ins.name or "")
            if t and imported and imported[1] and (m.name == "{main}" or ins.name not in m.fn.declared):
                # import { createPool } from "mysql2": the name already has the type that calling it gives
                return self.model.returns.get((lower_js.package_name(imported[0]), imported[1]))
            if ins.name and ins.name not in m.fn.declared and ins.name not in types:
                return self.model.returns.get((FUNCTIONS, ins.method or ""))
            return None
        rt = self.receiver_type(m, ins.receiver, types)
        if rt:
            for anc in self.model.ancestors(rt):
                r = self.model.returns.get((anc, ins.method))
                if r:
                    return r
            if ins.method in self.STRING_RESULTS and rt == "string":
                return "string"
        return None

    def callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.method in ("@cbarg", "@keys", "require"):
            return []
        if ins.new:
            t = self.new_type(m, ins, types)
            return self.find_methods(t, "<init>", len(ins.args)) if t in self.classes else []
        if ins.name == "super" and ins.receiver is None:
            c = m.cls
            sup = self.resolve(self.unit_of[id(c)], c, c.superclass) if c.superclass else None
            return self.find_methods(sup, "<init>", len(ins.args)) if sup in self.classes else []
        if ins.receiver is None:
            t = types.get(ins.name or "")
            if t and "#" in t:
                mod, _, member = t.partition("#")
                if mod in self.modules:
                    return self.module_function(mod, member)
                return []
            if t and t in self.modules:
                return self.module_function(t, "default")
            if ins.name and ins.name not in types:
                own = self.module_function(self.unit_of[id(m.cls)].package, ins.name, exported_only=False)
                if own:
                    return own
            return []
        rt = self.receiver_type(m, ins.receiver, types)
        if rt and rt in self.modules:
            return self.module_function(rt, ins.method)
        if rt and (rt in self.classes or rt in self._impls):
            return self.find_methods(rt, ins.method, len(ins.args))
        return []

    def module_function(self, modfqn: str, name: str, exported_only: bool = True) -> List[JavaMethod]:
        mod = self.modules.get(modfqn)
        if mod is None:
            return []
        local = mod.exports.get(name) if exported_only else name
        if local is None and exported_only and "@object" not in mod.exports:
            local = name if name != "default" else None
        if local is None:
            return []
        if local.startswith("@reexport:"):
            unit = self.unit_of[id(mod)]
            spec, member = unit.js_imports.get(local, (None, None))
            target = lower_js.resolve_spec(unit.path, spec) if spec else None
            return self.module_function(target, member or "default") if target else []
        found = [f for f in mod.methods if f.name == local and self.has_body(f)]
        if not found and f"{modfqn}.{local}" in self.classes:
            return []
        return found

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None) -> List[JavaMethod]:
        seen = seen if seen is not None else set()
        if not fqn or fqn in seen:
            return []
        seen.add(fqn)
        out: List[JavaMethod] = []
        c = self.classes.get(fqn)
        if c is not None:
            own = [x for x in c.methods if x.name == name and self.has_body(x)]
            out += own
            if not own and c.superclass:
                out += self.find_methods(self.resolve(self.unit_of[id(c)], c, c.superclass), name, nargs, seen)
        for impl in self._impls.get(fqn, []):
            for x in self.find_methods(impl.fqn, name, nargs, seen):
                if x not in out:
                    out.append(x)
        return out

    def finish_loading(self):
        for unit in self.units:
            for c in unit.classes:
                if c.kind == "class" and c.superclass:
                    sup = self.resolve(unit, c, c.superclass)
                    if sup:
                        sup = self.ref_to_type(sup)
                        self.model.supertypes.setdefault(c.fqn, set()).add(sup)
                        self._impls.setdefault(sup, []).append(c)

    def only_own_path(self, m: JavaMethod, i: int) -> bool:
        """Does ``m`` read nothing of its i-th parameter but what the upload library decided?"""
        if m.node is None or i >= len(m.params):
            return False
        text = m.node.text.decode("utf-8", "replace") if isinstance(m.node.text, bytes) else str(m.node.text)
        name = re.escape(m.params[i][0])
        read = re.findall(rf"(?<![\w$.]){name}\b(?:\?)?\.(\w+)", text)
        text = re.sub(rf"!\s*{name}\b(?!\s*[.\w?(\[])|\bif\s*\(\s*{name}\s*(?=\)|&&)|\btypeof\s+{name}\b", "", text)     # is there a file at all?
        bare = re.findall(rf"(?<![\w$.]){name}\b(?!\s*\??\.\s*\w)", text)
        return bool(read) and set(read) <= UPLOAD_OWN | {"mimetype", "buffer"} and len(bare) <= 1      # once, as the parameter itself

    def param_env(self, m: JavaMethod) -> Dict[str, Taint]:
        return {}

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "JSFunctionAnalysis":
        return JSFunctionAnalysis(self, m, env, summary_mode)


class JSFunctionAnalysis(JavaFunctionAnalysis):
    pure_methods = {
        "charAt": lambda r: (lambda i=0: r[i] if 0 <= i < len(r) else ""),
        "substring": lambda r: (lambda a, b=None: r[min(a, b if b is not None else len(r)):max(a, b) if b is not None
                                                    else len(r)]),
        "slice": lambda r: (lambda a=0, b=None: r[a:b]),
        "toUpperCase": lambda r: (lambda: r.upper()),
        "toLowerCase": lambda r: (lambda: r.lower()),
        "trim": lambda r: (lambda: r.strip()),
        "startsWith": lambda r: (lambda x: r.startswith(x)),
        "endsWith": lambda r: (lambda x: r.endswith(x)),
        "includes": lambda r: (lambda x: x in r),
        "indexOf": lambda r: (lambda x: r.find(x)),
        "concat": lambda r: (lambda *x: r + "".join(js_str(v) for v in x)),
    }

    def __init__(self, project: JSProject, method: JavaMethod, env, summary_mode: bool):
        super().__init__(project, method, env, summary_mode)
        self._shims: Dict[int, il.Call] = {}

    # -- values ------------------------------------------------------------------------------

    def shape(self, op):
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "list":
            return "list", tuple((i,) for i in range(len(d.parts))), list(d.parts)
        if isinstance(d, il.Build) and d.kind == "dict":
            n = self.fn.dict_sizes.get(op.name)
            if n:
                keys = [self.cval(k) for k in d.parts[:n]]
                if all(k is not _NO and isinstance(k, (str, int, bool)) for k in keys):
                    return "dict", tuple((k,) for k in keys), list(d.parts[n:])
        return None

    def transfer(self, ins: il.Instr):
        if isinstance(ins, il.Build) and ins.inlined is not None:
            super().transfer(ins)
            t = self.env.get(ins.dst)
            if t is not None:                                # its body ran in place: still say which helper it was
                self.env[ins.dst] = t.step(self.ts(ins.node, f"returned from {ins.inlined.name}()"))
            return
        if isinstance(ins, il.BinOp) and ins.op == "+":
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, merge(self.val(ins.left), self.val(ins.right)))
            a, b = self.cval(ins.left), self.cval(ins.right)
            if a is not _NO and b is not _NO:
                self.set_const(ins.dst, js_binop("+", a, b))
            return
        if isinstance(ins, il.BinOp) and ins.op in ARITHMETIC:
            a, b = self.cval(ins.left), self.cval(ins.right)
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, None)                         # a number
            if a is not _NO and b is not _NO:
                self.set_const(ins.dst, js_binop(ins.op, a, b))
            return
        if isinstance(ins, il.UnaryOp) and ins.op in ("+", "-", "~", "not"):
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, None)
            return
        if isinstance(ins, il.LoadSub):
            super().transfer(ins)
            t = self.env.get(ins.dst)
            cats = self.matched_part(ins.obj, self.cval(ins.index)) if t is not None else None
            if cats:
                self.env[ins.dst] = t.sanitize(cats, ("the part of a pattern it matched", self.m.path, ins.line))
            return
        if isinstance(ins, il.LoadAttr) and self.fn.__dict__.get("tool_fields", {}).get(ins.attr, "text") != "text":
            t = self.val(ins.obj)
            if t is not None and t.origin.startswith("MCP"):  # the schema lets only a number, or one of its own values, through
                self.consts.pop(ins.dst, None)
                self.bind(ins.dst, t.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"})
                          if self.fn.tool_fields[ins.attr] == "number" else None)
                return
        if isinstance(ins, il.LoadAttr) and ins.attr in UPLOAD_OWN:
            t = self.val(ins.obj)
            if t is not None and "@upload" in t.sanitized:
                self.consts.pop(ins.dst, None)               # where the upload library put the file, not what the client called it
                self.bind(ins.dst, t.sanitize({"path"}) if ins.attr == "filename" else None)
                return
        if isinstance(ins, il.LoadAttr):
            if ins.attr == "length":
                self.consts.pop(ins.dst, None)
                self.bind(ins.dst, None)
                v = self.cval(ins.obj)
                if isinstance(v, (str, tuple)):
                    self.set_const(ins.dst, len(v))
                return
            path = self.slot_path(ins.obj)
            if path and self.has_keys:
                slots = self.slots(path)
                if (ins.attr,) in slots:
                    self.consts.pop(ins.dst, None)
                    self.bind(ins.dst, slots[(ins.attr,)])
                    return
        if isinstance(ins, il.StoreSub):
            name = ins.label or ins.path or ""
            if name == "headers" or name.endswith(".headers"):
                ins = copy.copy(ins)                         # req.headers[k] = v: not Python's response.headers
                ins.label = name + " "
        if isinstance(ins, il.StoreAttr):
            self._storing = True
            try:
                return super().transfer(ins)
            finally:
                self._storing = False
        if isinstance(ins, il.Call) and ins.method == "@cbarg" and ins.receiver is None:
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, merge(self.val(ins.args[0]), self.callback_arg(ins) if len(ins.args) == 3 else None))
            return
        if isinstance(ins, il.Call) and ins.method == "@keys" and ins.receiver is None:
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, self.deep(ins.args[0]))
            return
        super().transfer(ins)

    # -- calls -------------------------------------------------------------------------------

    def java_call(self, ins: il.Call):
        if ins.receiver is None and not ins.new and ins.func is None and id(ins) not in self.p._calls and \
                ins.name not in ("super",):
            t = self.types.get(ins.name or "")
            if t and "#" in t:
                mod, _, member = t.partition("#")
                return super().java_call(self._shim(ins, f"::{mod}", member))
            if t and self.p.is_module_type(t):
                return super().java_call(self._shim(ins, f"::{t}", "()"))
            if ins.name in self.fn.declared or (ins.name or "").startswith("@") and ins.method not in (
                    "@dangerouslySetInnerHTML",):
                return super().java_call(ins)                # a local function value: unknown
            return super().java_call(self._shim(ins, f"::{FUNCTIONS}", ins.method or ins.name or "?"))
        super().java_call(ins)

    def _shim(self, ins: il.Call, receiver: str, method: str) -> il.Call:
        shim = self._shims.get(id(ins))
        if shim is None:
            shim = il.Call(ins.dst, ins.name, ins.args, receiver=il.Var(receiver), method=method)
            shim.node = ins.node
            self._shims[id(ins)] = shim
        return shim

    def typed(self, op) -> List[str]:
        """The operand's type and supertypes, and ``<any>`` when the packs do not know it."""
        rt = self.p.receiver_type(self.method, op, self.types)
        out = self.p.model.ancestors(rt) if rt else []
        if not (rt and rt in self.p.model.known_types) and not (rt or "").startswith(FUNCTIONS):
            out = out + [ANY]
        return out

    def receiver_types(self, ins: il.Call) -> tuple:
        """(type, ancestors to match) of a call: the receiver's type and its supertypes, and
        ``<any>`` when the type is not one the packs know."""
        rt = self.types.get(ins.dst) if ins.new else (
            self.p.receiver_type(self.method, ins.receiver, self.types) if ins.receiver is not None else None)
        ancestors = self.p.model.ancestors(rt) if rt else []
        known = rt is not None and (rt in self.p.model.known_types and rt != ANY)
        if not ins.new and ins.receiver is not None and not known and not (rt or "").startswith(FUNCTIONS):
            ancestors = ancestors + [ANY]
        return rt, ancestors

    def library_call(self, ins: il.Call, receiver_t, arg_t) -> Optional[Taint]:
        model = self.p.model
        rt, ancestors = self.receiver_types(ins)
        method = "<init>" if ins.new else ins.method
        node = ins.node
        if method in ("end", "send") and ins.receiver is not None and ins.args and self.passed_on(ins.args[0]):
            return None                                      # another handler's reply, sent with its own status and headers
        if _SIGNED_URL.search(method or ""):
            return None                                      # the storage service's own address for the object
        if method in ("toString", "digest") and receiver_t is not None and ins.args and \
                self.cval(ins.args[0]) in ("hex", "base64url"):
            return receiver_t.sanitize(ALL_SAFE, (f"{method}() as {self.cval(ins.args[0])}: letters, digits, - and _",
                                                  self.m.path, ins.line)).step(self.ts(node, f"through {method}()"))
        self.check_values(ins, ancestors, method)
        self._sink_receiver = self.root(ins.receiver) if ins.receiver is not None else None
        self.model_sinks(ancestors, method, arg_t, node, rt, ins.args)
        self._sink_receiver = None
        if method in NOSQL_METHODS and ins.receiver is not None:
            self.nosql_objects(ins, rt)
        if method == "search" and ins.receiver is not None and len(ins.args) > 1:
            self.ldap_filter(ins)
        if ins.new and (rt or "").rsplit(".", 1)[-1].split("$")[0] in ("Response", "NextResponse") and len(arg_t) > 1:
            self.html_response(ins, arg_t)
        src = self.model_source(ancestors, method, node)
        if src is not None:
            return src
        if method in DB_CALLS and ins.receiver is not None and ins.args and self.is_json(ins.args[0]):
            return None                                      # rows a query object selected: stored data
        if not ins.new and self.picks_record(ins, method or "?") and not any(
                (a, method) in model.propagators or model.sinks.get((a, method)) for a in ancestors):
            return None                                      # store.getById(req.params.id): the stored record, not the id
        if method in PICKS and receiver_t is None and ins.args and isinstance(ins.args[0], il.Const) and \
                ins.args[0].value is None:
            return None                                      # list.find(x => x.id === id): an item of the list
        static = ins.new or ins.receiver is None or (isinstance(ins.receiver, il.Var) and
                                                       ins.receiver.name.startswith("::"))
        if not static and method in TEXT_ARGS and not any(
                k.category != "dos" for a in ancestors for k in model.sinks.get((a, method), [])):
            # " ".repeat(n), s.slice(i, j): numbers pick from the string; only some arguments are text
            keep = TEXT_ARGS[method]
            everything = merge(receiver_t, *[t for i, t in enumerate(arg_t) if i in keep])
        else:
            everything = merge(*arg_t) if static else merge(receiver_t, *arg_t)
        if everything is None:
            return None
        for anc in ancestors:
            cats = model.sanitizers.get((anc, method))
            if cats:
                owner = anc.rsplit(".", 1)[-1] if not anc.startswith("<") else ""
                label = f"{ins.name or owner}() ({owner})" if method == "()" else \
                    f"{owner + '.' if owner else ''}{method}()"
                by = (label, self.m.path, getattr(node, "lineno", 0))
                if "*" in cats:
                    if (anc, method) in model.numeric:
                        return everything.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}, by)
                    return None
                return everything.sanitize(cats, by)
        if self.types.get(ins.dst) in self.p.NUMERIC_TYPES:
            return everything.step(self.ts(node, f"through {method}()")) if self.scoped(everything) else None
        known = any((anc, method) in model.propagators for anc in ancestors) or \
            (method in self.p.STRING_RESULTS and not static) or method in ("@cbarg",)
        simple = (rt or "").rsplit(".", 1)[-1] if rt and not rt.startswith("<") else ""
        name = f"{simple}.{method}" if simple else (ins.method or "call")
        if method == "()":
            name = simple or (ins.name or "call")
        if ins.new:
            name = f"new {simple or ins.name}"
        if not known:
            self.note_unmodelled(ins, rt, method, everything, arg_t, receiver_t, ancestors)
        result = everything if known else everything.weaken()
        if any(s.category not in PASS_THROUGH_SINKS | {"deser"}
               for anc in ancestors for s in model.sinks.get((anc, method), [])):
            result = result.sanitize({"xss"})
        return result.step(self.ts(node, f"through {name}()"))

    def model_source(self, ancestors, member: str, node) -> Optional[Taint]:
        """What a browser reads (``location``, ``window.name``) cannot forge a server's log."""
        t = super().model_source(ancestors, member, node)
        if t is not None and t.origin.startswith("HTTP request") and self.service_worker():
            return t.sanitize({"ssrf", "log"})               # the page's own requests, passed on by the visitor's browser
        if t is not None and member in ("file", "files") and t.origin.startswith("HTTP request"):
            t = t.sanitize({"@upload"})
        if t is not None and t.origin.startswith("MCP"):     # reading the file or address it is given is a tool's job
            return t.sanitize(set(rules.TAINT_RULE_FOR) - {"cmd", "code", "sql", "nosql"})
        if t is not None and member == "pathname" and "location" in t.origin:
            return t.sanitize({"log", "redirect", "ssrf"})   # this site's own path: assign(pathFor(location.pathname, "fr"))
        return t.sanitize({"log"}) if t is not None and not t.origin.startswith("HTTP request") else t

    def apply_summaries(self, ins: il.Call, callees, receiver_t, arg_t):
        """``discard(req.file)``: a helper that only uses the upload's own path."""
        out = list(arg_t)
        for i, t in enumerate(arg_t):
            if t is not None and "@upload" in t.sanitized and callees and all(self.p.only_own_path(c, i) for c in callees):
                out[i] = t.sanitize({"path"}, ("the path the upload library chose", self.m.path, ins.line))
        return super().apply_summaries(ins, callees, receiver_t, out)

    def service_worker(self) -> bool:
        known = self.m.__dict__.get("_worker")
        if known is None:
            text = "\n".join(self.m.lines)
            known = self.m.__dict__["_worker"] = bool(re.search(r"\bself\.addEventListener\(\s*['\"](?:install|activate|fetch)['\"]", text)
                                                      and re.search(r"\bcaches\.", text))
        return known

    def ldap_filter(self, ins: il.Call):
        """``client.search(base, {filter: `(uid=${x})`})``: ldapjs and its kin, whatever the client's type."""
        op = ins.args[1]
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if not isinstance(d, il.Build) or d.kind != "dict":
            return
        n = self.fn.dict_sizes.get(op.name, 0)
        for k, v in zip(d.parts[:n], d.parts[n:]):
            t = self.deep(v) if isinstance(k, il.Const) and k.value == "filter" else None
            if t is not None and not {"ldap", "numeric"} & t.sanitized:
                self.sink_reached(t, "ldap", "an LDAP search filter", ins.node)

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        storing = getattr(self, "_storing", False)
        for anc in ancestors:
            if storing and anc == ANY and member not in ANY_PROPERTIES:
                continue                                     # this.query = {...} is not .query(sql)
            for s in self.p.model.sinks.get((anc, member), []):
                for i in s.positions(len(arg_t)):
                    t = arg_t[i]
                    op = ops[i] if ops is not None and i < len(ops) else None
                    if t is None or not self.accepts(s.category, t):
                        continue
                    stopped = s.category in t.sanitized or ("numeric" in t.sanitized and
                                                            s.category not in rules.NUMERIC_SINKS)
                    if stopped and self.p.stopped is None:
                        continue
                    if s.category in QUOTED_CATEGORIES and op is not None and self.quoted_safe(op):
                        continue
                    if s.category == "xss" and anc != FUNCTIONS and (self.is_json(op) or
                                                                      self.not_html(getattr(self, "_sink_receiver", None))):
                        continue                             # res.send({...}): JSON
                    if s.category in ("ssrf", "redirect") and op is not None and (
                            self.host_fixed(op) or s.category == "redirect" and self.own_path(op)):
                        continue
                    if s.category == "xxe" and not self.expands_entities(ops):
                        continue
                    if s.category == "xmli" and (op is None or not self.markup_built(op)):
                        continue
                    if s.category == "ssti" and member == "render" and op is not None and self.dict_defs(op, 0):
                        continue                             # res.render(v, {name: x}): x is escaped in the view
                    shown = rt if anc == rt and rt and not rt.startswith("<") else anc
                    desc = s.describe(shown if not shown.startswith("<") else "", member).lstrip(".")
                    if stopped:
                        self.sink_stopped(t, s.category, desc, node)
                        continue
                    self.sink_reached(t, s.category, desc, node)
                    break

    def expands_entities(self, ops) -> bool:
        """libxmljs options with ``noent: true``."""
        for op in ops or ():
            d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
            n = self.fn.dict_sizes.get(op.name) if d is not None else None
            if isinstance(d, il.Build) and d.kind == "dict" and n:
                for k, v in zip(d.parts[:n], d.parts[n:]):
                    if self.cval(k) == "noent" and self.cval(v) not in (False, 0, None, _NO):
                        return True
        return False

    def guard_facts(self, cond, good: bool = True):
        out = list(super().guard_facts(cond, good))
        d = self.fn.defs.get(cond.name) if isinstance(cond, il.Var) and cond.is_temp else None
        if isinstance(d, il.Call) and d.method == "includes" and d.receiver is not None and len(d.args) == 1 and \
                self.cval(d.args[0]) in ("/", "\\"):
            var = self.root(d.receiver)                     # a name without "/" cannot leave the folder
            if var:
                out.append((False, var, ("sanitize", {"path"})))
        elif isinstance(d, il.Call) and d.method == "startsWith" and d.receiver is not None and d.args:
            var = self.root(d.receiver)                     # path.resolve(...) then .startsWith(base)
            if var and (var in self.normalised or self.path_joined(var)) and all(self.val(x) is None for x in d.args):
                out.append((True, var, ("sanitize", {"path"})))
        elif isinstance(d, il.Call) and d.method == "includes" and d.receiver is not None and len(d.args) == 1 and \
                isinstance(d.args[0], il.Var) and not d.args[0].is_temp:
            allowed = self.cval(d.receiver)                 # ["a", "b"].includes(x): an allow-list
            rd = self.fn.defs.get(d.receiver.name) if isinstance(d.receiver, il.Var) and d.receiver.is_temp else None
            if isinstance(allowed, tuple) or (isinstance(rd, il.Build) and rd.kind == "list" and
                                              all(self.cval(p) is not _NO for p in rd.parts)) or \
                    (isinstance(d.receiver, il.Var) and self.val(d.receiver) is None and self.cval(d.receiver) is _NO
                     and not d.receiver.is_temp):
                out.append((True, d.args[0].name, ("clean", None)))
        return out

    def path_joined(self, name: str) -> bool:
        """``const file = path.join(ROOT, rel)``: Node's join also removes ``..``."""
        defs = self.fn.assigns(name)
        for a in defs:
            d = self.fn.defs.get(a.src.name) if isinstance(a.src, il.Var) else None
            if not (isinstance(d, il.Call) and d.method == "join" and isinstance(d.receiver, il.Var) and
                    d.receiver.name in ("path", "posix", "win32")):
                return False
        return bool(defs)

    def not_html(self, response: Optional[str]) -> bool:
        """The response was given a content type that is not HTML (JSON, an event stream)."""
        if not response:
            return False
        cache = self.__dict__.setdefault("_not_html", {})
        if response not in cache:
            found, html = False, False
            for ins in self.fn.instructions():
                if isinstance(ins, il.Call) and ins.method in ("setHeader", "set", "header", "type", "contentType",
                                                               "writeHead", "append") and ins.receiver is not None \
                        and self.root(ins.receiver) == response:
                    values = list(ins.args)                  # and writeHead(200, {"Content-Type": "application/json"})
                    for a in ins.args:
                        d = self.fn.defs.get(a.name) if isinstance(a, il.Var) else None
                        if isinstance(d, il.Build) and d.kind == "dict":
                            values += d.parts
                    for a in values:
                        v = self.cval(a)
                        if isinstance(v, str) and ("/" in v or v in ("json", "text", "txt")):
                            if "html" in v.lower():
                                html = True
                            elif _NOT_HTML.search(v) or v in ("json", "text", "txt"):
                                found = True
            cache[response] = found and not html
        return cache[response]

    def passed_on(self, op) -> bool:
        """``res.writeHead(r.status, Object.fromEntries(r.headers)); res.end(Buffer.from(await r.arrayBuffer()))``"""
        d = self.made_by(op)
        if d is not None and d.method == "from" and d.args:
            d = self.made_by(d.args[0])
        if d is None or d.method not in ("arrayBuffer", "text", "bytes") or not isinstance(d.receiver, il.Var):
            return False
        read = {i.attr for i in self.fn.instructions() if isinstance(i, il.LoadAttr) and isinstance(i.obj, il.Var) and
                i.obj.name == d.receiver.name}
        return {"status", "headers"} <= read

    def is_json(self, op) -> bool:
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind in ("dict", "list"):
            return True
        return False

    def host_fixed(self, op) -> bool:
        """``"https://api.example.com/users/" + id``: the request can only go to that host.
        ``new URL("/home", request.url)``: a constant path on the request's own origin."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.LoadAttr):
            t = self.val(op)
            if t is not None and t.origin in _WHOLE_PAGE_URL:
                return True                                  # location = location.href, fetch(location.href): the same page
        if isinstance(op, il.Var) and not op.is_temp:
            defs = self.fn.assigns(op.name)
            if len(defs) == 1 and isinstance(defs[0].src, il.Var) and defs[0].src.is_temp:
                d = self.fn.defs.get(defs[0].src.name)       # const next = ...; location.replace(next)
        if isinstance(d, il.Call) and d.new and (d.name or "").endswith("URL") and d.args:
            first = self.cval(d.args[0])
            if len(d.args) > 1 and self.deep(d.args[0]) is None and first is _NO:
                return True                                  # new URL(decision.to, request.url): only the base is the request's
            if isinstance(first, str) and (first.startswith("/") and not first.startswith("//") or
                                           _HOST_FIXED.match(first)):
                return True
        if isinstance(d, il.Call) and d.method in ("replace", "replaceAll") and len(d.args) >= 2 and                 isinstance(d.receiver, il.Var):
            # location.href.replace(/^https?:\/\/old\.example/, "https://new.example"): the page's own
            # URL with its origin swapped for a constant one stays on that host or on the page's origin
            pat, rep = self.cval(d.args[0]), self.cval(d.args[1])
            t = self.val(d.receiver)
            if isinstance(pat, str) and _ORIGIN_PATTERN.match(pat) and isinstance(rep, str) and                     _HOST_ONLY.match(rep) and t is not None and t.origin in _WHOLE_PAGE_URL:
                return True
        parts = self.pieces(op, 0)
        if not parts or not isinstance(parts[0], str):
            return False
        return bool(_HOST_FIXED.match(parts[0]))

    def picks_record(self, ins: il.Call, method: str) -> bool:
        """``store.getById(x)``, ``store.removeAttachment(id, attId)``, ``store[getter](req.params.id)``: a call outside the
        code at hand that is given an id. What comes back is the record; ``getFilePath(id)`` may well contain the id."""
        if ins.receiver is not None and RECORD_LOOKUP.match(method):
            return True
        if not (method == "?" if ins.receiver is None else RECORD_VERB.match(method) and not NOT_A_RECORD.search(method)):
            return False
        for a in ins.args:
            d = self.fn.defs.get(a.name) if isinstance(a, il.Var) and a.is_temp else None
            if AN_ID.match((d.attr if isinstance(d, il.LoadAttr) else a.name if isinstance(a, il.Var) else "") or ""):
                return True
        return False

    def own_path(self, op) -> bool:
        """``"/items/" + id``: a path of this site. ``"/" + x`` is not one: x may start with a second slash."""
        parts = self.pieces(op, 0)
        return bool(parts) and isinstance(parts[0], str) and bool(re.match(r"/[\w.~%-]", parts[0]))

    def html_response(self, ins: il.Call, arg_t):
        """``new Response(body, {headers: {"content-type": "text/html"}})``: a Fetch API response
        is text/plain unless the handler says otherwise, so only an HTML one is cross-site scripting."""
        t = arg_t[0]
        if t is None or "xss" in t.sanitized or not self.accepts("xss", t):
            return
        if self._html_header(ins.args[1], 0):
            self.sink_reached(t, "xss", "new Response() with an HTML content type", ins.node)

    def _html_header(self, op, depth) -> bool:
        for d_op in self.dict_defs(op, depth):
            d = self.fn.defs.get(d_op.name)
            n = self.fn.dict_sizes.get(d_op.name) or 0
            for k, v in zip(d.parts[:n], d.parts[n:]):
                key = self.cval(k)
                if isinstance(key, str) and key.lower() == "content-type":
                    val = self.cval(v)
                    if isinstance(val, str) and "html" in val.lower():
                        return True
                elif key == "headers" and depth < 4 and self._html_header(v, depth + 1):
                    return True
        return False

    def nosql_objects(self, ins: il.Call, rt):
        """``coll.find({$where: "this.x == " + id})`` and ``coll.update({_id: req.body.id})``:
        a query object whose operator or field value is request data."""
        if not ins.args:
            return
        for op in self.dict_defs(ins.args[0], 0):
            if self._nosql_object(ins, op):
                return
        if ins.method in NOSQL_READS | {"update", "updateOne", "updateMany", "replaceOne"}:
            d = self.fn.defs.get(ins.args[0].name) if isinstance(ins.args[0], il.Var) and ins.args[0].is_temp else None
            t = self.val(ins.args[0])
            if isinstance(d, il.LoadAttr) and t is not None and t.steps and "nosql" not in t.sanitized and \
                    len(t.steps) == 1 and t.origin.endswith(("req.body)", "req.query)", "ctx.request.body)")):
                # coll.find(req.body): the whole request object is the query
                self.sink_reached(t, "nosql", f"{ins.method}() with the request object as the query", ins.node)

    def dict_defs(self, op, depth) -> List[il.Var]:
        """The object literals a value can be: through ``a || b``, ``c ? a : b``, variables
        and a local helper's result."""
        if depth > 6 or not isinstance(op, il.Var):
            return []
        if op.is_temp:
            d = self.fn.defs.get(op.name)
            if isinstance(d, il.Build) and d.kind == "dict":
                return [op]
            if isinstance(d, il.Build) and d.kind in ("or", "select"):
                return [x for p in d.parts for x in self.dict_defs(p, depth + 1)]
            return []
        out = []
        for ins in self.fn.instructions():
            if isinstance(ins, il.Assign) and ins.dst == op.name:
                out += self.dict_defs(ins.src, depth + 1)
        return out

    def _nosql_object(self, ins: il.Call, op) -> bool:
        d = self.fn.defs.get(op.name)
        n = self.fn.dict_sizes.get(op.name)
        if not n:
            return False
        keys = [self.cval(k) for k in d.parts[:n]]
        for k, v in zip(keys, d.parts[n:]):
            t = self.val(v)
            if t is None or "nosql" in t.sanitized:
                continue
            vd = self.fn.defs.get(v.name) if isinstance(v, il.Var) and v.is_temp else None
            if isinstance(vd, il.Build) and vd.kind in ("dict", "list"):
                continue                                     # {where: {...}}: a nested object (Sequelize)
            if k == "$where":
                self.sink_reached(t, "nosql", f"{ins.method}() $where", ins.node)
                return True
            if isinstance(k, str) and not k.startswith("$") and ins.method != "where" and \
                    not any(c in t.sanitized for c in ("sql", "numeric")) and \
                    not self._stringified(v) and t.confidence >= Confidence.HIGH and \
                    not any(x in t.origin for x in _STRING_SOURCES) and self.collection_like(ins):
                self.sink_reached(t, "nosql", f"{ins.method}() query object", ins.node)
                return True
        return False

    def collection_like(self, ins: il.Call) -> bool:
        """A MongoDB collection or Mongoose model, not a Sequelize row (``user.update({...})``)."""
        rt = self.p.receiver_type(self.method, ins.receiver, self.types) or ""
        if rt.startswith(("mongodb.", "mongoose.")):
            return True
        d = self.fn.defs.get(ins.receiver.name) if isinstance(ins.receiver, il.Var) and ins.receiver.is_temp else None
        if isinstance(d, il.Call) and d.method in ("collection", "model"):
            return True
        path = self.slot_path(ins.receiver) or ""
        if _COLLECTION.search(path):
            return True
        last = path.rsplit(".", 1)[-1]
        return last[:1].isupper() and ins.method in NOSQL_READS     # User.findOne({...}): a Mongoose model

    def _stringified(self, v) -> bool:
        """A value that is a string whatever the request sent: ``String(x)``, ``x + ""``, ``\\`${x}\\```."""
        d = self.fn.defs.get(v.name) if isinstance(v, il.Var) and v.is_temp else None
        if isinstance(d, il.BinOp) and d.op == "+":
            return True
        if isinstance(d, il.Call) and (d.method in ("String", "toString", "trim", "toLowerCase", "toUpperCase") or
                                       d.method in self.p.STRING_RESULTS):
            return True
        if not isinstance(v, il.Var) or v.is_temp:
            return False
        if self.types.get(v.name) in ("string", "number", "boolean"):
            return True
        return False

    def pieces_call(self, d: il.Call, depth):
        return None
