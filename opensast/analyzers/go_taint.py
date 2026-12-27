"""Go taint engine: tree-sitter parse, IL, the v2 solver (the Java engine, with Go's meaning).

* **Packages.** A project package is its directory; an import path names it when it ends with
  that directory (``github.com/govwa/util`` is ``util/``), so no ``go.mod`` is needed. A
  package's functions, its package-level ``var``s (fields) and ``const``s live in per-file parts
  (``lower_go``) that ``find_methods`` joins. Library packages are types named by import path:
  ``exec.Command(x)`` is ``Command`` on ``os/exec``, ``r.FormValue("q")`` is ``FormValue`` on
  ``net/http.Request``.
* **Types** come from declarations, parameters, struct fields, function results and the packs'
  ``[[returns]]`` (``sql.Open`` returns ``database/sql.DB``). ``a, b := f()`` gives ``a`` the
  type of ``f``'s first result. Methods of a struct and of the structs it embeds are found by
  the receiver's type.
* **Sources** are pack entries on the request types of net/http, gin, echo, fiber, chi,
  gorilla/mux and httprouter; with ``--local-sources``, ``os.Args``, ``os.Getenv``, stdin and files.
  An inline handler (``http.HandleFunc("/", func(w, r) {...})``) is analysed like a named one.

The packs are in ``opensast/packs/go`` (``language = "go"``).
"""
from __future__ import annotations

import re

from typing import Dict, List, Optional

from ..ir import il
from ..ir import lower_go
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit
from .java_taint import JavaFunctionAnalysis, JavaProject

NUMERIC = {"int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
           "float32", "float64", "complex64", "complex128", "byte", "rune", "bool", "time.Duration"}
BASIC = NUMERIC | {"string", "error", "interface{}", "any", "map", "func", "chan", "struct{}"}


class GoProject(JavaProject):
    LANG = "go"
    SPEC_EXT = ".go"
    PRIMITIVES = BASIC
    LIST_TYPES: set = set()
    MAP_TYPES = {"map"}
    NUMERIC_TYPES = NUMERIC
    NORMALISING = ()
    STRING_TYPE = "string"
    OBJECT_TYPE = "interface{}"
    PROPERTIES_TYPE = "-"
    EQUALS = ("EqualFold",)
    CONTAINS = ("Contains",)
    STRING_RESULTS = ()

    parse = staticmethod(lower_go.parse_unit)
    has_body = staticmethod(lower_go.has_body)

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._pkg_of: Dict[tuple, Optional[str]] = {}
        self.pkgs: Dict[str, JavaClass] = {}              # package key (its directory) -> the package
        self.parts: Dict[str, List[JavaClass]] = {}       # package or struct fqn -> per-file parts

    # -- loading -----------------------------------------------------------------------------

    def add_file(self, path: str, source: str):
        try:
            unit = self.parse(path, source)
        except RecursionError:
            self.errors.append((path, "could not parse: nesting too deep"))
            return
        key = unit.package
        pkg = self.pkgs.get(key)
        if pkg is None:
            pkg = self.pkgs[key] = unit.pkg
            self.classes[key] = pkg
            self.unit_of[id(pkg)] = unit
        else:
            pkg.constants.update(unit.pkg.constants)
        for name, ty in unit.pkg.fields.items():          # package vars, qualified with this file's imports
            pkg.fields.setdefault(name, self.qualify(unit, ty))
        unit.pkg = pkg
        self.units.append(unit)
        for c in unit.classes:
            c.outer = pkg
            if c.kind == "file":                          # functions or methods of one file
                c.fields, c.constants = pkg.fields, pkg.constants
                owner = c.superclass or key               # the struct its methods belong to, or the package
                c.superclass = None
                self.parts.setdefault(owner, []).append(c)
            else:                                         # a struct (or another named type)
                c.fields = {n: self.qualify(unit, t) for n, t in c.fields.items()}
                c.interfaces = [self.qualify(unit, t) for t in c.interfaces]
                if c.superclass:
                    c.superclass = self.qualify(unit, c.superclass)
                self.by_simple.setdefault(c.name, []).append(c)
            self.classes.setdefault(c.fqn, c)
            self.unit_of[id(c)] = unit

    def qualify(self, unit: JavaUnit, ty: Optional[str]) -> Optional[str]:
        """A type as written in ``unit`` with its import alias replaced: ``sql.DB`` ->
        ``database/sql.DB``; a project package's type -> ``<dir>.T``."""
        if not ty or ty == "?":
            return ty
        if ty.endswith("[]"):
            inner = self.qualify(unit, ty[:-2])
            return inner + "[]" if inner else None
        head, dot, rest = ty.partition(".")
        if dot and head in unit.imports:
            ipath = unit.imports[head]
            return f"{self.project_pkg(ipath) or ipath}.{rest}"
        return ty

    def project_pkg(self, ipath: str) -> Optional[str]:
        """The project package an import path names, by its directory."""
        key = (len(self.pkgs), ipath)
        if key not in self._pkg_of:
            self._pkg_of[key] = self._project_pkg(ipath)
        return self._pkg_of[key]

    def _project_pkg(self, ipath: str) -> Optional[str]:
        if ipath in self.pkgs:
            return ipath
        best = None
        for k in self.pkgs:
            if k != "." and (ipath == k or ipath.endswith("/" + k)) and (best is None or len(k) > len(best)):
                best = k
        return best

    def finish_loading(self):
        """Embedded structs and named types (``type R http.Request``) as supertypes."""
        for c in self.classes.values():
            if c.kind in ("struct", "interface"):
                unit = self.unit_of[id(c)]
                supers = [s for s in [c.superclass, *c.interfaces] if s]
                supers = [self.resolve(unit, c, s) for s in supers]
                if supers:
                    self.model.supertypes.setdefault(c.fqn, set()).update(s for s in supers if s)

    # -- names and types ---------------------------------------------------------------------

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name or name == "?":
            return None
        if name.endswith("[]"):
            inner = self.resolve(unit, cls, name[:-2])
            return inner + "[]" if inner else None
        if name in self.PRIMITIVES:
            return name
        if name in self.classes or name in self.model.known_types:
            return name
        q = self.qualify(unit, name)
        if q != name:
            return q
        key = cls.namespace if cls is not None and cls.namespace else unit.package
        if f"{key}.{name}" in self.classes:
            return f"{key}.{name}"
        for w in unit.wildcards:                          # import . "pkg"
            cand = f"{self.project_pkg(w) or w}.{name}"
            if cand in self.classes or cand in self.model.known_types:
                return cand
        return name

    def static_class(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        """The package a receiver names: ``exec`` in ``exec.Command(x)``, ``util`` in ``util.F()``."""
        if not isinstance(op, il.Var) or op.is_temp or op.name in types:
            return None
        if self._is_value(m, op.name, types):
            return None
        unit = self.unit_of[id(m.cls)]
        ipath = unit.imports.get(op.name)
        if ipath is None:
            return None
        return self.project_pkg(ipath) or ipath

    def receiver_type(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        if isinstance(op, il.Const) and isinstance(op.value, str):
            return "string"
        t = super().receiver_type(m, op, types)
        return None if t == "?" else t

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None) -> List[JavaMethod]:
        """``name`` among the functions of package ``fqn`` or the methods of struct ``fqn``, else
        of the structs it embeds. Go has no overloading, so the argument count does not filter."""
        seen = seen if seen is not None else set()
        if fqn in seen or not fqn:
            return []
        seen.add(fqn)
        out = [m for part in self.parts.get(fqn, []) for m in part.methods if m.name == name and self.has_body(m)]
        if out:
            return out
        c = self.classes.get(fqn)
        if c is not None and c.kind == "struct":
            unit = self.unit_of[id(c)]
            for s in [c.superclass, *c.interfaces]:
                if s:
                    out += self.find_methods(self.resolve(unit, c, s), name, nargs, seen)
        return out

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.new:
            return []
        if ins.receiver is None:                          # helper(x): a function of this package
            return self.find_methods(m.cls.namespace or self.unit_of[id(m.cls)].package, ins.method or "", 0) \
                if ins.method else []
        rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types)
        if rt and rt in self.classes:
            return self.find_methods(rt, ins.method, len(ins.args))
        return []

    def method_types(self, m: JavaMethod) -> Dict[str, str]:
        key = id(m)
        if key in self._types:
            return self._types[key]
        types = super().method_types(m)
        recv = getattr(m, "receiver", None)
        if recv:
            owner = self.resolve(self.unit_of[id(m.cls)], m.cls, recv[1])
            if owner:
                types["this"] = owner
        return types

    def param_env(self, m: JavaMethod):
        return {}                                         # Go's sources are typed calls and fields

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "GoFunctionAnalysis":
        return GoFunctionAnalysis(self, m, env, summary_mode)


RESPONSE_WRITERS = {"net/http.ResponseWriter"}
# fmt.Fprintf(w, ...) and io.WriteString(w, s) write a response only when w is one: a pack
# cannot say "a sink when argument 0 has this type", so the engine checks it
WRITER_FUNCS = {("fmt", "Fprintf"): 1, ("fmt", "Fprint"): 1, ("fmt", "Fprintln"): 1, ("io", "WriteString"): 1}


class GoFunctionAnalysis(JavaFunctionAnalysis):
    pure_methods: dict = {}

    def container_call(self, ins: il.Call, arg_t):
        return False, None                                # Go's containers are built-ins (lowered as such)

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        if member in ("Write", "WriteString") and rt in RESPONSE_WRITERS and self.not_html(None):
            return
        super().model_sinks(ancestors, member, arg_t, node, rt, ops)

    def not_html(self, ins: Optional[il.Call]) -> bool:
        """The reply is not a page: the function sets another content type before, or sets none and starts its reply with
        plain words. (Go then looks at the first bytes, and only a reply that starts with a tag is sent as HTML.)"""
        facts = self.__dict__.get("_reply")
        if facts is None:
            kinds, texts = [], []
            for i in self.fn.instructions():
                if not isinstance(i, il.Call):
                    continue
                args = [self.cval(a) for a in i.args]
                if i.method in ("Set", "Add") and len(args) == 2 and isinstance(args[0], str) and args[0].lower() == "content-type":
                    kinds.append(args[1] if isinstance(args[1], str) else "?")
                elif i.method in ("Write", "WriteString", "Execute", "ExecuteTemplate") or i.method in ("Fprintf", "Fprint", "Fprintln"):
                    texts.append(i)
            facts = self._reply = (kinds, texts)
        kinds, texts = facts
        if any(isinstance(s, str) and re.search(r"<[a-zA-Z!]", s) for i in texts for s in map(self.cval, i.args)):
            return False                                     # it does write a page, on this path or another
        if kinds:
            return all("html" not in k and "svg" not in k and "xml" not in k and k != "?" for k in kinds)
        if ins is None or not self.handler():
            return False
        starts = [self.cval(i.args[1]) if i.method.startswith("Fprint") and len(i.args) > 1 else None for i in texts]
        return bool(starts) and all(isinstance(s, str) and re.match(r"[A-Za-z0-9]", s) and "<" not in s for s in starts)

    def handler(self) -> bool:
        """Called by the server or by code that only passes the request on, not by code that may have begun a page before."""
        known = self.p.__dict__.setdefault("_handlers", {})
        if id(self.method) not in known:
            known[id(self.method)] = id(self.method) not in self.p.called or not self.called_by_a_writer()
        return known[id(self.method)]

    def called_by_a_writer(self) -> bool:
        writers = {"Write", "WriteString", "Execute", "ExecuteTemplate", "Fprintf", "Fprint", "Fprintln"}
        for m in self.p.methods():
            calls = [i for i in m.fn.instructions() if isinstance(i, il.Call)] if m.fn is not None else []
            if any(c is self.method for i in calls for c in self.p._calls.get(id(i), ())) and any(i.method in writers for i in calls):
                return True
        return False

    def library_call(self, ins: il.Call, receiver_t, arg_t):
        if ins.receiver is not None and ins.args:
            pkg = self.p.static_class(self.method, ins.receiver, self.types)
            first = WRITER_FUNCS.get((pkg, ins.method)) if pkg else None
            if first is not None and self.p.receiver_type(self.method, ins.args[0], self.types) in RESPONSE_WRITERS:
                for t in arg_t[first:]:
                    if t is not None and "xss" not in t.sanitized and "numeric" not in t.sanitized and \
                            self.accepts("xss", t) and not self.not_html(ins):
                        self.sink_reached(t, "xss", f"{pkg}.{ins.method}() to the HTTP response", ins.node)
                        break
        t = super().library_call(ins, receiver_t, arg_t)
        # log.Println(err.Error()): an error's text at most quotes the request
        return t.sanitize({"log"}) if t is not None and ins.method == "Error" and not ins.args else t
