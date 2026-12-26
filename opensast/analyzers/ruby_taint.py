"""Ruby taint engine: tree-sitter parse, IL, the v2 solver (the Java engine, with Ruby's meaning).

* **Classes and modules** are found by their constant path from the nesting outwards
  (``Api::V1::MobileController``, then ``MobileController``). A class reopened in another file
  is one class: its parts are joined. A method is looked up on the class, its superclass chain
  and the modules it includes; Ruby has no overloading, so the argument count does not filter.
* **Calls.** ``helper(x)`` is a method of the current class (or a file's top-level ``def``),
  else a Kernel or framework method: the packs' ``<ruby>`` (``system``, ``params``,
  ``redirect_to``), and for a class with library ancestors, theirs (``where`` in an
  ActiveRecord model). ``Foo.m(x)`` is a class method of ``Foo``; ``Foo.new(x)`` runs
  ``initialize``. A receiver of unknown type matches the packs' ``<any>`` entries.
* **Types** are few: ``Foo.new`` gives a ``Foo``, ``request`` an ``ActionDispatch::Request``,
  an ActiveRecord query a relation; a project class's ancestors include its library
  superclass (``ApplicationRecord < ActiveRecord::Base``).
* **Checks.** A SQL method given a hash or a ``["... ?", x]`` array binds its values; ``x.html_safe``
  and ``x.constantize`` are sinks on their receiver; ``render inline:`` compiles a template.

The packs are in ``opensast/packs/ruby`` (``language = "ruby"``).
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from ..ir import il
from ..ir import lower_ruby
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit
from .java_taint import JavaFunctionAnalysis, JavaProject
from .python_analyzer import Taint, merge
from .python_taint_v2 import _NO

FUNCTIONS = "<ruby>"
ANY = "<any>"
NUMERIC = {"Integer", "Float", "Numeric", "Rational", "Complex"}
BASIC = NUMERIC | {"String", "Symbol", "NilClass", "TrueClass", "FalseClass", "Array", "Hash", "Object", "Proc"}
# methods whose receiver is the dangerous value
RECEIVER_SINKS = {"constantize": ("reflection", "constantize (a class named by the request)"),
                  "safe_constantize": ("reflection", "safe_constantize (a class named by the request)"),
                  "html_safe": ("xss", "html_safe (output not escaped)")}
# Model.find_by(token: x), Model.where(...).first: the record the value picks, not the value
RECORD_LOOKUP = re.compile(r"(?:find|find_by|find_by!|find_by_\w+|find_or_create_by!?|find_or_initialize_by|first!?|"
                           r"last!?|take!?|second|third|find_sole_by|sole)$")
RECORD_MAKERS = {"new", "build", "create", "create!", "find_or_create_by", "find_or_initialize_by"}
URL_CLASS = re.compile(r"\bURI\b|URL|Uri|String|Addressable")
ROUTE_HELPER = re.compile(r"\w+_(?:path|url)$")        # Rails route helpers: a URL of this application
# what these return is a hash: where(params.slice(:id)) binds its values
HASH_RESULTS = {"slice", "permit", "to_h", "to_hash", "to_unsafe_h", "except", "transform_values", "compact_blank"}


class RubyProject(JavaProject):
    LANG = "ruby"
    SPEC_EXT = ".rb"
    PRIMITIVES = BASIC
    LIST_TYPES = {"Array"}
    MAP_TYPES = {"Hash"}
    NUMERIC_TYPES = NUMERIC
    NORMALISING = ()
    STRING_TYPE = "String"
    OBJECT_TYPE = "Object"
    PROPERTIES_TYPE = "-"
    EQUALS = ("==", "eql?")
    CONTAINS = ("include?",)
    STRING_RESULTS = ("to_s", "strip", "downcase", "upcase", "gsub", "sub", "squish", "chomp", "capitalize")

    parse = staticmethod(lower_ruby.parse_unit)
    has_body = staticmethod(lower_ruby.has_body)

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.parts: Dict[str, List[JavaClass]] = {}       # class fqn -> its definitions (a reopened class)
        self.toplevel: Dict[str, List[JavaMethod]] = {}   # a file's top-level def: callable anywhere

    # -- loading -----------------------------------------------------------------------------

    def add_file(self, path: str, source: str):
        try:
            unit = self.parse(path, source)
        except RecursionError:
            self.errors.append((path, "could not parse: nesting too deep"))
            return
        self.units.append(unit)
        for c in unit.classes:
            self.unit_of[id(c)] = unit
            if c.kind == "file":
                self.classes[c.fqn] = c
                for m in c.methods:
                    if m.name != "{main}":
                        self.toplevel.setdefault(m.name, []).append(m)
                continue
            self.parts.setdefault(c.fqn, []).append(c)
            first = self.classes.get(c.fqn)
            if first is None:
                self.classes[c.fqn] = c
                self.by_simple.setdefault(c.name, []).append(c)
            else:                                         # reopened: one class
                if not first.superclass and c.superclass:
                    first.superclass = c.superclass
                first.interfaces += [i for i in c.interfaces if i not in first.interfaces]
                first.fields.update(c.fields)

    def finish_loading(self):
        for fqn, parts in self.parts.items():
            c = self.classes[fqn]
            unit = self.unit_of[id(parts[0])]
            supers = [self.resolve(unit, c, s) for s in [c.superclass, *c.interfaces] if s]
            supers = [s for s in supers if s and s != fqn]
            if supers:
                self.model.supertypes.setdefault(fqn, set()).update(supers)
            for s in supers:
                self._impls.setdefault(s, []).append(c)

    def methods(self):
        for c in list(self.classes.values()):
            for part in (self.parts.get(c.fqn) or [c]):
                yield from part.methods

    # -- names and types ---------------------------------------------------------------------

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        name = name.lstrip(":")
        if name in self.PRIMITIVES:
            return name
        c = cls
        while c is not None:                              # Api::V1 then Api then the top level
            prefix = c.fqn if c.kind != "file" else ""
            while prefix:
                if f"{prefix}::{name}" in self.classes:
                    return f"{prefix}::{name}"
                prefix = prefix.rpartition("::")[0]
            c = c.outer
        if cls is not None and cls.namespace:
            prefix = cls.namespace
            while prefix:
                if f"{prefix}::{name}" in self.classes:
                    return f"{prefix}::{name}"
                prefix = prefix.rpartition("::")[0]
        return name

    def is_const(self, name: str) -> bool:
        head = name.lstrip(":").split("::", 1)[0]
        return head[:1].isupper()

    def static_class(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        """The class a constant names: ``File`` in ``File.read(x)``, ``User`` in ``User.where(q)``."""
        if not isinstance(op, il.Var) or op.is_temp or op.name in types and op.name != "this":
            return None
        if op.name == "this":
            return None
        if self.is_const(op.name):
            return self.resolve(self.unit_of[id(m.cls)], m.cls, op.name)
        return None

    def receiver_type(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        if isinstance(op, il.Const) and isinstance(op.value, str):
            return "String"
        if isinstance(op, il.Var) and op.name in types:
            return types[op.name]
        return None

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None, static: Optional[bool] = None) -> List[JavaMethod]:
        """``name`` on class ``fqn``, its superclass chain or the modules it includes."""
        seen = seen if seen is not None else set()
        if not fqn or fqn in seen:
            return []
        seen.add(fqn)
        out = [m for part in self.parts.get(fqn, []) for m in part.methods
               if m.name == name and (static is None or m.is_static == static)]
        if out:
            return out
        c = self.classes.get(fqn)
        if c is not None and c.kind != "file":
            unit = self.unit_of[id(self.parts.get(fqn, [c])[0])]
            for s in [c.superclass, *c.interfaces]:
                if s:
                    out += self.find_methods(self.resolve(unit, c, s), name, nargs, seen, static)
                    if out:
                        return out
        return out

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.method in ("@cbarg",) or ins.func is not None:
            return []
        if ins.new:
            fqn = self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
            return self.find_methods(fqn, "<init>", len(ins.args), static=False)
        if ins.receiver is None or (isinstance(ins.receiver, il.Var) and ins.receiver.name == "this"):
            if m.cls.kind != "file":                      # a method of this class (self.x or x)
                found = self.find_methods(m.cls.fqn, ins.method or "", len(ins.args), static=m.is_static)
                if found:
                    return found
            return list(self.toplevel.get(ins.method or "", [])) if ins.receiver is None else []
        sc = self.static_class(m, ins.receiver, types)
        if sc and sc in self.classes:
            return self.find_methods(sc, ins.method or "", len(ins.args), static=True)
        rt = self.receiver_type(m, ins.receiver, types)
        if rt and rt in self.classes:
            return self.find_methods(rt, ins.method or "", len(ins.args), static=False)
        return []

    def callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        return self._callees(m, ins, types)

    def call_type(self, m: JavaMethod, ins: il.Call, types, callees) -> Optional[str]:
        if ins.new:
            return self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
        if callees or ins.method in ("@cbarg",):
            return None
        if ins.receiver is None:
            return self.model.returns.get((FUNCTIONS, ins.method or ""))
        rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types)
        for anc in (self.model.ancestors(rt) if rt else []):
            r = self.model.returns.get((anc, ins.method))
            if r:
                return r
        return None

    def method_types(self, m: JavaMethod) -> Dict[str, str]:
        types = super().method_types(m)
        if m.cls.kind == "file":
            types.pop("this", None)
        return types

    def param_env(self, m: JavaMethod):
        return {}                                         # Ruby's sources are calls (params, request)

    def textual(self, ptype) -> bool:
        return (ptype or "") not in NUMERIC

    @staticmethod
    def is_private(m: JavaMethod) -> bool:
        return m.name.startswith("_")

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "RubyFunctionAnalysis":
        return RubyFunctionAnalysis(self, m, env, summary_mode)

    # pattern rules stay even when they share an id with a rule this engine tracks: SAST-DOS-002 for
    # (a+)+, SAST-XSS-001 for .html_safe
    KEEP_PATTERNS = True

    def _compute_replaces(self):
        """The taint rules of the categories the packs have a sink for."""
        from .. import rules
        cats = {s.category for sinks in self.model.sinks.values() for s in sinks}
        return {rules.TAINT_RULE_FOR[c] for c in cats if c in rules.TAINT_RULE_FOR}


class RubyFunctionAnalysis(JavaFunctionAnalysis):
    pure_methods: dict = {}

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._shims: Dict[int, il.Call] = {}

    def transfer(self, ins: il.Instr):
        if isinstance(ins, il.StoreSub) and isinstance(ins.obj, il.Var):     # response.headers["X"] = v
            d = self.fn.defs.get(ins.obj.name)
            owner = self.fn.defs.get(d.receiver.name) if isinstance(d, il.Call) and isinstance(d.receiver, il.Var) else None
            if isinstance(d, il.Call) and d.method in ("headers", "header") and (
                    d.receiver is None or isinstance(owner, il.Call) and owner.method == "response"):
                t = self.val(ins.src)
                if t is not None and "header" not in t.sanitized and "numeric" not in t.sanitized:
                    self.sink_reached(t, "header", "response.headers[...]=", ins.node)
        super().transfer(ins)

    def container_call(self, ins: il.Call, arg_t):
        return False, None

    def ancestors_of(self, ins: il.Call):
        """(type, the types whose pack entries apply) for a library call."""
        model = self.p.model
        if ins.new:
            rt = self.types.get(ins.dst) or ins.name
            return rt, model.ancestors(rt) if rt else []
        if ins.receiver is None or (isinstance(ins.receiver, il.Var) and ins.receiver.name == "this"):
            own = [a for a in self.p.class_ancestors(self.method.cls) if a not in self.p.classes and a != ANY] \
                if self.method.cls.kind != "file" else []
            return FUNCTIONS, [FUNCTIONS, *own] if ins.receiver is None else [*own, ANY]
        rt = self.p.receiver_type(self.method, ins.receiver, self.types) or \
            self.p.static_class(self.method, ins.receiver, self.types)
        out = model.ancestors(rt) if rt else []
        if rt in self.p.classes:                          # a model class: User.where(...)
            out = out + [a for a in self.p.class_ancestors(self.p.classes[rt]) if a not in out]
        if not (rt and rt in model.known_types):
            out = out + [ANY]                             # File.read(x) is File's; Foo.x may be anything's
        return rt, out

    def typed(self, op) -> List[str]:
        rt = self.p.receiver_type(self.method, op, self.types)
        out = self.p.model.ancestors(rt) if rt else []
        return out + [ANY] if not (rt and rt in self.p.model.known_types) else out

    def bound_sql(self, op) -> bool:
        """``where(name: x)`` / ``where(["name = ?", x])``: the values are bound, not spliced."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "dict":
            return True
        if isinstance(d, il.Build) and d.kind == "list" and len(d.parts) > 1 and isinstance(d.parts[0], il.Const) \
                and isinstance(d.parts[0].value, str):
            return True
        if isinstance(d, il.Call) and d.method in HASH_RESULTS and d.receiver is not None:
            return True                                   # where(params.slice(:id)): a hash of conditions
        return False

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        if ops is not None and arg_t and ops and any(
                s.category == "sql" for anc in ancestors for s in self.p.model.sinks.get((anc, member), [])) \
                and self.bound_sql(ops[0]):
            arg_t = [None] + list(arg_t[1:])
        return super().model_sinks(ancestors, member, arg_t, node, rt, ops)

    def library_call(self, ins: il.Call, receiver_t, arg_t) -> Optional[Taint]:
        from .. import rules
        from .python_taint_v2 import PASS_THROUGH_SINKS
        model = self.p.model
        method = "<init>" if ins.new else (ins.method or "")
        rt, ancestors = self.ancestors_of(ins)
        node = ins.node
        if method in RECEIVER_SINKS and receiver_t is not None:
            cat, label = RECEIVER_SINKS[method]
            if cat not in receiver_t.sanitized and self.accepts(cat, receiver_t):
                self.sink_reached(receiver_t, cat, label, node)
        if method == "render" and ins.receiver is None:
            self.render(ins)
        self.model_sinks(ancestors, method, arg_t, node, rt, ins.args)
        src = self.model_source(ancestors, method, node)
        if src is not None:
            return src
        if method in ("dig", "fetch", "values_at") and isinstance(ins.receiver, il.Var) and \
                ins.receiver.name.lstrip(":")[:1].isupper() and receiver_t is None and self.fixed(ins.receiver):
            return arg_t[1] if method == "fetch" and len(arg_t) > 1 else None      # FILES.dig(kind, name): what the program wrote down
        static = ins.new or ins.receiver is None or self.p.static_class(self.method, ins.receiver, self.types)
        if ins.receiver is not None and not ins.new and RECORD_LOOKUP.match(method) and                 (static or rt in self.p.classes or rt in ("ActiveRecord::Relation",)) and                 not any(model.sinks.get((anc, method)) for anc in ancestors if anc != ANY):
            return None                                   # User.find_by(token: x): a stored record
        everything = merge(*arg_t) if static else merge(receiver_t, *arg_t)
        if everything is None:
            return None
        maker = ins.name if ins.new else rt if ins.receiver is not None and method in RECORD_MAKERS else None
        if (maker is not None or ins.receiver is not None and method in RECORD_MAKERS) and not URL_CLASS.search(maker or ""):
            everything = everything.sanitize({"redirect"})    # redirect_to @user goes to that record's own page
        if ins.receiver is None and ROUTE_HELPER.match(method):
            return everything.sanitize({"redirect"}, (f"{method}()", self.m.path, getattr(node, "lineno", 0)))
        for anc in ancestors:
            cats = model.sanitizers.get((anc, method))
            if cats:
                by = (f"{method}()", self.m.path, getattr(node, "lineno", 0))
                if "*" in cats:
                    if (anc, method) in model.numeric:
                        return everything.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}, by)
                    return None
                return everything.sanitize(cats, by)
        known = any((anc, method) in model.propagators for anc in ancestors)
        simple = rt if rt and rt not in (FUNCTIONS, ANY) else ""
        name = f"{simple}.{method}" if simple else method
        if not known:
            self.note_unmodelled(ins, rt, method, everything, arg_t, receiver_t, ancestors)
        result = everything if known else everything.weaken()
        if any(s.category not in PASS_THROUGH_SINKS | {"deser"}
               for anc in ancestors for s in model.sinks.get((anc, method), [])):
            result = result.sanitize({"xss"})
        return result.step(self.ts(node, f"through {name}()"))

    def guard_facts(self, cond, good: bool = True):
        """``TYPES.key?(x)``, ``TYPES.include?(x)`` on a constant or another value nobody else controls: an allow-list."""
        out = list(super().guard_facts(cond, good))
        d = self.fn.defs.get(cond.name) if isinstance(cond, il.Var) and cond.is_temp else None
        if isinstance(d, il.Call) and d.method in ("key?", "has_key?", "member?", "include?") and len(d.args) == 1 and \
                d.receiver is not None and self.val(d.receiver) is None:
            var = self.root(d.args[0])
            name = d.receiver.name if isinstance(d.receiver, il.Var) else ""
            if var and (d.method != "include?" or name[:1].isupper() or self.cval(d.receiver) is not _NO):
                out.append((True, var, ("clean", None)))
        return out

    def render(self, ins: il.Call):
        """``render inline: x`` compiles ``x`` as an ERB template."""
        for op in ins.args:
            d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
            if not (isinstance(d, il.Build) and d.kind == "dict"):
                continue
            n = self.fn.dict_sizes.get(op.name, 0)
            keys, vals = d.parts[:n], d.parts[n:]
            for k, v in zip(keys, vals):
                if isinstance(k, il.Const) and k.value == "inline":
                    t = self.deep(v)
                    if t is not None and "ssti" not in t.sanitized and self.accepts("ssti", t):
                        self.sink_reached(t, "ssti", "render inline: (an ERB template from text)", ins.node)
