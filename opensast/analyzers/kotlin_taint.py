"""Kotlin taint engine: tree-sitter parse (``lower_kotlin``), IL, the Java engine and the Java packs.

Kotlin runs on the JVM and calls the same libraries, so the Java model applies as is; what
differs is handled here:

* **Top-level functions** of a package are found from any file of that package, and from
  files that import them (``import com.x.util.clean``).
* **Properties.** ``req.queryString`` on a library type is the getter ``getQueryString()``
  (``isSecure`` is ``isSecure()``), so the packs' sources, sinks and ``[[returns]]`` match.
* **Handler parameters** annotated ``@RequestParam``, ``@PathVariable``, ... are sources, as
  in Java (the annotations are the packs' ``[[param_source]]``).
"""
from __future__ import annotations

from typing import Dict, List, Optional

from ..ir import il
from ..ir import lower_kotlin
from ..ir.lower_java import JavaMethod
from ..models import TraceStep
from ..packs import java_model
from .java_taint import JavaFunctionAnalysis, JavaProject
from .python_analyzer import Taint


def getter_names(attr: str) -> List[str]:
    if attr.startswith("is") and attr[2:3].isupper():
        return [attr]
    return [f"get{attr[:1].upper()}{attr[1:]}"] if attr[:1].islower() else []


class KotlinProject(JavaProject):
    LANG = "kotlin"
    SPEC_EXT = ".kt"

    parse = staticmethod(lower_kotlin.parse_unit)
    has_body = staticmethod(lower_kotlin.has_body)

    def __init__(self, model=None, local_sources: bool = False):
        super().__init__(model or java_model.default("java"), local_sources=local_sources)
        self.package_functions: Dict[str, Dict[str, List[JavaMethod]]] = {}   # package -> name -> functions

    def add_file(self, path: str, source: str):
        n = len(self.units)
        super().add_file(path, source)
        for unit in self.units[n:]:
            for c in unit.classes:
                if c.name.endswith("Kt") and c.fqn.endswith(c.name) and not c.superclass:
                    for m in c.methods:
                        if m.name not in ("<init>", "<clinit>"):
                            self.package_functions.setdefault(unit.package, {}).setdefault(m.name, []).append(m)

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.method == "@cbarg" or ins.func is not None:
            return []
        found = super()._callees(m, ins, types)
        if found or ins.receiver is not None or ins.new:
            return found
        unit = self.unit_of[id(m.cls)]
        name = ins.method or ""
        out = list(self.package_functions.get(unit.package, {}).get(name, []))
        if not out and name in unit.imports:             # import com.x.util.clean
            pkg = unit.imports[name].rpartition(".")[0]
            out = list(self.package_functions.get(pkg, {}).get(name, []))
        if not out:
            for pkg in unit.wildcards:
                out += self.package_functions.get(pkg, {}).get(name, [])
        return out

    def field_type(self, m: JavaMethod, ins: il.LoadAttr, types) -> Optional[str]:
        t = super().field_type(m, ins, types)
        if t:
            return t
        rt = self.receiver_type(m, ins.obj, types)
        if rt and rt not in self.classes:
            for g in getter_names(ins.attr):
                for anc in self.model.ancestors(rt):
                    r = self.model.returns.get((anc, g))
                    if r:
                        return r
        return None

    def param_env(self, m: JavaMethod) -> Dict[str, Taint]:
        env: Dict[str, Taint] = {}
        unit = self.unit_of[id(m.cls)]
        for p, names in getattr(m, "annotated_params", []):
            nm = lower_kotlin.first(p, "identifier", "simple_identifier")
            if nm is None:
                continue
            pname = nm.text.decode("utf-8", "replace")
            for a in names:
                label = self.model.param_sources.get(a)
                if label:
                    label = label.replace("{param}", pname)
                    ty = lower_kotlin.first(p, "user_type", "nullable_type")
                    t = self.bound(m, ty.text.decode("utf-8", "replace") if ty is not None else "", Taint(
                        label, (TraceStep(unit.path, p.start_point[0] + 1, p.start_point[1] + 1,
                                          f"source: {label}"),)))
                    if t is not None:
                        env[pname] = t
                    break
        return env

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "KotlinFunctionAnalysis":
        return KotlinFunctionAnalysis(self, m, env, summary_mode)


# Kotlin's conversions of text (extension functions, not in the Java packs)
NUMERIC_CONVERSIONS = {"toInt", "toLong", "toShort", "toByte", "toDouble", "toFloat", "toBigDecimal", "toBigInteger",
                       "toIntOrNull", "toLongOrNull", "toShortOrNull", "toByteOrNull", "toDoubleOrNull",
                       "toFloatOrNull", "toBoolean", "toBooleanStrict", "toBooleanStrictOrNull", "toUInt", "toULong"}


class KotlinFunctionAnalysis(JavaFunctionAnalysis):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._getter_calls: Dict[int, Optional[il.Call]] = {}

    def getter_call(self, ins: il.LoadAttr) -> Optional[il.Call]:
        """``req.queryString`` on a library type: the call ``req.getQueryString()``."""
        key = id(ins)
        if key in self._getter_calls:
            return self._getter_calls[key]
        call = None
        rt = self.p.receiver_type(self.method, ins.obj, self.types)
        owner = self.p.class_for(rt) if rt else None
        if rt and (owner is None or ins.attr not in owner.fields) and rt not in self.p.PRIMITIVES:
            model = self.p.model
            for g in getter_names(ins.attr):
                if any((anc, g) in model.sources or (anc, g) in model.propagators or (anc, g) in model.returns or
                       model.sinks.get((anc, g)) or model.sanitizers.get((anc, g)) for anc in model.ancestors(rt)):
                    call = il.Call(ins.dst, g, (), receiver=ins.obj, method=g)
                    call.node = ins.node
                    break
        self._getter_calls[key] = call
        return call

    def library_call(self, ins: il.Call, receiver_t, arg_t) -> Optional[Taint]:
        if ins.method in NUMERIC_CONVERSIONS and ins.receiver is not None and not ins.args:
            from .. import rules
            if receiver_t is None:
                return None
            return receiver_t.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"},
                                       (f"{ins.method}()", self.m.path, getattr(ins.node, "lineno", 0)))
        return super().library_call(ins, receiver_t, arg_t)

    def transfer(self, ins: il.Instr):
        if isinstance(ins, il.LoadAttr) and not ins.attr.startswith("@"):
            call = self.getter_call(ins)
            if call is not None:
                self.consts.pop(ins.dst, None)
                self.java_call(call)
                return
        super().transfer(ins)
