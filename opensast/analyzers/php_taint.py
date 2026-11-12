"""PHP taint engine (the only PHP engine): tree-sitter parse, IL, the v2 solver.

The typed engine (``java_taint``) with PHP's meaning:

* **Inputs.** Superglobals (``$_GET``, ``$_POST``, ``$_COOKIE``, the request keys of
  ``$_SERVER`` ...) are untrusted in every function; ``$_SESSION`` and ``$_ENV``, command
  output and file contents only with ``--local-sources``.
* **Functions** are resolved by name through the namespace and ``use`` imports, and
  summarised like methods; library functions are modelled in the packs
  (``functions = [...]``), library classes by type (``mysqli``, ``PDO``, ``DOMXPath``).
  Types come from ``new``, type hints, ``mysqli_connect()`` and the like.
* **Each file's top-level code** is analysed as a function of its own.
* **Checks PHP code uses**: ``in_array($x, [...])`` and ``in_array($x, $allowed)`` allow-lists,
  ``preg_match()`` with a pattern that only lets letters and digits through, ``is_numeric()``
  and the ``ctype_*`` functions, ``filter_var()`` with a validating filter.
* **Values PHP code builds**: ``sprintf``/``printf`` with ``%d`` (a number) or ``%s``
  (the text), ``filter_var()`` with a sanitising filter, ``preg_replace()`` that removes every
  character outside a letters-and-digits class, ``(int)`` casts, ``.`` concatenation of constants.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from .. import rules
from ..ir import il
from ..ir import lower_php
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit
from ..packs import php_model
from .java_taint import JavaFunctionAnalysis, JavaProject
from .python_analyzer import Taint, merge
from .python_taint_v2 import _NO

FUNCTIONS = php_model.FUNCTIONS
OUT_PARAMS = {"exec": (1, "local"), "preg_match": (2, 1), "preg_match_all": (2, 1), "parse_str": (1, 0),
              "mb_parse_str": (1, 0), "mb_ereg": (2, 1), "ereg": (2, 1)}
ARITHMETIC = {"+", "-", "*", "/", "%", "**", "<<", ">>", "&", "|", "^"}
ALL_SAFE = set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}
SAFE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
PROBE_CHARS = "'\"<>;&|`$()*\\/.-: =,%#\n\t{}[]!?@+~^"
# filter_var(): validating filters (a guard or a value) and sanitising ones
FILTERS = {
    "filter_validate_int": ALL_SAFE, "filter_validate_float": ALL_SAFE, "filter_validate_boolean": ALL_SAFE,
    "filter_validate_bool": ALL_SAFE, "filter_validate_ip": ALL_SAFE - {"redirect"},
    "filter_sanitize_number_int": ALL_SAFE, "filter_sanitize_number_float": ALL_SAFE,
    "filter_validate_email": {"xss", "header"}, "filter_sanitize_email": {"xss", "header"},
    "filter_validate_url": {"header"}, "filter_sanitize_url": {"header"},
    "filter_sanitize_special_chars": {"xss", "header", "q:'", 'q:"'},
    "filter_sanitize_full_special_chars": {"xss", "header", "q:'", 'q:"'},
    "filter_sanitize_string": {"xss", "header"}, "filter_sanitize_stripped": {"xss", "header"},
    "filter_sanitize_encoded": {"xss", "header", "sql", "cmd", "ldap", "xpath"},
    "filter_sanitize_magic_quotes": {"q:'", 'q:"'}, "filter_sanitize_add_slashes": {"q:'", 'q:"'},
}
# where an HTML escaper does not help: the start of a URL attribute (javascript:...), or inside
# <script> outside a string literal (alert(1) needs no special character)
URL_ATTR = re.compile(r"""(?is)\b(?:href|action|formaction|xlink:href)\s*=\s*["']?\s*$""")
SCRIPT_OPEN = re.compile(r"(?is)<script\b[^>]*>(?:(?!</script>).)*$")
SPRINTF = re.compile(r"%(?:(\d+)\$)?[-+ 0]*(?:'.)?-?\d*(?:\.\d+)?([bcdeEfFgGosuxX%])")


def php_str(v) -> str:
    if v is True:
        return "1"
    if v is False or v is None:
        return ""
    if isinstance(v, float):
        return repr(v).rstrip("0").rstrip(".") if v != int(v) else str(int(v))
    return str(v)


def allowed_chars(pattern: str) -> Optional[set]:
    """Characters a string matching ``pattern`` (a PHP ``/.../flags`` regex) can contain,
    probed with Python's ``re``; None when the pattern is not a usable check."""
    m = re.fullmatch(r"(.)(.*)\1([a-zA-Z]*)", pattern, re.S)
    if not m or m.group(1).isalnum():
        return None
    body, flags = m.group(2), m.group(3)
    try:
        rx = re.compile(body, re.I if "i" in flags else 0)
    except re.error:
        return None
    if not (body.startswith("^") or body.startswith("\\A")) or not (body.endswith("$") or body.endswith("\\z")):
        return None                                         # a search, not a whole-value check
    seeds = ["a", "1", "abc", "123", "a1"]
    if not any(rx.fullmatch(s) for s in seeds):
        return None
    allowed = {c for c in "abcxyzABCXYZ0123456789_" if rx.fullmatch(c) or rx.fullmatch("a" + c) or rx.fullmatch(c * 2)}
    for c in PROBE_CHARS:
        for s in seeds:
            if rx.fullmatch(s + c) or rx.fullmatch(c + s) or rx.fullmatch(s + c + s):
                allowed.add(c)
                break
    return allowed


class PHPProject(JavaProject):
    LANG = "php"
    SPEC_EXT = ".php"
    PRIMITIVES = {"mixed", "int", "float", "string", "bool", "array", "object", "null", "void", "callable", "iterable",
                  "self", "static", "false", "true", "never"}
    LIST_TYPES: set = set()
    MAP_TYPES: set = set()
    NUMERIC_TYPES = {"int", "float", "bool"}
    NORMALISING = ("realpath",)
    STRING_TYPE = "string"
    OBJECT_TYPE = "mixed"
    PROPERTIES_TYPE = "<none>"
    EQUALS: tuple = ()
    CONTAINS: tuple = ()
    STRING_RESULTS: tuple = ()

    parse = staticmethod(lower_php.parse_unit)
    has_body = staticmethod(lower_php.has_body)

    def __init__(self, model: Optional[php_model.PHPModel] = None, local_sources: bool = False):
        self.functions: Dict[str, List[JavaMethod]] = {}
        super().__init__(model or php_model.default(), local_sources)

    def add_file(self, path: str, source: str):
        super().add_file(path, source)
        unit = self.units[-1] if self.units and self.units[-1].path == path else None
        for c in (unit.classes if unit is not None else []):
            if c.kind == "functions":
                for m in c.methods:
                    self.functions.setdefault(m.name, []).append(m)

    # -- names -------------------------------------------------------------------------------

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        name = name.lower()
        if name in self.PRIMITIVES and name not in ("self", "static"):
            return name
        if name in ("self", "static", "this"):
            return cls.fqn if cls is not None else name
        if name == "parent":
            return cls.interfaces[0] if cls is not None and cls.interfaces else None
        if name.startswith("\\"):
            return name[1:]
        head, _, rest = name.partition("\\")
        if head in unit.aliases:
            return unit.aliases[head] + ("\\" + rest if rest else "")
        ns = cls.namespace if cls is not None else unit.package
        cand = f"{ns}\\{name}" if ns else name
        if cand in self.classes or cand in self.model.known_types:
            return cand
        if name in self.classes or name in self.model.known_types:
            return name
        found = self.by_simple.get(name.rsplit("\\", 1)[-1], [])
        if len(found) == 1:
            return found[0].fqn
        return cand if ns and "\\" not in name and cand in self.classes else name

    def static_class(self, m: JavaMethod, op, types) -> Optional[str]:
        if isinstance(op, il.Var) and op.name.startswith("::"):
            return self.resolve(self.unit_of[id(m.cls)], m.cls if m.cls.kind not in ("file", "functions") else None,
                                op.name[2:])
        return None

    def function_named(self, m: JavaMethod, name: str) -> List[JavaMethod]:
        unit = self.unit_of[id(m.cls)]
        name = name.lower().lstrip("\\")
        ns = unit.package
        if "\\" in name:
            head, _, rest = name.partition("\\")
            if head in unit.aliases:
                name = unit.aliases[head] + "\\" + rest
        for cand in ([f"{ns}\\{name}"] if ns and "\\" not in name else []) + [name]:
            if cand in self.functions:
                return self.nearest_functions(unit, self.functions[cand])
        return []

    def nearest_functions(self, unit: JavaUnit, found: List[JavaMethod]) -> List[JavaMethod]:
        """One name defined in several files (several apps in one tree, or a function each
        page declares for itself): the definitions in the file nearest the caller."""
        if len(found) < 2:
            return found
        import os
        own = [f for f in found if self.unit_of[id(f.cls)] is unit]
        if own:
            return own
        score = {id(f): len(os.path.commonprefix([self.unit_of[id(f.cls)].path, unit.path])) for f in found}
        best = max(score.values())
        return [f for f in found if score[id(f)] == best]

    def callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.receiver is None and not ins.new:
            return self.function_named(m, ins.name or "")
        return super().callees(m, ins, types)

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.new:
            fqn = self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
            return self.find_methods(fqn, "<init>", len(ins.args)) if fqn in self.classes else []
        if ins.receiver is not None:
            rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types)
            if rt and (rt in self.classes or rt in self._impls):
                return self.find_methods(rt, ins.method, len(ins.args))
        return []

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None) -> List[JavaMethod]:
        # PHP methods may be called with fewer arguments than parameters (defaults)
        seen = seen if seen is not None else set()
        if fqn in seen:
            return []
        seen.add(fqn)
        out: List[JavaMethod] = []
        c = self.classes.get(fqn)
        if c is not None:
            own = [x for x in c.methods if x.name == name and self.has_body(x)]
            out += own
            if not own:
                unit = self.unit_of[id(c)]
                for s in c.interfaces:
                    out += self.find_methods(self.resolve(unit, c, s), name, nargs, seen)
        for impl in self._impls.get(fqn, []):
            for x in self.find_methods(impl.fqn, name, nargs, seen):
                if x not in out:
                    out.append(x)
        return out

    def call_type(self, m: JavaMethod, ins: il.Call, types, callees) -> Optional[str]:
        if ins.new:
            return self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
        if ins.receiver is None and not callees:
            r = self.model.returns.get((FUNCTIONS, (ins.method or "").lower()))
            if r:
                return r
            if (ins.method or "") in ("intval", "count", "strlen", "floatval", "abs"):
                return "int"
        return super().call_type(m, ins, types, callees)

    def _is_value(self, m: JavaMethod, name: str, types) -> bool:
        return not name.startswith("::")

    def param_env(self, m: JavaMethod) -> Dict[str, Taint]:
        return {}

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "PHPFunctionAnalysis":
        return PHPFunctionAnalysis(self, m, env, summary_mode)


# Laravel query builder / Eloquent raw-SQL methods: a SQL sink on any receiver whose type is not
# known (User::whereRaw(...) with the model defined outside the scanned folder).
UNTYPED_SQL = {"whereraw", "orwhereraw", "havingraw", "orhavingraw", "orderbyraw", "selectraw", "groupbyraw",
               "fromraw"}


class PHPFunctionAnalysis(JavaFunctionAnalysis):
    pure_methods: dict = {}

    def library_call(self, ins: il.Call, receiver_t, arg_t):
        if (ins.method or "").lower() in UNTYPED_SQL and arg_t and arg_t[0] is not None and \
                ins.receiver is not None and not self.p.receiver_type(self.method, ins.receiver, self.types):
            t = arg_t[0]
            if "sql" not in t.sanitized and self.accepts("sql", t):
                self.sink_reached(t, "sql", f"{ins.method}()", ins.node)
        return super().library_call(ins, receiver_t, arg_t)

    def __init__(self, project: PHPProject, method: JavaMethod, env, summary_mode: bool):
        env = dict(env)
        if not summary_mode:
            for name, sg in project.model.superglobals.items():
                if sg.local and not project.local_sources:
                    continue
                if name not in env:
                    env[name] = Taint(sg.label, ())
        super().__init__(project, method, env, summary_mode)
        consts = dict(self.initial_consts)
        for c in method.cls.constants:
            consts.setdefault(f"#const:{c}", method.cls.constants[c])
        self.initial_consts = consts
        self._shims: Dict[int, il.Call] = {}

    def val(self, op):
        t = super().val(op)
        if t is not None and not t.steps and isinstance(op, il.Var) and op.name in self.p.model.superglobals:
            return None                                      # read through a subscript, not bare
        return t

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
        if isinstance(ins, il.BinOp) and ins.op == ".":
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, merge(self.val(ins.left), self.val(ins.right)))
            a, b = self.cval(ins.left), self.cval(ins.right)
            if a is not _NO and b is not _NO:
                r = php_str(a) + php_str(b)
                if len(r) <= 10_000:
                    self.set_const(ins.dst, r)
            return
        if isinstance(ins, il.LoadSub) and isinstance(ins.obj, il.Var) and ins.obj.name in self.p.model.superglobals:
            sg = self.p.model.superglobals[ins.obj.name]
            self.consts.pop(ins.dst, None)
            t = self.env.get(ins.obj.name)
            if t is not None:
                key = self.cval(ins.index)
                if sg.keys is not None and (key is _NO or key not in sg.keys) and \
                        not (isinstance(key, str) and key.startswith("HTTP_")):
                    t = None                                 # $_SERVER['DOCUMENT_ROOT']
                elif t is not None:
                    where = f"[{key!r}]" if key is not _NO else "[...]"
                    t = Taint(t.origin, (self.ts(ins.node, f"source: {t.origin.replace(')', where + ')', 1)}"),),
                              t.sanitized, t.confidence)
            self.bind(ins.dst, t)
            return
        if isinstance(ins, il.Assign) and isinstance(ins.src, il.Var) and ins.src.name in self.p.model.superglobals:
            sg = self.p.model.superglobals[ins.src.name]
            t = self.env.get(ins.src.name)               # $x = $_GET: the whole array
            if t is not None and sg.keys is None:
                t = Taint(t.origin, (self.ts(ins.node, f"source: {t.origin}"),), t.sanitized, t.confidence)
                self.consts.pop(ins.dst, None)
                self.bind(ins.dst, t)
                return
        if isinstance(ins, il.BinOp) and ins.op in ARITHMETIC:
            # PHP arithmetic always yields an int or a float ($x + 0, $x * 1, $x += 0)
            a, b = self.cval(ins.left), self.cval(ins.right)
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, None)
            if a is not _NO and b is not _NO:
                from .java_taint import java_binop
                v = java_binop(ins.op, a, b) if not isinstance(a, str) and not isinstance(b, str) else _NO
                self.set_const(ins.dst, v)
            return
        if isinstance(ins, il.StoreSub) and isinstance(ins.index, il.Var) and ins.index.name == "@each":
            path = self.slot_path(ins.obj)                  # $a[] = $x: append to the list
            if path and (path + "#len") in self.consts:
                app = il.Call("@append", "append", (ins.src,), receiver=ins.obj, method="append")
                app.node = ins.node
                from .python_taint_v2 import FunctionAnalysisV2
                FunctionAnalysisV2.container_call(self, app, [self.deep(ins.src)])
                self.note_store(ins.obj, ins.src)
                return
        if isinstance(ins, il.Build) and ins.kind == "cast" and self.types.get(ins.dst) in self.p.NUMERIC_TYPES:
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, None)                         # (int) $x
            return
        super().transfer(ins)

    def scoped(self, t):
        return super().scoped(t)

    # -- calls -------------------------------------------------------------------------------

    def java_call(self, ins: il.Call):
        m = (ins.method or "").lower()
        if ins.receiver is None and not ins.new and id(ins) not in self.p._calls:
            if m in ("sprintf", "vsprintf", "printf", "vprintf"):
                self.formatted(ins, m)
                return
            if m == "filter_var" and len(ins.args) >= 2:
                self.filter_var(ins)
                return
            if m in ("substr_replace", "str_word_count", "sscanf") and ins.args and self.value_rule(ins, m):
                return
            if m in ("filter_input", "filter_input_array") and ins.args:
                self.filter_input(ins, m)
                return
            if m in ("preg_replace", "preg_replace_callback") and len(ins.args) >= 3:
                if self.preg_replace(ins):
                    return
            if m in OUT_PARAMS:
                super().java_call(self._shim(ins, m))
                self.out_param(ins, m)
                return
            if m == "settype" and len(ins.args) == 2 and \
                    str(self.cval(ins.args[1])).lower() in ("int", "integer", "float", "double", "bool", "boolean"):
                var = self.root(ins.args[0])               # settype($x, "int") converts $x in place
                if var:
                    self.env[var] = None
                    self.consts.pop(var, None)
                self.bind(ins.dst, None)
                return
            if m == "header":
                self._header_kind = self.header_kind(ins)
                try:
                    return super().java_call(self._shim(ins, m))
                finally:
                    self._header_kind = None
            return super().java_call(self._shim(ins, m))
        super().java_call(ins)

    def _shim(self, ins: il.Call, m: str) -> il.Call:
        shim = self._shims.get(id(ins))
        if shim is None:                                    # a library function: a member of <php>
            shim = il.Call(ins.dst, ins.name, ins.args, receiver=il.Var(f"::{FUNCTIONS}"), method=m)
            shim.node = ins.node
            self._shims[id(ins)] = shim
        return shim

    def out_param(self, ins: il.Call, m: str):
        """Functions that write a by-reference argument: exec($cmd, $output),
        preg_match($re, $subject, $matches), parse_str($query, $result)."""
        out_i, src = OUT_PARAMS[m]
        if out_i >= len(ins.args):
            return
        var = self.root(ins.args[out_i])
        if not var:
            return
        if src == "local":
            if not self.p.local_sources or self.summary_mode:
                return
            t = Taint(f"command output ({m}())", (self.ts(ins.node, f"source: command output ({m}())"),))
        else:
            t = self.deep(ins.args[src]) if src < len(ins.args) else None
            if t is not None:
                t = t.step(self.ts(ins.node, f"written by {m}() into ${var}"))
        self.env[var] = t
        self.consts.pop(var, None)
        for k in [k for k in self.env if k.startswith(var + "[")]:
            self.env[k] = t

    def pieces_call(self, d: il.Call, depth):
        """sprintf("... '%s' ...", $x): the format's text around each argument."""
        if d.receiver is not None or (d.method or "").lower() not in ("sprintf",) or not d.args:
            return None
        fmt = self.cval(d.args[0])
        if not isinstance(fmt, str):
            return None
        out, pos, seq = [], 0, 0
        for mm in SPRINTF.finditer(fmt):
            out.append(fmt[pos:mm.start()])
            pos = mm.end()
            spec = mm.group(2)
            if spec == "%":
                out.append("%")
                continue
            idx = int(mm.group(1)) if mm.group(1) else seq + 1
            if not mm.group(1):
                seq += 1
            if idx >= len(d.args):
                return None
            if spec == "s":
                f = self.pieces(d.args[idx], depth + 1)
                if f is None:
                    return None
                out += f
            else:
                out.append("0")
        out.append(fmt[pos:])
        return out

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        super().model_sinks(ancestors, member, arg_t, node, rt, ops)
        for anc in ancestors:                            # HTML-escaped data in a context where escaping is not enough
            for sk in self.p.model.sinks.get((anc, member), []):
                if sk.category != "xss" or ops is None:
                    continue
                for i in sk.positions(len(arg_t)):
                    t = arg_t[i]
                    if t is not None and "xss" in t.sanitized and "sql" not in t.sanitized and \
                            "numeric" not in t.sanitized and i < len(ops) and self.escaping_not_enough(ops[i]):
                        self.sink_reached(t, "xss", sk.describe(rt if anc == rt else anc, member) +
                                          " (HTML-escaped, but in a URL or script context)", node)
                        return

    def escaping_not_enough(self, op) -> bool:
        parts = self.pieces(op, 0)
        if not parts:
            return False
        text = ""
        for p in parts:
            if isinstance(p, str):
                text += p
                continue
            if p is None:
                continue
            if "xss" in p.sanitized and "sql" not in p.sanitized and "numeric" not in p.sanitized:
                if URL_ATTR.search(text):
                    return True
                m = SCRIPT_OPEN.search(text)
                if m and not _in_js_string(m.group(0)):
                    return True
            text += "x"
        return False

    def sink_reached(self, t, category, sink, node):
        """header("X-User: " . $x) is header injection, header("Location: " . $x) a redirect."""
        hdr = getattr(self, "_header_kind", None)
        if hdr is not None and category == "redirect":
            category = hdr
        super().sink_reached(t, category, sink, node)

    def header_kind(self, ins: il.Call) -> str:
        parts = self.pieces(ins.args[0], 0) if ins.args else None
        prefix = ""
        for p in parts or []:
            if not isinstance(p, str):
                break
            prefix += p
        if parts is None or re.match(r"[\s'\"]*location\s*:", prefix, re.I) or not prefix.strip():
            return "redirect"
        return "header"

    def formatted(self, ins: il.Call, m: str):
        """sprintf("... %d ... %s ...", $a, $b): a number conversion drops the value's taint."""
        fmt = self.cval(ins.args[0]) if ins.args else _NO
        args = list(ins.args[1:])
        arg_t = [self.deep(a) for a in args]
        if m in ("vsprintf", "vprintf"):
            kept = merge(*arg_t)
            result = kept
            specs = [mm.group(2) for mm in SPRINTF.finditer(fmt)] if isinstance(fmt, str) else None
            if specs is not None and not any(x in ("s", "c") for x in specs if x != "%"):
                result = None                            # vprintf("%d", ...): only numbers come out
        elif isinstance(fmt, str):
            kept_idx, seq, out, ok = set(), 0, [], True
            pos = 0
            for mm in SPRINTF.finditer(fmt):
                out.append(fmt[pos:mm.start()])
                pos = mm.end()
                spec = mm.group(2)
                if spec == "%":
                    out.append("%")
                    continue
                idx = int(mm.group(1)) - 1 if mm.group(1) else seq
                if not mm.group(1):
                    seq += 1
                if spec == "s":
                    kept_idx.add(idx)
                v = self.cval(args[idx]) if idx < len(args) else _NO
                if v is _NO:
                    ok = False
                else:
                    out.append(php_str(v) if spec == "s" else php_str(int(v) if isinstance(v, (int, float, bool))
                                                                    else _leading_int(php_str(v))))
            out.append(fmt[pos:])
            result = merge(*[arg_t[i] for i in kept_idx if i < len(arg_t)])
            if result is not None:
                result = result.step(self.ts(ins.node, f"through {m}()"))
            self.set_const(ins.dst, "".join(out) if ok else _NO)
        else:
            result = merge(*arg_t)
        self.bind(ins.dst, result)
        if m in ("printf", "vprintf") and result is not None and "xss" not in result.sanitized:
            self.sink_reached(result, "xss", "HTML output (printf)", ins.node)

    def filter_var(self, ins: il.Call):
        t = self.deep(ins.args[0])
        name = self.const_name(ins.args[1])
        cats = FILTERS.get(name or "", None)
        if t is not None:
            t = t.sanitize(cats) if cats else t.weaken()
            t = t.step(self.ts(ins.node, "through filter_var()"))
        self.bind(ins.dst, t)
        self.consts.pop(ins.dst, None)

    def value_rule(self, ins: il.Call, m: str) -> bool:
        """What a few string functions return, from their constant arguments."""
        args = [self.cval(a) for a in ins.args]
        if m == "substr_replace" and len(args) >= 3 and args[2] == 0 and (len(args) == 3 or args[3] is None):
            t = self.deep(ins.args[1])                   # substr_replace($x, $r, 0): the whole string is $r
            self.bind(ins.dst, t)
            self.set_const(ins.dst, args[1] if t is None and args[1] is not _NO else _NO)
            return True
        if m == "str_word_count" and (len(args) == 1 or args[1] == 0):
            self.bind(ins.dst, None)                     # the number of words
            self.consts.pop(ins.dst, None)
            return True
        if m == "sscanf" and len(args) >= 2 and isinstance(args[1], str):
            specs = re.findall(r"%\*?\d*(\[|[a-zA-Z])", args[1])
            if not any(x in ("s", "c", "[") for x in specs):
                self.bind(ins.dst, None)                 # sscanf($x, "foo %d"): numbers
                self.consts.pop(ins.dst, None)
                return True
        return False

    def filter_input(self, ins: il.Call, m: str):
        """filter_input(INPUT_GET, "k", FILTER_...) and filter_input_array(INPUT_GET, [k => FILTER_...]):
        request data, through the filter it names (none given: FILTER_DEFAULT, which is raw)."""
        kind = self.const_name(ins.args[0]) or ""
        if kind.upper() in ("INPUT_ENV", "INPUT_SESSION") and not self.p.local_sources or self.summary_mode:
            self.bind(ins.dst, None)
            return
        t = Taint(f"HTTP request data ({m}())", (self.ts(ins.node, f"source: HTTP request data ({m}())"),))
        spec = ins.args[2] if m == "filter_input" and len(ins.args) > 2 else (ins.args[1] if m == "filter_input_array"
                                                                             and len(ins.args) > 1 else None)
        cats = self._filter_spec(spec, 0) if spec is not None else None
        if cats:
            t = t.sanitize(cats)
        self.bind(ins.dst, t)
        self.consts.pop(ins.dst, None)

    def _filter_spec(self, op, depth):
        """The categories a filter definition makes safe: a FILTER_ constant, an options array
        (['filter' => FILTER_...]) or, for filter_input_array, every key's filter (all must agree)."""
        if depth > 3:
            return None
        name = self.const_name(op)
        if name:
            return set(FILTERS.get(name.lower(), ()))
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "dict":
            n = self.fn.dict_sizes.get(op.name) or 0
            keys, vals = [self.cval(k) for k in d.parts[:n]], d.parts[n:]
            if "filter" in keys:
                return self._filter_spec(vals[keys.index("filter")], depth + 1)
            sets = [self._filter_spec(v, depth + 1) for v in vals]
            if sets and all(x is not None for x in sets):
                return set.intersection(*[set(x) for x in sets])
        return None

    def preg_replace(self, ins: il.Call) -> bool:
        """preg_replace('/[^a-z0-9]/', '', $x): what remains is letters and digits."""
        pat, rep = self.cval(ins.args[0]), self.cval(ins.args[1])
        if not isinstance(pat, str) or rep != "":
            return False
        m = re.fullmatch(r"(.)\[\^([^\]]*)\]([+*]?)\1([a-zA-Z]*)", pat)
        w = re.fullmatch(r"(.)(?:\\W|\[\\W\])([+*]?)\1([a-zA-Z]*)", pat)
        if w:
            kept = set(SAFE_CHARS)                      # /\W/: everything but word characters goes
        elif not m:
            return False
        else:
            kept = _class_chars(m.group(2), "i" in m.group(4))
        if kept is None:
            return False
        t = self.deep(ins.args[2])
        if t is not None:
            t = t.step(self.ts(ins.node, "through preg_replace()"))
            if kept <= SAFE_CHARS:
                t = t.sanitize(ALL_SAFE)
        self.bind(ins.dst, t)
        self.consts.pop(ins.dst, None)
        return True

    def const_name(self, op) -> Optional[str]:
        if isinstance(op, il.Var) and op.name.startswith("#const:"):
            return op.name[7:].rsplit("\\", 1)[-1]
        return None

    def cval(self, op):
        v = super().cval(op)
        if v is _NO and isinstance(op, il.Var) and op.name.startswith("#const:"):
            return {"php_eol": "\n", "true": True, "false": False, "null": None,
                    "directory_separator": "/"}.get(op.name[7:].rsplit("\\", 1)[-1], _NO)
        return v

    # -- checks ------------------------------------------------------------------------------

    def guard_facts(self, cond, good: bool = True):
        out = list(super().guard_facts(cond, good))
        if not isinstance(cond, il.Var) or not cond.is_temp:
            return out
        d = self.fn.defs.get(cond.name)
        if isinstance(d, il.Compare) and len(d.ops) == 1 and d.ops[0] in ("==", "!="):
            # gettype($x) == "integer": $x is a number on the side where that holds
            for call, lit in ((d.operands[0], d.operands[1]), (d.operands[1], d.operands[0])):
                g = self.fn.defs.get(call.name) if isinstance(call, il.Var) and call.is_temp else None
                if isinstance(g, il.Call) and (g.method or "").lower() == "gettype" and g.args and \
                        self.cval(lit) in ("integer", "double", "boolean", "NULL"):
                    var = self.root(g.args[0])
                    if var:
                        return out + [(d.ops[0] == "==", var, ("sanitize", ALL_SAFE))]
        if isinstance(d, il.Compare) and len(d.ops) == 1 and d.ops[0] in ("==", "!=", ">", ">="):
            # preg_match(...) == 1, in_array(...) === true, filter_var(...) !== false
            a, b = d.operands
            for call, lit in ((a, b), (b, a)):
                c = self.cval(lit)
                if c is _NO or not isinstance(call, il.Var) or not call.is_temp or \
                        not isinstance(self.fn.defs.get(call.name), il.Call):
                    continue
                truthy = bool(c) if d.ops[0] in ("==", "!=") else (d.ops[0] == ">=" and bool(c)) or \
                    (d.ops[0] == ">" and c == 0)
                same = truthy if d.ops[0] in ("==", ">", ">=") else not truthy
                out += [(side if same else not side, v, f) for side, v, f in self.guard_facts(call, good)]
                break
            return out
        if not isinstance(d, il.Call) or d.receiver is not None:
            return out
        m = (d.method or "").lower()
        var = self.root(d.args[1]) if m in ("preg_match", "preg_match_all", "fnmatch") and len(d.args) >= 2 else \
            (self.root(d.args[0]) if d.args else None)
        if not var:
            return out
        if m == "in_array" and len(d.args) >= 2 and self.val(d.args[1]) is None:
            out.append((True, var, ("clean", None)))         # in_array($x, ['a', 'b']) / ($x, $allowed)
        elif m == "array_key_exists" and len(d.args) >= 2:
            pass
        elif m in ("is_numeric", "ctype_digit", "ctype_alpha", "ctype_alnum", "is_int", "is_float", "ctype_xdigit",
                   "is_real", "is_double", "is_integer", "is_long", "is_bool", "ctype_cntrl", "ctype_space",
                   "ctype_lower", "ctype_upper", "is_null"):
            out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "fnmatch" and len(d.args) >= 2:
            pat = self.cval(d.args[0])                       # fnmatch("literal", $x): $x is that literal
            var = self.root(d.args[1])
            if var and isinstance(pat, str) and pat and set(pat) <= SAFE_CHARS:
                out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "preg_match_all" and len(d.args) >= 2:
            pat = self.cval(d.args[0])
            allowed = allowed_chars(pat) if isinstance(pat, str) else None
            var = self.root(d.args[1])
            if var and allowed is not None and allowed <= SAFE_CHARS:
                out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "preg_match" and len(d.args) >= 2:
            pat = self.cval(d.args[0])
            allowed = allowed_chars(pat) if isinstance(pat, str) else None
            if allowed is not None and allowed <= SAFE_CHARS:
                out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "filter_var" and len(d.args) >= 2:
            cats = FILTERS.get(self.const_name(d.args[1]) or "")
            if cats:
                out.append((True, var, ("sanitize", cats)))
        return out


def _leading_int(s: str) -> int:
    m = re.match(r"\s*([+-]?\d+)", s)
    return int(m.group(1)) if m else 0


def _class_chars(body: str, icase: bool) -> Optional[set]:
    """The characters of a regex character class body (``a-z0-9_``), or None if it uses
    anything but ranges, literals and the escapes \\d \\w."""
    out, i = set(), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            e = body[i + 1]
            if e == "d":
                out |= set("0123456789")
            elif e == "w":
                out |= SAFE_CHARS
            elif e in "sSDWbB":
                return None
            else:
                out.add(e)
            i += 2
            continue
        if i + 2 < len(body) and body[i + 1] == "-":
            lo, hi = c, body[i + 2]
            if ord(lo) > ord(hi):
                return None
            out |= {chr(x) for x in range(ord(lo), ord(hi) + 1)}
            i += 3
            continue
        out.add(c)
        i += 1
    if icase:
        out |= {c.swapcase() for c in out}
    return out


def _in_js_string(js: str) -> bool:
    """Whether the end of a piece of JavaScript is inside a string literal."""
    state, prev = None, ""
    for ch in js[js.find(">") + 1:]:
        if state is None and ch in "'\"`":
            state = ch
        elif state == ch and prev != "\\":
            state = None
        prev = ch if not (prev == "\\" and ch == "\\") else ""
    return state is not None

