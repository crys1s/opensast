"""C and C++ taint engine: tree-sitter parse, IL, the v2 solver (the Java engine, with C's meaning).

* **Functions** link by name: a call ``f(x)`` finds ``f`` in the caller's own file first (a
  ``static`` function is found only there), then among every file's non-static functions.
  C++ methods are found by the receiver's class (``x->f()``, ``x.f()``) and by ``N::f``.
* **Library functions** are methods of the pseudo-type ``libc`` in the packs
  (``opensast/packs/c``): sources, sinks, sanitisers and propagators by name.
* **Out-parameters.** ``recv(s, buf, ...)``, ``fgets(buf, n, stdin)``, ``read(fd, buf, n)`` and the
  ``scanf`` family write untrusted data into a buffer, and ``strcpy``/``strcat``/``memcpy``/
  ``sprintf`` copy their sources into their destination: the analysis taints the variable the
  pointer argument is based on (``data`` in ``data + len``).
* **Numbers.** ``atoi``, ``strtol`` and friends turn a string into an attacker-chosen number:
  no longer an injection, still a size (``malloc(n)``, CWE-789), a divisor (``100 / n``,
  CWE-369) or a delay (``sleep(n)``).
"""
from __future__ import annotations

from typing import Dict, List, Optional

from ..ir import il
from ..ir import lower_c
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit
from ..models import TraceStep
from .java_taint import JavaFunctionAnalysis, JavaProject
from .python_analyzer import Taint, merge

NUMERIC = {"int", "long", "short", "unsigned", "unsigned int", "long long", "unsigned long", "size_t", "ssize_t",
           "float", "double", "char", "bool", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t",
           "uint32_t", "uint64_t", "unsigned char", "signed char", "long int", "unsigned short", "wchar_t"}

# function -> the argument positions it writes untrusted data into, and how to describe it
OUT_SOURCES = {
    "recv": ([1], "network data", False), "recvfrom": ([1], "network data", False),
    "WSARecv": ([1], "network data", False), "read": ([1], "data read from a descriptor", True),
    "fgets": ([0], "a line read from a stream", True), "fgetws": ([0], "a line read from a stream", True),
    "gets": ([0], "a line read from the console", True), "_getws": ([0], "a line read from the console", True),
    "fread": ([0], "data read from a stream", True), "getline": ([0], "a line read from a stream", True),
    "ReadFile": ([1], "data read from a file", True), "ReadConsoleA": ([1], "console input", True),
    "ReadConsoleW": ([1], "console input", True),
}
# scanf-style: every argument from this position on receives input
SCANF = {"scanf": 1, "wscanf": 1, "fscanf": 2, "fwscanf": 2, "sscanf": 2, "swscanf": 2, "_snscanf": 3,
         "scanf_s": 1, "fscanf_s": 2, "sscanf_s": 2}
# copies: (destination, first source argument)
COPIES = {"strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "wcscpy": (0, 1),
          "wcsncpy": (0, 1), "wcscat": (0, 1), "wcsncat": (0, 1), "memcpy": (0, 1), "memmove": (0, 1),
          "wmemcpy": (0, 1), "wmemmove": (0, 1), "strcpy_s": (0, 2), "strcat_s": (0, 2), "wcscpy_s": (0, 2),
          "wcscat_s": (0, 2), "memcpy_s": (0, 2), "strlcpy": (0, 1), "strlcat": (0, 1), "lstrcpyA": (0, 1),
          "lstrcatA": (0, 1), "sprintf": (0, 1), "swprintf": (0, 2), "snprintf": (0, 2), "_snprintf": (0, 2),
          "_snwprintf": (0, 2), "vsprintf": (0, 1), "vsnprintf": (0, 2), "sprintf_s": (0, 2), "stpcpy": (0, 1)}
DIVIDE = {"/", "%"}
ABS_FUNCS = {"abs", "labs", "llabs", "fabs", "fabsf", "fabsl"}
BOUNDED = {"alloc", "dos", "oobr", "oobw"}           # what an upper bound makes safe


class CProject(JavaProject):
    LANG = "c"
    SPEC_EXT = ".c"
    PRIMITIVES = NUMERIC | {"void", "auto", "char*", "FILE", "SOCKET"}
    LIST_TYPES: set = set()
    MAP_TYPES: set = set()
    NUMERIC_TYPES = NUMERIC
    NORMALISING = ()
    STRING_TYPE = "std.string"
    OBJECT_TYPE = "void"
    PROPERTIES_TYPE = "-"
    EQUALS = ("strcmp",)
    CONTAINS = ()
    STRING_RESULTS = ()

    parse = staticmethod(lower_c.parse_unit)
    has_body = staticmethod(lower_c.has_body)

    def _compute_replaces(self):
        """Also the regex engine's divisor and array-index taint rules: divisors are checked here,
        and the regex array rules (any input reaching any index) are noise beside a real engine."""
        from .. import rules
        return super()._compute_replaces() | {rules.TAINT_RULE_FOR[c] for c in ("div", "oobr", "oobw")}

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        # only weak randomness takes only random values; rand() is one source among others for
        # sizes, divisors and delays (Juliet's numeric CWEs use it as a bad source)
        self.scoped_categories = frozenset({"weakrand"}) & self.scoped_categories
        # argv, stdin, files and the environment are the attack surface of native tools: local
        # input counts without --local-sources, as in the regex engine's C rules
        self.local_sources = True
        self.parts: Dict[str, List[JavaClass]] = {}       # owner (global or a C++ class) -> per-file parts
        self.file_part: Dict[str, JavaClass] = {}         # path -> its free-function part
        self._global_index: Optional[Dict[str, List[JavaMethod]]] = None

    def add_file(self, path: str, source: str):
        try:
            unit = self.parse(path, source)
        except RecursionError:
            self.errors.append((path, "could not parse: nesting too deep"))
            return
        self.units.append(unit)
        self._global_index = None
        for c in unit.classes:
            if c.kind == "file":
                owner = c.superclass if c.superclass != lower_c.LIBC else lower_c.GLOBAL
                self.parts.setdefault(owner, []).append(c)
                if owner == lower_c.GLOBAL:
                    self.file_part[path] = c
                    c.superclass = lower_c.LIBC
                else:
                    c.superclass = None
            else:
                self.by_simple.setdefault(c.name, []).append(c)
            self.classes.setdefault(c.fqn, c)
            self.unit_of[id(c)] = unit

    def finish_loading(self):
        self.subclasses: Dict[str, List[str]] = {}
        for c in list(self.classes.values()):
            if c.kind == "file" and c.superclass == lower_c.LIBC:
                self.model.supertypes.setdefault(c.fqn, set()).add(lower_c.LIBC)
            elif c.kind == "class":
                unit = self.unit_of[id(c)]
                supers = [s for s in (self.resolve(unit, c, s) for s in c.interfaces if s) if s]
                self.model.supertypes.setdefault(c.fqn, set()).update(supers + [lower_c.LIBC])
                for s in supers:
                    self.subclasses.setdefault(s, []).append(c.fqn)
        for owner, parts in self.parts.items():            # a method part sees its class's fields and library calls
            k = self.classes.get(owner)
            for p in parts:
                if k is not None and p.kind == "file" and owner != lower_c.GLOBAL:
                    p.fields = k.fields
                    self.model.supertypes.setdefault(p.fqn, set()).update({owner, lower_c.LIBC})

    # -- names and types ---------------------------------------------------------------------

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        if name.endswith("[]"):
            inner = self.resolve(unit, cls, name[:-2])
            return inner + "[]" if inner else None
        if name in self.PRIMITIVES or name in self.classes or name in self.model.known_types:
            return name
        ns = cls.namespace if cls is not None else ""
        while ns and ns != lower_c.GLOBAL:                   # N.M.X, then N.X, then X
            cand = f"{ns}.{name}"
            if cand in self.classes:
                return cand
            ns = ns.rpartition(".")[0]
        found = self.by_simple.get(name.rsplit(".", 1)[-1], [])
        if len(found) == 1:
            return found[0].fqn
        return name

    def static_class(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        """``N::A`` in ``N::A::f(x)``, ``std`` in ``std::system(x)``."""
        if not isinstance(op, il.Var) or op.is_temp or op.name in types or self._is_value(m, op.name, types):
            return None
        r = self._resolve(self.unit_of[id(m.cls)], m.cls, op.name)
        if r in self.classes:
            return r
        return op.name if op.name in ("std", "boost") or op.name.startswith("std.") else None

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None) -> List[JavaMethod]:
        seen = seen if seen is not None else set()
        if not fqn or fqn in seen:
            return []
        seen.add(fqn)
        out = [m for p in self.parts.get(fqn, []) for m in p.methods if m.name == name and self.has_body(m)]
        if out:
            return out
        c = self.classes.get(fqn)
        if c is not None and c.kind == "class":
            unit = self.unit_of[id(c)]
            for s in c.interfaces:                          # inherited from a base class
                out += self.find_methods(self.resolve(unit, c, s), name, nargs, seen)
            if not out:                                     # a virtual call: any override may run
                for sub in getattr(self, "subclasses", {}).get(fqn, []):
                    out += [m for m in self.find_methods(sub, name, nargs, set(seen)) if m not in out]
        return out

    def summarise(self, m: JavaMethod):
        """Also: which parameters hold untrusted data when the function returns (a buffer it
        filled, ``char *&data`` it set): the caller's argument gets that data."""
        s = super().summarise(m)
        fa = self.main_runs.get(id(m))
        outs = {}
        if fa is not None:
            exit_env = getattr(fa, "exit_env", {}) or {}
            for i, (pname, _ptype) in enumerate(m.params):
                t = exit_env.get(pname)
                if t is not None and not t.origin.startswith("param:"):
                    outs[i] = t
        s.out_params = outs
        return s

    def _global_named(self, name: str) -> List[JavaMethod]:
        """Every file's non-static functions called ``name``, from an index built once (a scan of all
        functions per call made the "types and calls" phase quadratic: 35 minutes on one Juliet CWE)."""
        idx = self._global_index
        if idx is None:
            idx = self._global_index = {}
            for p in self.parts.get(lower_c.GLOBAL, []):
                for f in p.methods:
                    if not getattr(f, "file_static", False) and self.has_body(f):
                        idx.setdefault(f.name, []).append(f)
        return list(idx.get(name, ()))

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.new:
            fqn = types.get(ins.dst) or self._resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
            return self.find_methods(fqn, ins.name.rsplit(".", 1)[-1], len(ins.args)) if fqn in self.classes else []
        if not ins.method:
            return []
        if ins.receiver is None:
            owner = getattr(m, "owner", None)             # this->helper() inside a method
            if owner:
                found = self.find_methods(owner, ins.method, len(ins.args))
                if found:
                    return found
            path = self.unit_of[id(m.cls)].path
            own = self.file_part.get(path)
            if own is not None:
                found = [f for f in own.methods if f.name == ins.method and self.has_body(f)]
                if found:
                    return found
            return self._global_named(ins.method)
        rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types)
        if rt and rt in self.classes:
            return self.find_methods(rt, ins.method, len(ins.args))
        if isinstance(ins.receiver, il.Var) and not ins.receiver.is_temp and ins.receiver.name not in types and \
                not self._is_value(m, ins.receiver.name, types):     # N::f(x) in a namespace
            return self._global_named(ins.method)
        return []

    def class_named(self, m: JavaMethod, name: Optional[str]) -> Optional[str]:
        """``T`` in ``T()`` / ``T(x)`` when ``T`` is a project class: a temporary object, not a call."""
        if not name:
            return None
        r = self._resolve(self.unit_of[id(m.cls)], m.cls, name)
        c = self.classes.get(r) if r else None
        return r if c is not None and c.kind == "class" else None

    def call_type(self, m: JavaMethod, ins: il.Call, types, callees) -> Optional[str]:
        if not ins.new and ins.receiver is None:
            k = self.class_named(m, ins.method)
            if k:
                return k
        return super().call_type(m, ins, types, callees)

    def method_types(self, m: JavaMethod) -> Dict[str, str]:
        key = id(m)
        if key in self._types:
            return self._types[key]
        types = super().method_types(m)
        owner = getattr(m, "owner", None)
        if owner:
            types["this"] = owner
        return types

    def param_env(self, m: JavaMethod):
        """The command line: ``main``'s second parameter, and a parameter named ``argv`` anywhere."""
        env: Dict[str, Taint] = {}
        names = {p for p, _t in m.params if p in ("argv", "wargv", "__argv")}
        if m.name in ("main", "wmain", "_tmain", "WinMain") and len(m.params) >= 2:
            names.add(m.params[1][0])
        if names and self.local_sources:
            label = "command-line argument (argv)"
            node = m.node
            step = TraceStep(self.unit_of[id(m.cls)].path, node.start_point[0] + 1 if node is not None else 1, 1,
                             f"source: {label}")
            for n in names:
                env[n] = Taint(label, (step,))
        return env

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "CFunctionAnalysis":
        return CFunctionAnalysis(self, m, env, summary_mode)


class CFunctionAnalysis(JavaFunctionAnalysis):
    pure_methods: dict = {}

    def container_call(self, ins: il.Call, arg_t):
        return False, None

    def base_var(self, op) -> Optional[str]:
        """The variable a pointer argument points into: ``data`` for ``data``, ``data + n``,
        ``(char *)(data + n)``, ``&buf[0]``."""
        for _ in range(6):
            if not isinstance(op, il.Var):
                return None
            if not op.is_temp:
                return op.name
            d = self.fn.defs.get(op.name)
            if isinstance(d, il.Build) and d.kind == "cast" and d.parts:
                op = d.parts[0]
            elif isinstance(d, il.BinOp) and d.op in ("+", "-"):
                op = d.left
            elif isinstance(d, (il.LoadSub, il.LoadAttr)):
                op = d.obj
            else:
                return None
        return None

    def write_into(self, op, t: Optional[Taint], what: str, node):
        name = self.base_var(op)
        if name is None or t is None:
            return
        self.bind(name, merge(self.env.get(name), t.step(self.ts(node, f"{what} into {name}"))))
        self.consts.pop(name, None)

    def library_call(self, ins: il.Call, receiver_t, arg_t):
        name = ins.method if ins.receiver is None else None
        if name in OUT_SOURCES and not self.summary_mode:
            positions, label, local = OUT_SOURCES[name]
            if not local or self.p.local_sources:
                full = f"{label} ({name}())"
                t = Taint(full, (self.ts(ins.node, f"source: {full}"),))
                for i in positions:
                    if i < len(ins.args):
                        self.write_into(ins.args[i], t, "read", ins.node)
        elif name in SCANF and not self.summary_mode and self.p.local_sources:
            if name.startswith(("sscanf", "swscanf", "_snscanf")):
                src = arg_t[0] if arg_t else None        # sscanf(src, fmt, &x): x gets src's data
            else:
                full = f"formatted input ({name}())"
                src = Taint(full, (self.ts(ins.node, f"source: {full}"),))
            for a in ins.args[SCANF[name]:]:
                self.write_into(a, src, "scanned", ins.node)
        elif name in SCANF and name.startswith(("sscanf", "swscanf", "_snscanf")) and arg_t:
            for a in ins.args[SCANF[name]:]:
                self.write_into(a, arg_t[0], "scanned", ins.node)
        if name in COPIES:
            dst, first = COPIES[name]
            src = merge(*arg_t[first:]) if len(arg_t) > first else None
            if src is not None and dst < len(ins.args):
                self.write_into(ins.args[dst], src, f"copied by {name}()", ins.node)
        return super().library_call(ins, receiver_t, arg_t)

    def num_root(self, op) -> Optional[str]:
        """The variable a numeric check is about: ``n`` in ``n``, ``(int)n``, ``fabs(n)``, ``abs(n)``."""
        for _ in range(4):
            if not isinstance(op, il.Var):
                return None
            if not op.is_temp:
                return op.name
            d = self.fn.defs.get(op.name)
            if isinstance(d, il.Build) and d.kind == "cast" and d.parts:
                op = d.parts[0]
            elif isinstance(d, il.Call) and d.receiver is None and d.method in ABS_FUNCS and d.args:
                op = d.args[0]
            else:
                return None
        return None

    def guard_facts(self, cond, good: bool = True):
        """C's numeric checks: an upper bound (``n < 100``) makes ``n`` safe as a size, a delay or
        an index where it holds; a non-zero test (``n != 0``, ``n > 0``, ``fabs(n) > 1e-6``) makes it
        safe as a divisor."""
        out = list(super().guard_facts(cond, good))
        if not isinstance(cond, il.Var) or not cond.is_temp:
            return out
        d = self.fn.defs.get(cond.name)
        if not (isinstance(d, il.Compare) and len(d.ops) == 1 and len(d.operands) == 2):
            return out
        op, (a, b) = d.ops[0], d.operands
        var, const, flipped = self.num_root(a), self.cval(b), False
        if var is None or not isinstance(const, (int, float)) or isinstance(const, bool):
            var, const, flipped = self.num_root(b), self.cval(a), True
        if var is None or not isinstance(const, (int, float)) or isinstance(const, bool):
            return out
        if flipped:                                   # 100 > n  is  n < 100
            op = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op)
        if op in ("<", "<="):
            out.append((True, var, ("sanitize", BOUNDED)))
        elif op in (">", ">="):
            out.append((False, var, ("sanitize", BOUNDED)))
        if (op == "!=" and const == 0) or (op == ">" and const >= 0) or (op == ">=" and const > 0) or \
                (op == "<" and const <= 0) or (op == "<=" and const < 0):
            out.append((True, var, ("sanitize", {"div"})))
        elif op == "==" and const == 0:
            out.append((False, var, ("sanitize", {"div"})))
        return out

    def apply_summaries(self, ins: il.Call, callees, receiver_t, arg_t):
        result = super().apply_summaries(ins, callees, receiver_t, arg_t)
        if not self.summary_mode and isinstance(ins, il.Call):
            for c in callees:
                s = self.p.summaries.get(id(c))
                for i, t in (getattr(s, "out_params", None) or {}).items():
                    if i < len(ins.args):
                        self.write_into(ins.args[i], t, f"written by {c.name}()", ins.node)
        return result

    def transfer(self, ins: il.Instr):
        if isinstance(ins, il.BinOp) and ins.op in DIVIDE:
            t = self.val(ins.right)
            if t is not None and "div" not in t.sanitized and self.accepts("div", t):
                self.sink_reached(t, "div", f"a divisor ('{ins.op}')", ins.node)
        elif isinstance(ins, (il.LoadSub, il.StoreSub)) and isinstance(ins.index, il.Var) and \
                not ins.index.name.startswith("@"):
            cat = "oobr" if isinstance(ins, il.LoadSub) else "oobw"   # an index the input chose
            t = self.val(ins.index)
            if t is not None and cat not in t.sanitized and self.accepts(cat, t):
                self.sink_reached(t, cat, "an array index", ins.node)
        super().transfer(ins)
