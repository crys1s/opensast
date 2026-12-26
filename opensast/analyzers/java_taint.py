"""Java taint engine (the only Java engine): tree-sitter parse, IL, the v2 solver.

Each Java method is lowered to the IL (``opensast.ir.lower_java``) and solved with the same
worklist, constant propagation, branch pruning and container tracking as Python engine v2
(``FunctionAnalysisV2``). What this module adds is Java's meaning:

* **Types.** Every receiver gets a type from declarations (locals, parameters, fields),
  ``new T()``, casts, the declared return types of project methods and the packs'
  ``[[returns]]`` entries (``request.getSession()`` is an ``HttpSession``). Names are
  resolved to fully qualified types through imports, ``java.lang``, the package and the
  project's own classes.
* **Models by type.** Sources, sinks, sanitisers and propagators come from the Java packs
  (``opensast/packs/java``) and match on the receiver's type and its supertypes, so
  ``statement.executeQuery(sql)`` is SQL injection because ``statement`` is a
  ``java.sql.Statement``, not because of what it is called.
* **Project methods.** Calls to the project's own methods (``new Test().doSomething(...)``,
  ``ThingFactory.createThing().doSomething(...)`` through an interface) are resolved by
  type, with every implementation of an interface method considered, and summarised:
  which parameters reach the return value or a sink, and whether the method returns
  untrusted data by itself. Summaries are iterated until they stop changing.

Pattern rules for Java (weak hashes and ciphers, ``java.util.Random``, cookie flags) stay
with the regex engine; only its taint findings are replaced by this engine's.
"""
from __future__ import annotations

import copy
import os
import math
import re
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Set, Tuple

from .. import progress, rules
from ..ir import il
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit, parse_unit, text as node_text
from ..models import Confidence, Finding, TraceStep
from ..packs import java_model
from .python_analyzer import SinkHit, Taint, merge
from .python_taint_v2 import _NO, PASS_THROUGH_SINKS, FunctionAnalysisV2

MAX_SUMMARY_ROUNDS = 6                 # safety stop: at most this many summarise() calls per method on average
# library calls that write their argument into the receiver, on these stream and writer types
WRITE_METHODS = frozenset({"writeObject", "writeUTF", "writeBytes", "writeChars", "write", "append", "print",
                           "println", "writeUnshared"})
WRITE_TYPES = frozenset({"java.io.ObjectOutput", "java.io.ObjectOutputStream", "java.io.DataOutput",
                         "java.io.DataOutputStream", "java.io.OutputStream", "java.io.ByteArrayOutputStream",
                         "java.io.Writer", "java.io.StringWriter", "java.io.CharArrayWriter",
                         "java.io.BufferedWriter", "java.io.OutputStreamWriter", "java.io.PrintStream"})
STATIC_PASSES = 3                      # rounds of collecting static-field writes and re-running
THIS = -1                              # summary index of the receiver object
# where a value inside quotes it cannot close is inert: SQL and XPath string literals, and
# string literals in evaluated code. Not URLs, LDAP filters or shell commands (a backslash
# does not escape a quote inside '...' in sh).
QUOTED_CATEGORIES = {"sql", "xpath", "code"}
JAVA_LANG = {"String", "StringBuilder", "StringBuffer", "Object", "Integer", "Long", "Short", "Byte", "Double", "Float",
             "Boolean", "Character", "Math", "System", "Runtime", "ProcessBuilder", "Process", "Thread", "Class",
             "CharSequence", "Iterable", "Exception", "RuntimeException", "Number", "Void", "StrictMath"}
PRIMITIVES = {"int", "long", "short", "byte", "char", "boolean", "float", "double", "void", "var"}
LIST_TYPES = {"java.util.ArrayList", "java.util.LinkedList", "java.util.Vector", "java.util.List",
              "java.util.concurrent.CopyOnWriteArrayList"}
MAP_TYPES = {"java.util.HashMap", "java.util.TreeMap", "java.util.LinkedHashMap", "java.util.Hashtable",
             "java.util.Map", "java.util.concurrent.ConcurrentHashMap", "java.util.Properties"}
NUMERIC_TYPES = {"int", "long", "short", "byte", "double", "float", "char", "boolean",
                 "java.lang.Integer", "java.lang.Long", "java.lang.Double", "java.lang.Boolean"}
JAVA_NORMALISING = ("getCanonicalPath", "getCanonicalFile", "normalize", "toRealPath")
A_TIME = re.compile(r"(?i)(?:refresh|refreshed|expir\w*|time|date|until|age|issued|created|updated|checked|used|at)(?:_?at|_?on|_?utc)?$")
SESSION_COOKIE = re.compile(r"sess|token|auth|sid\b|remember|login", re.I)
RANDOM_METHODS = frozenset({"randomUUID", "nextBytes", "generateSeed", "NewGuid", "GetBytes", "GetNonZeroBytes",
                            "GetRandomBytes", "GetInt32", "Fill", "randomBytes", "getRandomValues"})
ORDERING = ("<", "<=", ">", ">=")
BOUNDED = {"dos", "alloc"}                 # what an upper bound on a number makes safe


def _number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _java_str(v) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return "null"
    if isinstance(v, float) and v.is_integer():
        return f"{v:.1f}"
    return str(v)


def java_binop(op: str, a, b):
    """Constant folding with Java's semantics: ``"a" + 1`` is ``"a1"``, ``7 / 2`` is 3."""
    if op == "+" and (isinstance(a, str) or isinstance(b, str)):
        r = _java_str(a) + _java_str(b)
        return r if len(r) <= 10_000 else _NO
    if isinstance(a, str) and len(a) == 1 and isinstance(b, (int, float)) and not isinstance(b, bool):
        a = ord(a)                                   # char arithmetic
    if isinstance(b, str) and len(b) == 1 and isinstance(a, (int, float)) and not isinstance(a, bool):
        b = ord(b)
    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b)):
        return _NO
    try:
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            if isinstance(a, int) and isinstance(b, int):
                return int(a / b) if b else _NO
            return a / b if b else _NO
        if op == "%":
            if isinstance(a, int) and isinstance(b, int):
                return int(math.fmod(a, b)) if b else _NO
            return math.fmod(a, b) if b else _NO
        if isinstance(a, int) and isinstance(b, int):
            if op == "&":
                return a & b
            if op == "|":
                return a | b
            if op == "^":
                return a ^ b
            if op == "<<" and 0 <= b < 64:
                return a << b
            if op in (">>", ">>>") and 0 <= b < 64:
                return a >> b
    except (OverflowError, ValueError, ZeroDivisionError):
        return _NO
    return _NO


@dataclass
class JSummary:
    returns: Dict[int, frozenset] = field(default_factory=dict)
    sinks: Dict[int, List[SinkHit]] = field(default_factory=dict)
    source_return: Optional[Taint] = None
    source_object: Optional[Taint] = None          # untrusted data a constructor stores in the object
    static_stores: Dict[int, frozenset] = field(default_factory=dict)   # parameter -> static fields it is stored in
    # static field read (here or by a callee) -> (sanitised-for set if it reaches the return value, sink hits)
    static_reads: Dict[Tuple[str, str], Tuple[Optional[frozenset], List[SinkHit]]] = field(default_factory=dict)
    # callbacks: (k, i) -> {j: taint} when the method calls its parameter k with parameter j's data
    # as argument i (the taint's steps are the way inside), and (k, i) -> taint for untrusted data
    # of its own (`wrap(fn)` returning `(req) => fn(req.query.x)`)
    callbacks: Dict[Tuple[int, int], Dict[int, Taint]] = field(default_factory=dict)
    callback_sources: Dict[Tuple[int, int], Taint] = field(default_factory=dict)
    # (parameter, answer) -> sinks it is safe for when the method answers True or False, or returns at all (None)
    proves: Dict[Tuple[int, Optional[bool]], frozenset] = field(default_factory=dict)

    def signature(self):
        return (tuple(sorted((k[0], str(k[1]), tuple(sorted(v))) for k, v in self.proves.items())),
                tuple(sorted((k, tuple(sorted(v))) for k, v in self.returns.items())),
                tuple(sorted((k, len(v)) for k, v in self.sinks.items())),
                None if self.source_return is None else (self.source_return.sanitized, int(self.source_return.confidence)),
                self.source_object is not None,
                tuple(sorted((k, tuple(sorted(v))) for k, v in self.static_stores.items())),
                tuple(sorted((k, None if r is None else tuple(sorted(r)), len(h))
                             for k, (r, h) in self.static_reads.items())),
                tuple(sorted((k, tuple(sorted((j, tuple(sorted(t.sanitized))) for j, t in d.items())))
                             for k, d in self.callbacks.items())),
                tuple(sorted((k, tuple(sorted(t.sanitized))) for k, t in self.callback_sources.items())))


_WRAPPED_TYPE = re.compile(r"(?:[\w.]+\.)?(?:Optional|Nullable|List|MutableList|Set|Collection|Iterable|IEnumerable|Array)"
                           r"<(.*)>$")
_NUMBER_TYPES = {"int", "long", "short", "byte", "double", "float", "Int", "Long", "Short", "Byte", "Double", "Float",
                 "Integer", "BigInteger", "BigDecimal", "OptionalInt", "OptionalLong", "OptionalDouble"}
# types the framework parses the request text into, that cannot carry an injection
_PARSED_TYPES = {"boolean", "Boolean", "char", "Character", "UUID", "Guid", "LocalDate", "LocalDateTime", "LocalTime",
                 "Instant", "OffsetDateTime", "OffsetTime", "ZonedDateTime", "Year", "YearMonth", "MonthDay",
                 "Duration", "Period", "DayOfWeek", "Month"}


def element_type(written: str) -> str:
    """``Optional<Long>``, ``List<UUID>``, ``Long?``, ``int[]`` -> the type of one value. An array of
    bytes or characters is text, so it stays an array."""
    t = re.sub(r"\s+", "", written or "")
    while True:
        t = t.rstrip("?")
        m = _WRAPPED_TYPE.match(t)
        if m:
            t = m.group(1)
        elif t.endswith("...") or (t.endswith("[]") and t[:-2].lower() not in ("byte", "char")):
            t = t[:-3] if t.endswith("...") else t[:-2]
        else:
            return t


class _Module:
    """What the shared reporting code needs of a file: its path, lines and (unused) aliases."""
    def __init__(self, unit: JavaUnit):
        self.path = unit.path
        self.lines = unit.lines
        self.aliases: Dict[str, str] = {}
        self.name = unit.path


class _CallIndex:
    """Stands in for the Python call graph where the shared solver code asks for one."""
    def __init__(self):
        self.calls: Dict[int, object] = {}

    @staticmethod
    def path_of(fn: il.FunctionIL, v: il.Var) -> str:
        if v.is_temp:
            d = fn.defs.get(v.name)
            if isinstance(d, il.LoadAttr) and d.env_path:
                return d.env_path
        return v.name


# ----------------------------------------------------------------------------------------------
# Project: classes, types, call resolution, summaries
# ----------------------------------------------------------------------------------------------

class JavaProject:
    LANG = "java"
    SPEC_EXT = ".java"                 # the regex engine's language spec this engine takes over from
    PRIMITIVES = PRIMITIVES
    LIST_TYPES = LIST_TYPES
    MAP_TYPES = MAP_TYPES
    NUMERIC_TYPES = NUMERIC_TYPES
    LOOKUP_TYPES: frozenset = frozenset()                # map types whose slots are not tracked (JavaScript's Map)
    NORMALISING = JAVA_NORMALISING
    RECORD_LOOKUP = None                                 # a compiled pattern of ORM lookup methods
    STRING_TYPE = "java.lang.String"
    OBJECT_TYPE = "java.lang.Object"
    PROPERTIES_TYPE = "java.util.Properties"
    EQUALS = ("equals", "equalsIgnoreCase")
    CONTAINS = ("contains",)
    STRING_RESULTS = ("toString", "substring", "trim", "toLowerCase", "toUpperCase", "concat", "replace", "valueOf",
                      "format", "join", "nextElement")

    def __init__(self, model: Optional[java_model.JavaModel] = None, local_sources: bool = False):
        self.model = copy.deepcopy(model or java_model.default(self.LANG))   # project classes add subtypes
        self.local_sources = local_sources
        self.dup_classes: Dict[str, List[Tuple[str, str]]] = {}     # fqn -> [(path, internal fqn)]
        self._dup_by_path: Dict[Tuple[str, str], str] = {}
        self.units: List[JavaUnit] = []
        self.classes: Dict[str, JavaClass] = {}
        self.by_simple: Dict[str, List[JavaClass]] = {}
        self.unit_of: Dict[int, JavaUnit] = {}                       # id(class) -> unit
        self.static_store: Dict[Tuple[str, str], Taint] = {}       # (class, field) -> untrusted data stored
        self._static_writers: Dict[int, bool] = {}
        self._static_reads_of: Dict[int, Set[Tuple[str, str]]] = {}
        self._any_statics: Optional[bool] = None
        self._param_index: Dict[int, Dict[str, int]] = {}
        self._callback_calls: Dict[tuple, Optional[il.Call]] = {}   # (call, k, i) -> the call of a passed function
        self.global_statics = False                                  # the coverage pass: the project-wide store
        self.summary_runs = 0                                        # summarise() calls, for tests and timing
        self.summaries: Dict[int, JSummary] = {}                    # id(method) -> summary
        self.main_runs: Dict[int, object] = {}
        self.errors: List[Tuple[str, str]] = []
        self._deep_files: Set[str] = set()                   # files with a method nested too deep
        self.crashes: List[Tuple[str, str]] = []
        self.unmodelled: Optional[List[dict]] = None   # a list to record tainted calls no pack models (code triage)
        self.stopped: Optional[Dict[tuple, dict]] = None   # a dict to record flows a sanitiser stopped (facts)
        self.cg = _CallIndex()
        self._il_cache: Dict[int, object] = {}
        self._types: Dict[int, Dict[str, str]] = {}                 # id(method) -> name -> type
        self._calls: Dict[int, List[JavaMethod]] = {}               # id(call instruction) -> callees
        self._impls: Dict[str, List[JavaClass]] = {}
        self.called: Set[int] = set()
        self.properties: Dict[str, Optional[str]] = {}               # key -> value (None: differs between files)
        self.property_file: Dict[str, str] = {}
        self.scoped_labels = self.model.scoped_labels
        self.scoped_categories = frozenset().union(*self.model.source_only.values()) if self.model.source_only \
            else frozenset()
        self.all_categories = frozenset(rules.TAINT_RULE_FOR)

    @property
    def replaces(self) -> Set[str]:
        if getattr(self, "_replaces", None) is None:
            self._replaces = self._compute_replaces()
        return self._replaces

    def _compute_replaces(self) -> Set[str]:
        """Pattern rules this engine takes over in its files: those that share an id with a category
        the packs have a sink for, which the taint analysis reports more precisely."""
        cats = {s.category for sinks in self.model.sinks.values() for s in sinks}
        out = {rules.TAINT_RULE_FOR[c] for c in cats if c in rules.TAINT_RULE_FOR}
        from .languages import BY_EXTENSION
        spec = BY_EXTENSION[self.SPEC_EXT]
        fallbacks = {s.fallback for s in [*spec.sinks, *getattr(spec, "typed_sinks", [])]
                     if getattr(s, "fallback", None) and s.category in cats}
        out |= fallbacks
        # rules the regex engine also reports as patterns (weak crypto, java.util.Random) stay:
        # both engines' findings are kept and merged per line; a pattern rule for a category
        # this engine tracks as taint (PHP's include rule) is replaced like the taint rules
        tracked = {rules.TAINT_RULE_FOR[c] for c in cats - set(self.scoped_categories) if c in rules.TAINT_RULE_FOR}
        tracked |= fallbacks
        # the denial-of-service patterns find other flaws than the taint rules that share their ids:
        # a regular expression that backtracks ((a+)+), a request body without a size limit
        tracked -= {"SAST-DOS-001", "SAST-DOS-002"}
        return out - ({pr.rule_id for pr in spec.patterns} - tracked)

    def add_properties(self, path: str, text: str):
        """Key/value pairs of a .properties file, so Properties.getProperty("k") is a constant."""
        lines, buf = [], ""
        for raw in text.splitlines():
            line = raw.strip() if not buf else raw.lstrip()
            if not buf and (not line or line[0] in "#!"):
                continue
            if line.endswith("\\") and not line.endswith("\\\\"):
                buf += line[:-1]
                continue
            lines.append(buf + line)
            buf = ""
        for line in lines:
            i, key = 0, ""
            while i < len(line) and line[i] not in "=: \t":
                if line[i] == "\\" and i + 1 < len(line):
                    i += 1
                key += line[i]
                i += 1
            value = line[i:].lstrip(" \t")
            if value[:1] in ("=", ":"):
                value = value[1:].lstrip(" \t")
            value = value.replace("\\t", "\t").replace("\\n", "\n").replace("\\\\", "\\")
            if not key:
                continue
            if key in self.properties and self.properties[key] != value:
                self.properties[key] = None                  # defined differently in two files: unknown
            else:
                self.properties.setdefault(key, value)
                self.property_file.setdefault(key, path)

    # -- loading -----------------------------------------------------------------------------

    def add_file(self, path: str, source: str):
        try:
            unit = self.parse(path, source)
        except RecursionError:
            self.errors.append((path, "could not parse: nesting too deep"))
            return
        self.units.append(unit)
        for c in unit.classes:
            if c.fqn in self.classes:
                # the same class name in two places (several projects in one tree): keep both,
                # and resolve each use to the definition nearest the file that uses it
                first = self.classes[c.fqn]
                entries = self.dup_classes.setdefault(c.fqn, [(self.unit_of[id(first)].path, c.fqn)])
                if len(entries) == 1:
                    self._dup_by_path.setdefault((c.fqn, entries[0][0]), c.fqn)
                internal = f"{c.fqn}#{len(entries)}"
                entries.append((path, internal))
                self._dup_by_path.setdefault((c.fqn, path), internal)
                self._rename(c, c.fqn, internal)
            self.classes[c.fqn] = c
            self.by_simple.setdefault(c.name, []).append(c)
            self.unit_of[id(c)] = unit

    @staticmethod
    def parse(path: str, source: str) -> JavaUnit:
        return parse_unit(path, source)

    @staticmethod
    def has_body(m: JavaMethod) -> bool:
        return m.node is not None and m.node.child_by_field_name("body") is not None

    def _rename(self, c: JavaClass, old: str, new: str):
        c.fqn = new
        for other in self.units[-1].classes:
            if other.outer is c and other.fqn.startswith(old + "."):
                self._rename(other, other.fqn, new + other.fqn[len(old):])

    def nearest(self, unit: JavaUnit, fqn: Optional[str]) -> Optional[str]:
        """Of several classes with one name, the one whose file is nearest ``unit``'s."""
        if not fqn or fqn not in self.dup_classes:
            return fqn
        if fqn.endswith("[]"):
            return self.nearest(unit, fqn[:-2]) + "[]"
        same = self._dup_by_path.get((fqn, unit.path))
        if same is not None:                             # defined in the caller's own file
            return same
        best, score = fqn, -1
        for path, internal in self.dup_classes[fqn]:
            n = len(os.path.commonprefix([path, unit.path]))
            if n > score:
                best, score = internal, n
        return best

    def finish_loading(self):
        for unit in self.units:
            for c in unit.classes:
                supers = [self.resolve(unit, c, s) for s in [c.superclass, *c.interfaces] if s]
                if supers:
                    self.model.supertypes.setdefault(c.fqn, set()).update(supers)
                for s in supers:
                    self._impls.setdefault(s, []).append(c)

    # -- names and types ---------------------------------------------------------------------

    def resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        """A type as written -> its fully qualified name (best effort)."""
        if self.names is None:                               # classes are still being added
            return self._resolve_now(unit, cls, name)
        key = (id(unit), id(cls), name)
        if key not in self.names:
            self.names[key] = self._resolve_now(unit, cls, name)
        return self.names[key]

    names: Optional[dict] = None                             # what resolve() answered, once every class is known

    def _resolve_now(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        return self.nearest(unit, self._resolve(unit, cls, name)) if self.dup_classes else \
            self._resolve(unit, cls, name)

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        if name.endswith("[]"):
            inner = self.resolve(unit, cls, name[:-2])
            return inner + "[]" if inner else None
        if name in self.PRIMITIVES:
            return name
        head, _, rest = name.partition(".")
        if rest and head[:1].islower():
            return name                                      # already qualified: java.sql.Connection
        if rest:                                             # Outer.Inner or Map.Entry
            outer = self.resolve(unit, cls, head)
            if outer and f"{outer}.{rest}" in self.classes:
                return f"{outer}.{rest}"
            return f"{outer}${rest}" if outer and f"{outer}${rest}" in self.model.known_types else f"{outer}.{rest}"
        c = cls
        while c is not None:                                 # nested classes of the enclosing classes
            if f"{c.fqn}.{name}" in self.classes:
                return f"{c.fqn}.{name}"
            c = c.outer
        if name in unit.imports:
            return unit.imports[name]
        if unit.package and f"{unit.package}.{name}" in self.classes:
            return f"{unit.package}.{name}"
        if name in JAVA_LANG or f"java.lang.{name}" in self.model.known_types:
            return f"java.lang.{name}"
        for pkg in unit.wildcards:
            if f"{pkg}.{name}" in self.model.known_types or f"{pkg}.{name}" in self.classes:
                return f"{pkg}.{name}"
        found = self.by_simple.get(name, [])
        if len(found) == 1:
            return found[0].fqn
        return self.known_simple(name) or name

    def known_simple(self, name: str) -> Optional[str]:
        """A bare type name no import explains (a snippet, a missing import): the type the
        packs know by that simple name, if any (javax and jakarta twins model alike)."""
        if "." in name or not name[:1].isupper():
            return None
        idx = getattr(self, "_simple_known", None)
        if idx is None:
            idx = self._simple_known = {}
            for t in sorted(self.model.known_types):
                idx.setdefault(t.rsplit(".", 1)[-1], t)
        return idx.get(name)

    def class_ancestors(self, cls: JavaClass) -> List[str]:
        """A class's supertypes, and those of the classes it is nested in, nearest first."""
        out: List[str] = []
        c = cls
        while c is not None:
            out += [a for a in self.model.ancestors(c.fqn) if a not in out]
            c = c.outer
        return out

    def class_for(self, fqn: Optional[str]) -> Optional[JavaClass]:
        return self.classes.get(fqn) if fqn else None

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None) -> List[JavaMethod]:
        """``name`` on class ``fqn`` or its nearest superclass, plus every override in the
        project's implementations of it (an interface call can run any of them)."""
        seen = seen if seen is not None else set()
        if fqn in seen:
            return []
        seen.add(fqn)
        out: List[JavaMethod] = []
        c = self.classes.get(fqn)
        if c is not None:
            own = [m for m in c.methods if m.name == name and (len(m.params) == nargs or
                                                               (m.params and m.params[-1][1].endswith("[]")))]
            out += [m for m in own if self.has_body(m)]
            if not own:
                unit = self.unit_of[id(c)]
                for s in [c.superclass, *c.interfaces]:
                    if s:
                        out += self.find_methods(self.resolve(unit, c, s), name, nargs, seen)
        for impl in self._impls.get(fqn, []):
            for m in self.find_methods(impl.fqn, name, nargs, seen):
                if m not in out:
                    out.append(m)
        return out

    def method_types(self, m: JavaMethod) -> Dict[str, str]:
        """Types of the method's variables and temporaries, flow-insensitive."""
        key = id(m)
        if key in self._types:
            return self._types[key]
        unit, cls, fn = self.unit_of[id(m.cls)], m.cls, m.fn
        types: Dict[str, str] = {"this": cls.fqn}
        declared = {n: self.resolve(unit, cls, t) for n, t in fn.decl_types.items()}
        types.update({k: v for k, v in declared.items() if v})
        for t, ty in fn.temp_types.items():
            r = self.resolve(unit, cls, ty)
            if r:
                types[t] = r
        self._types[key] = types
        refined: Dict[str, Set[str]] = {}
        for _ in range(2):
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
                    getters = self.getters(m, ins, types)
                    if getters:
                        self._calls[id(ins)] = getters
                        self.cg.calls[id(ins)] = getters
                        self.called.update(id(g) for g in getters)
                    ft = self.field_type(m, ins, types) or self.member_type(m, ins.obj, ins.attr, types)
                    if ft:
                        types[ins.dst] = ft
                elif isinstance(ins, il.LoadSub) and isinstance(ins.obj, il.Var):
                    ot = types.get(ins.obj.name)
                    if ot and ot.endswith("[]"):
                        types[ins.dst] = ot[:-2]
                    else:
                        it = self.member_type(m, ins.obj, "[]", types)
                        if it:
                            types[ins.dst] = it
                elif isinstance(ins, il.Build) and ins.kind == "select":
                    pts = {types.get(p.name) for p in ins.parts if isinstance(p, il.Var)}
                    if len(pts) == 1 and None not in pts:
                        types[ins.dst] = pts.pop()
                elif isinstance(ins, il.Assign) and isinstance(ins.src, il.Var):
                    st = types.get(ins.src.name)
                    if st:
                        refined.setdefault(ins.dst, set()).add(st)
            for var, ts in refined.items():
                # `PrintWriter out = response.getWriter()`: keep the more specific type the
                # value always has, when it is a subtype of the declared one
                if len(ts) == 1:
                    t = next(iter(ts))
                    d = declared.get(var)
                    if d is None or d == "var" or d in self.model.ancestors(t):
                        types[var] = t
        return types

    def static_class(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        """The class a receiver names, when it is a class and not a value (``Utils.x()``)."""
        if not isinstance(op, il.Var) or op.name in types:
            return None
        unit = self.unit_of[id(m.cls)]
        if op.is_temp:
            d = m.fn.defs.get(op.name)
            if isinstance(d, il.LoadAttr) and d.path and isinstance(d.obj, il.Var) and not \
                    self._is_value(m, d.path.split(".")[0], types):
                head = d.path.split(".")[0]
                if head[:1].islower():
                    return d.path                            # org.owasp.benchmark.helpers.Utils
            return None
        if self._is_value(m, op.name, types):
            return None
        if op.name[:1].isupper():
            return self.resolve(unit, m.cls, op.name)
        return None

    def _is_value(self, m: JavaMethod, name: str, types) -> bool:
        if name in types or name in m.fn.decl_types:
            return True
        c = m.cls
        while c is not None:
            if name in c.fields:
                return True
            c = c.outer
        return False

    def receiver_type(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        if not isinstance(op, il.Var):
            if isinstance(op, il.Const) and isinstance(op.value, str):
                return "java.lang.String"
            return None
        if op.name in types:
            return types[op.name]
        c = m.cls
        while c is not None:                                 # a bare field name
            if op.name in c.fields:
                return self.resolve(self.unit_of[id(c)], c, c.fields[op.name])
            c = c.outer
        return None

    def callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        found = self._callees(m, ins, types)
        if len(found) < 2:
            return found
        # overloads: keep the candidates every argument of a known type fits
        arg_types = [self.receiver_type(m, a, types) if not isinstance(a, il.Const) or a.value is not None else None
                     for a in ins.args]
        fitting = [c for c in found if all(self._fits(at, c, i) for i, at in enumerate(arg_types))]
        return fitting or found

    def _fits(self, arg_type: Optional[str], callee: JavaMethod, i: int) -> bool:
        if arg_type is None or not callee.params:
            return True
        pt = callee.params[min(i, len(callee.params) - 1)][1]
        pt = self.resolve(self.unit_of[id(callee.cls)], callee.cls, pt)
        if pt is None or pt == arg_type or pt == self.OBJECT_TYPE:
            return True
        prim = self.PRIMITIVES | self.NUMERIC_TYPES
        if pt in prim or arg_type in prim:                  # widening and (un)boxing: be generous
            return all(t in prim or t == "java.lang.Character" for t in (pt, arg_type))
        if pt.endswith("[]") != arg_type.endswith("[]"):
            return pt.endswith("[]") and i == len(callee.params) - 1      # varargs
        return pt in self.model.ancestors(arg_type) or arg_type not in self.model.known_types \
            and arg_type not in self.classes

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        nargs = len(ins.args)
        if ins.new:
            fqn = types.get(ins.dst) or self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
            return self.find_methods(fqn, "<init>", nargs) if fqn in self.classes else []
        if ins.receiver is None:                             # helper() in this class or an outer one
            c = m.cls
            while c is not None:
                found = self.find_methods(c.fqn, ins.method, nargs)
                if found:
                    return found
                c = c.outer
            return []
        rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types)
        if rt and (rt in self.classes or rt in self._impls):
            return self.find_methods(rt, ins.method, nargs)
        return []

    def call_type(self, m: JavaMethod, ins: il.Call, types, callees) -> Optional[str]:
        if ins.new:
            return types.get(ins.dst) or self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
        rets = {self.resolve(self.unit_of[id(c.cls)], c.cls, c.returns) for c in callees if c.returns}
        if len(rets) == 1:
            return rets.pop()
        if callees:
            return None
        rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types) \
            if ins.receiver is not None else None
        if rt:
            for anc in self.model.ancestors(rt):
                r = self.model.returns.get((anc, ins.method))
                if r:
                    return r
            if ins.method in self.STRING_RESULTS and rt.startswith(self.STRING_TYPE):
                return self.STRING_TYPE
        return None

    def member_type(self, m: JavaMethod, obj, member: str, types) -> Optional[str]:
        """The type of a library property or indexer, from the packs' [[returns]] table."""
        rt = self.receiver_type(m, obj, types) or self.static_class(m, obj, types)
        for anc in (self.model.ancestors(rt) if rt else []):
            r = self.model.returns.get((anc, member))
            if r:
                return r
        return None

    def getters(self, m: JavaMethod, ins: il.LoadAttr, types) -> List[JavaMethod]:
        """A property of a project class whose getter has a body (C#: ``string Q => ...``)."""
        ot = types.get(ins.obj.name) if isinstance(ins.obj, il.Var) else None
        if ot is None and isinstance(ins.obj, il.Var) and ins.obj.name not in types:
            ot = self.static_class(m, ins.obj, types)
        if not ot or (ot not in self.classes and ot not in self._impls):
            return []
        return self.find_methods(ot, "get_" + ins.attr, 0)

    def field_type(self, m: JavaMethod, ins: il.LoadAttr, types) -> Optional[str]:
        ot = types.get(ins.obj.name) if isinstance(ins.obj, il.Var) else None
        owner = self.class_for(ot) if ot else None
        if owner is None and ins.path and "." in ins.path:
            owner = self.class_for(self.static_class(m, ins.obj, types) or
                                   self.resolve(self.unit_of[id(m.cls)], m.cls, ins.path.rsplit(".", 1)[0]))
        if owner is not None and ins.attr in owner.fields:
            return self.resolve(self.unit_of[id(owner)], owner, owner.fields[ins.attr])
        return None

    def constant(self, m: JavaMethod, ins: il.LoadAttr, types):
        """The value of a static final literal field read as ``C.NAME`` or ``this.NAME``."""
        owner = None
        if isinstance(ins.obj, il.Var) and ins.obj.name == "this":
            owner = m.cls
        elif ins.path and "." in ins.path:
            owner = self.class_for(self.static_class(m, ins.obj, types) or
                                   self.resolve(self.unit_of[id(m.cls)], m.cls, ins.path.rsplit(".", 1)[0]))
        if owner is not None and ins.attr in owner.constants:
            return owner.constants[ins.attr]
        return _NO

    # -- analysis ----------------------------------------------------------------------------

    def methods(self):
        for unit in self.units:
            for c in unit.classes:
                for m in c.methods:
                    if self.has_body(m):
                        yield m

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "JavaFunctionAnalysis":
        return JavaFunctionAnalysis(self, m, env, summary_mode)

    param_sources = False          # the coverage pass: every non-private function's text parameters are sources

    def entry_env(self, m: JavaMethod) -> Dict[str, Taint]:
        """The state a method's own run starts from: its untrusted parameters (``param_env``) and,
        in the coverage pass, every other text parameter of a non-private method at low
        confidence, as if any caller could pass anything (Semgrep's and find-sec-bugs' model of a
        non-constant query). Those findings are coverage-tier: triage decides."""
        env = self.param_env(m)
        if not self.param_sources or not m.params or self.is_private(m):
            return env
        env = dict(env)
        unit = self.unit_of.get(id(m.cls))
        line = (m.node.start_point[0] + 1) if m.node is not None else 1
        for pname, ptype in m.params:
            if pname in env or not self.textual(ptype):
                continue
            label = f"parameter '{pname}' of {m.name}() (any caller; coverage tier)"
            step = TraceStep(unit.path if unit else "", line, 1, f"source: {label}")
            env[pname] = Taint(label, (step,), confidence=Confidence.LOW)
        return env

    def textual(self, ptype) -> bool:
        """A parameter that can carry text: not a number, a boolean or a container of them."""
        t = (ptype or "").strip()
        base = t.rsplit(".", 1)[-1].rstrip("?").split("<", 1)[0]
        return base not in self.NUMERIC_TYPES and base.lower() not in ("int", "long", "bool", "boolean", "float",
                                                                         "double", "short", "byte", "char")

    @staticmethod
    def is_private(m: JavaMethod) -> bool:
        node = m.node
        for c in (node.named_children if node is not None else []):
            if c.type in ("modifiers", "modifier", "visibility_modifier") and "private" in c.text.decode("utf-8", "replace"):
                return True
        return m.name.startswith("_") and not m.name.startswith("__")

    def param_env(self, m: JavaMethod) -> Dict[str, Taint]:
        """Spring-style annotated handler parameters are untrusted."""
        env = {}
        ps = m.node.child_by_field_name("parameters") if m.node is not None else None
        for p in (ps.named_children if ps is not None else []):
            mods = next((x for x in p.named_children if x.type == "modifiers"), None)
            if mods is None:
                continue
            name_node = p.child_by_field_name("name")
            pname = name_node.text.decode() if name_node is not None else None
            for a in mods.named_children:
                if a.type in ("marker_annotation", "annotation"):
                    aname = (a.child_by_field_name("name").text.decode() if a.child_by_field_name("name") is not None
                             else "").rsplit(".", 1)[-1]
                    label = self.model.param_sources.get(aname)
                    if label and pname:
                        label = label.replace("{param}", pname)
                        ty = p.child_by_field_name("type")
                        t = self.bound(m, ty.text.decode("utf-8", "replace") if ty is not None else "", Taint(
                            label, (TraceStep(self.unit_of[id(m.cls)].path, p.start_point[0] + 1,
                                              p.start_point[1] + 1, f"source: {label}"),)))
                        if t is not None:
                            env[pname] = t
        return env

    def bound(self, m: JavaMethod, written: str, t: Taint) -> Optional[Taint]:
        """A request value the framework converts to the parameter's declared type first: a number
        is still an attacker-chosen size, a UUID, date, boolean or enum constant is not free text."""
        name = element_type(written)
        simple = name.rsplit(".", 1)[-1]
        cls = self.class_for(self.resolve(self.unit_of[id(m.cls)], m.cls, name))
        if cls is not None:                              # the project's own type, whatever its name
            return None if cls.kind == "enum" else t
        if simple in _NUMBER_TYPES:
            return t.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"})
        return None if simple in _PARSED_TYPES else t

    def _where(self, m: JavaMethod) -> str:
        return f"{self.unit_of[id(m.cls)].path}: {m.qualname}"

    def compute_summaries(self):
        self.names = {}
        all_methods = list(self.methods())
        prog = progress.current()
        tick = prog.ticker(f"{self.LANG}: types and calls", len(all_methods), "methods")
        for m in all_methods:                                # types first: they find the calls
            if prog.active:
                tick(self._where(m))
            try:
                self.method_types(m)
            except RecursionError:
                self._too_deep(m, "types")
            except Exception as exc:
                self._crash(m, "types", exc)
        self.summarise_all(all_methods)
        if not self.global_statics or not any(self.static_writes(m) for m in all_methods):
            return
        # The coverage pass: untrusted data written to a static field in any method is read back
        # wherever no caller supplies the field (flow-insensitive, keyed by class and field).
        # Writes often happen in entry points, which are not summarised, so every method is run
        # once to collect them; when that found new ones, the summaries and runs are redone.
        seen = None
        for _ in range(STATIC_PASSES):
            for m in all_methods:
                if id(m) not in self.main_runs:
                    try:
                        self.main_runs[id(m)] = self.analysis(m, self.entry_env(m), False).run()
                    except Exception:                    # RecursionError and crashes: analyze() reports them
                        continue
            keys = set(self.static_store)
            if not keys or keys == seen:
                return
            seen = keys
            self.main_runs.clear()
            self.summarise_all(all_methods)
        self.main_runs.clear()                           # still growing: analyze() runs with the final store

    def static_field(self, m: JavaMethod, obj, attr: str, types) -> Optional[Tuple[str, str]]:
        """(class, field) when ``obj.attr`` names a static field of a project class."""
        owner = None
        if isinstance(obj, il.Var) and obj.name == "this":
            owner = m.cls
        else:
            sc = self.static_class(m, obj, types)
            owner = self.class_for(sc) if sc else None
        seen = set()
        while owner is not None and id(owner) not in seen:   # a class can resolve to itself as its own parent (Ruby: A::User < User)
            seen.add(id(owner))
            if attr in getattr(owner, "statics", ()):
                return owner.fqn, attr
            if attr in owner.fields:
                return None
            owner = self.class_for(self.resolve(self.unit_of[id(owner)], owner, owner.superclass)) \
                if owner.superclass and id(owner) in self.unit_of else None
        return None

    def static_name(self, m: JavaMethod, name: str) -> Optional[Tuple[str, str]]:
        """(class, field) when a bare name in the method is a static field, not a local or parameter."""
        if name in m.fn.decl_types or any(p == name for p, _ in m.params):
            return None
        c = m.cls
        while c is not None:
            if name in getattr(c, "statics", ()):
                return c.fqn, name
            if name in c.fields:
                return None
            c = c.outer
        return None

    def param_index(self, m: JavaMethod) -> Dict[str, int]:
        """Parameter name -> position, cached."""
        out = self._param_index.get(id(m))
        if out is None:
            out = self._param_index[id(m)] = {p[0]: i for i, p in enumerate(m.params)}
        return out

    def any_statics(self) -> bool:
        if self._any_statics is None:
            self._any_statics = any(getattr(c, "statics", None) for c in self.classes.values())
        return self._any_statics

    def static_reads_of(self, m: JavaMethod) -> Set[Tuple[str, str]]:
        """Static fields the method reads itself (by ``C.f`` or a bare name), cached."""
        key = id(m)
        if key not in self._static_reads_of:
            out: Set[Tuple[str, str]] = set()
            if self.any_statics():
                types = self._types.get(key, {})
                try:
                    for ins in m.fn.instructions():
                        if isinstance(ins, il.LoadAttr):
                            k = self.static_field(m, ins.obj, ins.attr, types)
                            if k:
                                out.add(k)
                        for o in ins.uses():
                            if isinstance(o, il.Var) and not o.is_temp:
                                k = self.static_name(m, o.name)
                                if k:
                                    out.add(k)
                except RecursionError:
                    pass
            self._static_reads_of[key] = out
        return self._static_reads_of[key]

    def static_inputs(self, m: JavaMethod) -> Set[Tuple[str, str]]:
        """Static fields the method reads or passes on to a callee that reads them."""
        out = set(self.static_reads_of(m))
        if self.any_statics():
            for ins in m.fn.instructions():
                for c in self._calls.get(id(ins), ()):
                    s = self.summaries.get(id(c))
                    if s is not None:
                        out.update(s.static_reads)
        return out

    def static_writes(self, m: JavaMethod) -> bool:
        """Whether the method assigns a static field of a project class (cached)."""
        key = id(m)
        if key not in self._static_writers:
            types = self._types.get(key, {})
            try:
                self._static_writers[key] = any(
                    (isinstance(ins, il.StoreAttr) and self.static_field(m, ins.obj, ins.attr, types)) or
                    (isinstance(ins, il.Assign) and not ins.dst.startswith("%") and self.static_name(m, ins.dst))
                    for ins in m.fn.instructions())
            except RecursionError:                       # nesting too deep: the types pass reported it
                self._static_writers[key] = False
        return self._static_writers[key]

    def summarise_all(self, all_methods):
        targets = [m for m in all_methods if id(m) in self.called]
        if not targets:
            return
        prog = progress.current()
        # A worklist over the call graph instead of fixed rounds: callees are summarised before
        # their callers, and a method is summarised again only when a callee's summary changed.
        # Recursive groups iterate until nothing changes. Summaries are read only through the
        # call edges in _calls, so those edges are exactly the dependencies.
        by_id = {id(m): m for m in targets}
        callees_of: Dict[int, List[int]] = {}
        callers_of: Dict[int, Set[int]] = {}
        for m in targets:
            outs = []
            for ins in m.fn.instructions():
                for c in self._calls.get(id(ins), ()):
                    if id(c) in by_id and id(c) not in outs:
                        outs.append(id(c))
                        callers_of.setdefault(id(c), set()).add(id(m))
            callees_of[id(m)] = outs
        order = self._callee_first(targets, callees_of)
        queue = deque(order)
        queued = set(queue)
        budget = MAX_SUMMARY_ROUNDS * len(targets)        # the old worst case, as a safety stop
        runs, first = 0, len(order)
        tick = prog.ticker(f"{self.LANG}: call summaries", len(targets), "methods")
        while queue:
            if runs == first:
                tick = prog.ticker(f"{self.LANG}: call summaries, updating callers", None, "methods")
            if runs >= budget:
                self.main_runs.clear()                   # cached runs may predate the last summaries
                break
            mid = queue.popleft()
            queued.discard(mid)
            m = by_id[mid]
            runs += 1
            if prog.active:
                tick(self._where(m))
            try:
                new = self.summarise(m)
            except RecursionError:
                self._too_deep(m, "summary")
                new = JSummary()
            except Exception as exc:
                self._crash(m, "summary", exc)
                new = JSummary()
            old = self.summaries.get(mid)
            self.summaries[mid] = new
            if old is not None and old.signature() == new.signature():
                continue
            for caller in callers_of.get(mid, ()):
                if caller not in queued and (caller in self.summaries or caller == mid):
                    queue.append(caller)
                    queued.add(caller)
        self.summary_runs = runs

    @staticmethod
    def _callee_first(targets, callees_of: Dict[int, List[int]]) -> List[int]:
        """Post-order over the call graph (iterative, so deep chains cannot overflow the stack)."""
        out, seen = [], set()
        for m in targets:
            if id(m) in seen:
                continue
            seen.add(id(m))
            stack = [(id(m), iter(callees_of.get(id(m), ())))]
            while stack:
                node, it = stack[-1]
                nxt = next(it, None)
                if nxt is None:
                    stack.pop()
                    out.append(node)
                elif nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, iter(callees_of.get(nxt, ()))))
        return out

    def summarise(self, m: JavaMethod) -> JSummary:
        s = JSummary()
        used = {o.name for ins in m.fn.instructions() for o in ins.uses() if isinstance(o, il.Var)}
        for i, (pname, ptype) in enumerate(m.params):
            if pname not in used:
                continue
            origin = f"param:{i}"
            fa = self.analysis(m, {pname: Taint(origin, (), confidence=Confidence.HIGH)}, True)
            fa.prove_for = pname
            fa = fa.run()
            s.proves.update(fa.proved(i))
            if fa.return_taint is not None and fa.return_taint.origin == origin:
                s.returns[i] = fa.return_taint.sanitized
            hits, seen = [], set()
            for t, hit in fa.hits:
                if t.origin == origin and (hit.category, hit.file, hit.line) not in seen:
                    seen.add((hit.category, hit.file, hit.line))
                    hits.append(replace(hit, steps=t.steps, confidence=t.confidence))
            if hits:
                s.sinks[i] = hits
            stored = getattr(fa, "param_static", {}).get(origin)
            if stored:
                s.static_stores[i] = frozenset(stored)
            for ki, t in fa.param_calls.items():
                if t.origin == origin:
                    s.callbacks.setdefault(ki, {})[i] = t
        for key in sorted(self.static_inputs(m)):
            origin = f"static:{key[0]}.{key[1]}"
            a = self.analysis(m, {}, True)
            a.static_input = key
            fa = a.run()
            ret = fa.return_taint.sanitized if fa.return_taint is not None and fa.return_taint.origin == origin \
                else None
            hits, seen = [], set()
            for t, hit in fa.hits:
                if t.origin == origin and (hit.category, hit.file, hit.line) not in seen:
                    seen.add((hit.category, hit.file, hit.line))
                    hits.append(replace(hit, steps=t.steps, confidence=t.confidence))
            if ret is not None or hits:
                s.static_reads[key] = (ret, hits)
        if not m.is_static and not m.is_ctor:
            # the object itself as an input: a getter returning a field passes on what the
            # object holds (`new Box(x).get()`), and a method may send a field to a sink
            origin = "param:this"
            t0 = Taint(origin, (), confidence=Confidence.HIGH)
            env = {"this": t0}
            c = m.cls
            for anc in [c.fqn, *self.model.ancestors(c.fqn)]:
                k = self.classes.get(anc)
                if k is not None:
                    env.update({f: t0 for f in k.fields if f not in m.fn.decl_types})
            fa = self.analysis(m, env, True).run()
            if fa.return_taint is not None and fa.return_taint.origin == origin:
                s.returns[THIS] = fa.return_taint.sanitized
            hits, seen = [], set()
            for t, hit in fa.hits:                       # one per sink: a recursion would add one a round
                if t.origin == origin and (hit.category, hit.file, hit.line) not in seen:
                    seen.add((hit.category, hit.file, hit.line))
                    hits.append(replace(hit, steps=t.steps, confidence=t.confidence))
            if hits:
                s.sinks[THIS] = hits
        fa = self.analysis(m, self.entry_env(m), False).run()
        self.main_runs[id(m)] = fa
        for ki, t in fa.param_calls.items():
            if not t.origin.startswith(("param:", "static:")) and "(any caller; coverage tier)" not in t.origin:
                s.callback_sources[ki] = t
        if fa.return_taint is not None and not fa.return_taint.origin.startswith("param:"):
            s.source_return = fa.return_taint
        if m.is_ctor and getattr(fa, "source_stores", None) is not None:
            s.source_object = fa.source_stores
        return s

    def analyze(self) -> List[Finding]:
        self.finish_loading()
        self.compute_summaries()
        findings: Dict[tuple, Finding] = {}
        prog = progress.current()
        methods = list(self.methods())
        tick = prog.ticker(f"{self.LANG}: taint analysis", len(methods), "methods")
        for m in methods:
            if prog.active:
                tick(self._where(m))
            try:
                fa = self.main_runs.get(id(m)) or self.analysis(m, self.entry_env(m), False).run()
            except RecursionError:
                self._too_deep(m, "taint analysis")
                continue
            except Exception as exc:
                self._crash(m, "taint analysis", exc)
                continue
            for f in fa.value_hits.values():
                if f is not None:
                    key = (f.rule.id, f.file, f.line)
                    if key not in findings:
                        findings[key] = f
            for t, hit in fa.hits:
                if t.origin.startswith("param:"):
                    continue
                rule = rules.get(rules.TAINT_RULE_FOR[hit.category])
                src = t.steps[0] if t.steps else None
                where = f" (line {src.line})" if src and src.file == hit.file else \
                    (f" ({src.file}:{src.line})" if src else "")
                if hit.category == "predictable":
                    msg = (f"{t.origin}{where} is used as {hit.sink}: anyone can guess the next one. "
                           "Generate it from a CSPRNG (SecureRandom, RandomNumberGenerator).")
                elif hit.category in self.scoped_categories:
                    msg = f"{t.origin}{where} is used as {hit.sink}. Use java.security.SecureRandom for secrets."
                else:
                    msg = f"{t.origin}{where} flows into {hit.sink} without sanitisation."
                f = Finding(rule, hit.file, hit.line, hit.column, msg, hit.snippet, rule.severity, t.confidence,
                            trace=list(t.steps))
                key = (rule.id, hit.file, hit.line)
                others = t.other_sources(hit.category)
                if t.steps:
                    others.add(t.steps[0].file)                  # its own way in, if it is not kept as the trace
                old = findings.get(key)
                if old is not None:                          # the same sink reached from another way in
                    others |= set(filter(None, old.extra.get("_other_sources", "").split("\n")))
                    if old.trace:
                        others.add(old.trace[0].file)
                if old is None or old.confidence < f.confidence:
                    findings[key] = old = f
                if old.trace:
                    others.discard(old.trace[0].file)
                if others:
                    old.extra["_other_sources"] = "\n".join(sorted(others))
        return list(findings.values())

    def _too_deep(self, m: JavaMethod, where: str):
        """One method nested past the recursion limit: drop that method, keep the rest of the
        project (a minified bundle must not cost every other file its findings)."""
        path = self.unit_of[id(m.cls)].path
        if path not in self._deep_files:
            self._deep_files.add(path)
            self.errors.append((path, f"{where} of {m.qualname}() skipped: nesting too deep "
                                      "(other code in this file may be skipped too)"))

    def _crash(self, m: JavaMethod, where: str, exc: Exception):
        self.crashes.append((self.unit_of[id(m.cls)].path, f"{where} of {m.qualname}() failed: {type(exc).__name__}: {exc}"))


# ----------------------------------------------------------------------------------------------
# One method
# ----------------------------------------------------------------------------------------------

_MAPPINGS = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"}


def _annotations(node) -> Dict[str, str]:
    """Annotations on a Java declaration: simple name -> its source text."""
    out: Dict[str, str] = {}
    for c in node.named_children if node is not None else []:
        if c.type == "modifiers":
            for a in c.named_children:
                if a.type in ("marker_annotation", "annotation"):
                    nm = a.child_by_field_name("name")
                    if nm is not None:
                        out[node_text(nm).rsplit(".", 1)[-1]] = node_text(a)
    return out


def response_body(m) -> bool:
    """A Spring handler whose String return value is written as the response body: a mapped
    method of a @RestController (or with @ResponseBody) returning String, unless the mapping
    says it produces JSON, XML or plain text. Spring then negotiates text/html for a browser."""
    cached = getattr(m, "_response_body", None)
    if cached is not None:
        return cached
    ok = False
    node = m.node
    ret = (m.returns or "").replace(" ", "")
    if node is not None and node.type == "method_declaration" and ret in ("String", "ResponseEntity<String>"):
        anns = _annotations(node)
        mapping = next((anns[a] for a in _MAPPINGS if a in anns), None)
        cls = node.parent.parent if node.parent is not None else None
        cls_anns = _annotations(cls) if cls is not None else {}
        if mapping is not None and ("RestController" in cls_anns or "ResponseBody" in anns or "ResponseBody" in cls_anns):
            produces = mapping + " " + cls_anns.get("RequestMapping", "")
            ok = not any(x in produces for x in ("JSON", "json", "XML", "xml", "TEXT_PLAIN", "text/plain"))
    m._response_body = ok
    return ok


class JavaFunctionAnalysis(FunctionAnalysisV2):
    pure_methods = {
        "charAt": lambda r: (lambda i: r[i]),
        "length": lambda r: (lambda: len(r)),
        "substring": lambda r: (lambda a, b=None: r[a:b] if b is not None else r[a:]),
        "equals": lambda r: (lambda x: r == x),
        "equalsIgnoreCase": lambda r: (lambda x: isinstance(x, str) and r.lower() == x.lower()),
        "startsWith": lambda r: (lambda x: r.startswith(x)),
        "endsWith": lambda r: (lambda x: r.endswith(x)),
        "indexOf": lambda r: (lambda x: r.find(x)),
        "contains": lambda r: (lambda x: x in r),
        "toUpperCase": lambda r: (lambda: r.upper()),
        "toLowerCase": lambda r: (lambda: r.lower()),
        "trim": lambda r: (lambda: r.strip()),
        "isEmpty": lambda r: (lambda: not r),
        "concat": lambda r: (lambda x: r + x),
        "toCharArray": lambda r: (lambda: r),          # the same characters: a constant stays known
        "getBytes": lambda r: (lambda *charset: r),
    }

    def __init__(self, project: JavaProject, method: JavaMethod, env, summary_mode: bool):
        unit = project.unit_of[id(method.cls)]
        super().__init__(project, _Module(unit), method, env, summary_mode, False, method.cls.name,
                         name=f"{method.cls.name}.{method.name}")
        self.method = method
        self.types = project.method_types(method)
        self._types_of: Dict[str, List[str]] = {}            # what typed() answered
        c, consts = method.cls, {}
        while c is not None:                                 # static final constants used by bare name
            for k, v in c.constants.items():
                if k not in method.fn.decl_types and k not in consts:
                    consts[k] = v
            c = c.outer
        self.initial_consts = consts
        self.value_hits: Dict[int, Optional[Finding]] = {}
        self.param_calls: Dict[Tuple[int, int], Taint] = {}   # (parameter k, argument i) -> what k is called with

    def lower(self):
        return self.method.fn

    def scan_locals(self):
        super().scan_locals()
        self.normalised = set()                          # Python's list has resolve(): Path.resolve() only joins
        assigned: Dict[str, list] = {}
        for ins in self.fn.instructions():
            if isinstance(ins, il.Assign) and isinstance(ins.src, il.Var):
                assigned.setdefault(ins.dst, []).append(self.fn.defs.get(ins.src.name))
        for name, defs in assigned.items():
            if defs and all(isinstance(d, il.Call) and d.method in self.p.NORMALISING for d in defs):
                self.normalised.add(name)
        self.loop_branches = {id(b.instrs[-1]) for b in self.fn.blocks
                              if b.note in ("loop header", "loop condition") and b.instrs and
                              isinstance(b.instrs[-1], il.Branch)}

    def ends_here(self, b) -> bool:
        return False

    def loop_bound(self, ins: il.Branch):
        """``for (i = 0; i < n; i++)`` with ``n`` a number the attacker chose (CWE-400)."""
        if id(ins) not in getattr(self, "loop_branches", ()) or not isinstance(ins.cond, il.Var):
            return
        d = self.fn.defs.get(ins.cond.name)
        if not isinstance(d, il.Compare) or len(d.ops) != 1 or d.ops[0] not in ORDERING:
            return
        for op in d.operands:
            t = self.val(op) if isinstance(op, il.Var) else None
            if t is not None and "numeric" in t.sanitized and "dos" not in t.sanitized:
                self.sink_reached(t, "dos", "a loop bound", ins.node)
                return

    def is_outbound(self, d) -> bool:
        return False

    # -- static fields -------------------------------------------------------------------------
    # A static field is an extra input of every method that reads it, directly or through its
    # callees: the summary has an entry per field (as for a parameter), and a call site supplies
    # the field's value at that point in the caller (the caller wrote it, or it is the caller's
    # own input). So `data = source; new B().sink()` is found and `data = "foo"; ...` is not.
    # A read whose value no caller supplies uses the project-wide store, only in the coverage
    # pass (it cannot tell which write happens first).

    static_input: Optional[Tuple[str, str]] = None      # the field this summary run treats as its input

    @staticmethod
    def static_key(key) -> str:
        return f"@static:{key[0]}.{key[1]}"

    def static_write(self, key, src, node):
        if key is not None:
            self.static_put(key, self.val(src), node)

    def static_put(self, key, t: Optional[Taint], node):
        if key is None:
            return
        stored = None if t is None else \
            t.step(self.ts(node, f"stored in static field {key[0].rsplit('.', 1)[-1]}.{key[1]}"))
        self.env[self.static_key(key)] = stored          # flow-sensitive within the method (None: clean)
        if t is None:
            return
        if t.origin.startswith("param:"):                # in a summary: "parameter i ends up in the field"
            self.__dict__.setdefault("param_static", {}).setdefault(t.origin, set()).add(key)
        elif not t.origin.startswith("static:") and self.p.global_statics:
            store = self.p.static_store
            store[key] = stored if key not in store else merge(store[key], stored)

    def static_value(self, key) -> Optional[Taint]:
        """The field's value here: written earlier in this method, this summary run's input, or
        (coverage pass only) whatever any method stored in it."""
        sk = self.static_key(key)
        if sk in self.env:
            return self.env[sk]
        if self.summary_mode:
            if self.static_input == key:
                return Taint(f"static:{key[0]}.{key[1]}", (), confidence=Confidence.HIGH)
            return None
        return self.p.static_store.get(key) if self.p.global_statics else None

    def static_read(self, ins: il.LoadAttr) -> Optional[Taint]:
        key = self.p.static_field(self.method, ins.obj, ins.attr, self.types)
        t = self.static_value(key) if key else None
        return t.step(self.ts(ins.node, f"read from static field {ins.path or ins.attr}")) if t is not None else None

    def val(self, op) -> Optional[Taint]:
        t = super().val(op)
        if t is None and isinstance(op, il.Var) and not op.is_temp and op.name not in self.env \
                and self.p.any_statics():
            key = self.p.static_name(self.method, op.name)   # a bare static field the method has not reassigned
            if key is not None:
                return self.static_value(key)
        return t

    def note_store(self, obj, src):
        """Untrusted data a method (a constructor) stores in its own object."""
        if self.summary_mode or not isinstance(obj, il.Var):
            return
        root = obj.name if not obj.is_temp else None
        if obj.is_temp:
            d = self.fn.defs.get(obj.name)
            if isinstance(d, il.LoadAttr) and isinstance(d.obj, il.Var) and d.obj.name == "this":
                root = "this"
        if root == "this":
            t = self.val(src)
            if t is not None and not t.origin.startswith("param:"):
                self.source_stores = merge(getattr(self, "source_stores", None), t)

    def scoped(self, t: Optional[Taint]) -> bool:
        """A value from a source that only matters for some categories (weak random)."""
        return t is not None and t.origin in self.p.scoped_labels

    def accepts(self, category: str, t: Taint) -> bool:
        """Weak-randomness sinks take only weak random values: request data in a cookie is
        not a predictable secret."""
        return category not in self.p.scoped_categories or self.scoped(t)

    def name_sinks(self, name: str, t: Optional[Taint], node, op=None):
        if t is None or not self.scoped(t) or not name or name.startswith(("$", "@")):
            return
        for ns in self.p.model.name_sinks:
            if ns.category in t.sanitized or not self.accepts(ns.category, t) or not ns.matches(name.rsplit(".", 1)[-1]):
                if self.p.stopped is not None and ns.category in t.sanitized and ns.matches(name.rsplit(".", 1)[-1]):
                    self.sink_stopped(t, ns.category, f"{ns.label} ('{name.rsplit('.', 1)[-1]}')", node)
                continue
            if ns.category == "predictable" and (self.has_random_part(op) or A_TIME.search(name)):
                continue
            self.sink_reached(t, ns.category, f"{ns.label} ('{name.rsplit('.', 1)[-1]}')", node)
            return

    def check_values_store(self, ins: il.StoreAttr, ancestors):
        """[[value_check]] on a property: ``aes.Mode = "ECB"`` is ``set Mode`` with argument 0."""
        self.check_values(ins, ancestors, ins.attr, [ins.src])

    def check_values(self, ins, ancestors, method: str, args=None):
        """[[value_check]]: an argument whose value is known and matches a weak algorithm."""
        if not self.reporting or self.summary_mode:
            return
        args = ins.args if args is None else args
        found = None
        for anc in ancestors:
            for vc in self.p.model.value_checks.get((anc, method), []):
                if vc.arg >= len(args):
                    continue
                v = self.cval(args[vc.arg])
                if vc.matches(v) or vc.constant and self.may_be_literal(args[vc.arg]):
                    rule = rules.get(vc.rule)
                    msg = vc.message if vc.constant else vc.message.replace("{value!r}", f'"{v}"').replace("{value}", v)
                    origin = self.value_origin(args[vc.arg])
                    if origin:
                        msg += f" The value comes from {origin}."
                    line = ins.node.lineno if ins.node is not None else 1
                    found = Finding(rule, self.m.path, line, getattr(ins.node, "col_offset", 0) + 1, msg,
                                    self.line(ins.node).strip() if ins.node is not None else "", rule.severity,
                                    Confidence[vc.confidence.upper()])
                    break
            if found:
                break
        self.value_hits[id(ins)] = found

    def may_be_literal(self, op, depth: int = 0) -> bool:
        """A non-empty literal on some path: ``pw = "x"`` in one branch, or ``pw.toCharArray()`` of it.
        For hard-coded credentials, where a literal fallback is as bad as a literal."""
        if depth > 6:
            return False
        if isinstance(op, il.Const):
            return isinstance(op.value, str) and op.value != ""
        if not isinstance(op, il.Var):
            return False
        if op.is_temp:
            d = self.fn.defs.get(op.name)
            if isinstance(d, il.Call) and d.method in ("toCharArray", "getBytes") and d.receiver is not None:
                return self.may_be_literal(d.receiver, depth + 1)
            if isinstance(d, il.Build) and d.kind == "list":
                return bool(d.parts) and all(isinstance(p, il.Const) for p in d.parts)
            return False
        return any(isinstance(x, il.Assign) and x.dst == op.name and self.may_be_literal(x.src, depth + 1)
                   for x in self.fn.instructions())

    def value_origin(self, op) -> Optional[str]:
        """Where a constant came from, when it is not written at the call (a .properties key)."""
        seen = set()
        while isinstance(op, il.Var) and op.name not in seen:
            seen.add(op.name)
            d = self.fn.defs.get(op.name) if op.is_temp else None
            if isinstance(d, il.Call) and d.method == "getProperty" and d.args:
                key = self.cval(d.args[0])
                if isinstance(key, str) and key in self.p.property_file:
                    return f"{self.p.property_file[key]} ({key})"
                return None
            if d is None:
                defs = self.fn.assigns(op.name)
                if len(defs) != 1:
                    return None
                op = defs[0].src
            else:
                return None
        return None

    def property_value(self, ins: il.Call):
        """``props.getProperty("k")`` / ``getProperty("k", "default")`` from the project's .properties."""
        if ins.method != "getProperty" or ins.receiver is None or not 1 <= len(ins.args) <= 2:
            return _NO
        rt = self.p.receiver_type(self.method, ins.receiver, self.types)
        if not rt or self.p.PROPERTIES_TYPE not in self.p.model.ancestors(rt):
            return _NO
        key = self.cval(ins.args[0])
        if not isinstance(key, str):
            return _NO
        if key in self.p.properties:
            v = self.p.properties[key]
            return _NO if v is None else v
        return self.cval(ins.args[1]) if len(ins.args) == 2 else _NO

    # -- transfer ----------------------------------------------------------------------------

    def transfer(self, ins: il.Instr):
        if isinstance(ins, il.Call) and ins.method == "@cbarg" and ins.receiver is None and len(ins.args) == 3:
            self.consts.pop(ins.dst, None)                   # a lambda's parameter: what the callee calls it with
            self.bind(ins.dst, self.callback_arg(ins))
        elif isinstance(ins, il.Call):
            self.consts.pop(ins.dst, None)
            self.java_call(ins)
        elif isinstance(ins, il.LoadAttr):
            self.consts.pop(ins.dst, None)
            if ins.attr == "length" and not ins.path or (ins.attr == "length" and
                                                         (self.types.get(ins.obj.name, "") if isinstance(ins.obj, il.Var)
                                                          else "").endswith("[]")):
                self.bind(ins.dst, None)                     # arr.length is a number
                return
            v = self.p.constant(self.method, ins, self.types)
            if v is not _NO:
                self.bind(ins.dst, None)
                self.set_const(ins.dst, v)
                return
            if ins.attr == "Length" and isinstance(self.cval(ins.obj), str):
                self.bind(ins.dst, None)                     # C# "abc".Length
                self.set_const(ins.dst, len(self.cval(ins.obj)))
                return
            getters = self.p._calls.get(id(ins))
            if getters:                                      # a C# property with a getter body
                self.bind(ins.dst, self.apply_summaries(ins, getters, self.val(ins.obj), []))
                return
            ancestors = self.typed(ins.obj) if isinstance(ins.obj, il.Var) else []
            src = self.model_source(ancestors, ins.attr, ins.node) if ancestors else None
            if src is None and ancestors:                    # Laravel's $request->name: any property
                src = self.model_source(ancestors, "{property}", ins.node)
            if src is not None:                              # Request.QueryString
                self.bind(ins.dst, src)
                return
            if ins.env_path and ins.env_path in self.env:
                self.bind(ins.dst, self.env[ins.env_path])
            elif self.p.any_statics() and self.static_read(ins) is not None:
                self.bind(ins.dst, self.static_read(ins))    # Store.v, written by the caller or elsewhere
            else:
                t = self.val(ins.obj)
                if t is not None and self.types.get(ins.dst) in self.p.NUMERIC_TYPES and not self.scoped(t):
                    t = None                                 # s.Length, list.Count
                self.bind(ins.dst, t)
        elif isinstance(ins, il.LoadSub) and isinstance(ins.obj, il.Var) and \
                self.model_source(self.typed(ins.obj), "[]", ins.node) is not None:
            self.consts.pop(ins.dst, None)                   # Request["id"]: an indexer that is a source
            self.bind(ins.dst, self.model_source(self.typed(ins.obj), "[]", ins.node))
        elif isinstance(ins, il.Return):
            self.return_taint = merge(self.return_taint, self.val(ins.src))
            if not self.summary_mode and self.p.LANG == "java" and response_body(self.method):
                t = self.val(ins.src)
                if t is not None and "xss" not in t.sanitized and self.accepts("xss", t):
                    self.sink_reached(t, "xss", "the response body (@ResponseBody / @RestController return value)",
                                      ins.node)
        elif isinstance(ins, il.Assign) and not ins.dst.startswith(("$", "@")) and "@" not in ins.dst:
            super().transfer(ins)
            self.name_sinks(ins.dst, self.env.get(ins.dst), ins.node, ins.src)
            if not ins.dst.startswith("%"):
                self.static_write(self.p.static_name(self.method, ins.dst), ins.src, ins.node)
        elif isinstance(ins, il.StoreSub):
            super().transfer(ins)
            self.note_store(ins.obj, ins.src)
        elif isinstance(ins, il.StoreAttr):
            super().transfer(ins)
            self.note_store(ins.obj, ins.src)
            self.static_write(self.p.static_field(self.method, ins.obj, ins.attr, self.types), ins.src, ins.node)
            ancestors = self.typed(ins.obj) if isinstance(ins.obj, il.Var) else []
            if ancestors:                                    # cmd.CommandText = query
                self.check_values_store(ins, ancestors)
                self.model_sinks(ancestors, ins.attr, [self.val(ins.src)], ins.node, ancestors[0], [ins.src])
            self.name_sinks(ins.attr, self.val(ins.src), ins.node, ins.src)
        elif isinstance(ins, il.BinOp):
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, merge(self.val(ins.left), self.val(ins.right)))
            a, b = self.cval(ins.left), self.cval(ins.right)
            self.set_const(ins.dst, java_binop(ins.op, a, b) if a is not _NO and b is not _NO else _NO)
        elif isinstance(ins, il.Branch):
            super().transfer(ins)
            self.loop_bound(ins)
        else:
            super().transfer(ins)

    def shape(self, op):
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "list":         # String[] a = {x, y}
            return "list", tuple((i,) for i in range(len(d.parts))), list(d.parts)
        return None

    def copy_shape(self, src, dst: str):
        d = self.fn.defs.get(src.name) if isinstance(src, il.Var) and src.is_temp else None
        if isinstance(d, il.Call) and d.new and not d.args:
            t = self.types.get(d.dst, "")
            if t in self.p.LIST_TYPES:
                self.env[dst] = None
                self.consts[dst + "#len"] = 0
                return
            if t in self.p.MAP_TYPES:
                self.env[dst] = None
                return
        super().copy_shape(src, dst)

    def guard_facts(self, cond, good: bool = True):
        out = list(super().guard_facts(cond, good))
        if not isinstance(cond, il.Var) or not cond.is_temp:
            return out
        d = self.fn.defs.get(cond.name)
        if isinstance(d, il.Compare) and len(d.ops) == 1 and d.ops[0] in ORDERING:
            a, b = d.operands
            ca, cb = self.cval(a), self.cval(b)
            if isinstance(a, il.Var) and not a.is_temp and _number(cb):     # n < 100: bounded where it holds
                out.append((d.ops[0] in ("<", "<="), a.name, ("sanitize", BOUNDED)))
            elif isinstance(b, il.Var) and not b.is_temp and _number(ca):   # 100 > n
                out.append((d.ops[0] in (">", ">="), b.name, ("sanitize", BOUNDED)))
        if isinstance(d, il.Compare) and len(d.ops) == 1 and d.ops[0] in ("!=", "==") and \
                isinstance(d.operands[0], il.Var) and not d.operands[0].is_temp and \
                isinstance(d.operands[1], il.Const) and d.operands[1].value is None:
            x = self.parse_checked(d.operands[0].name)      # n = int.Parse(x) ... if (n != null): x is a number
            if x:
                out.append((d.ops[0] == "!=", x, ("sanitize", set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS
                                                    | {"numeric"})))
        # .NET: full.StartsWith(root, StringComparison.Ordinal); Java's second argument is an offset, which proves nothing
        if isinstance(d, il.Call) and d.receiver is not None and (len(d.args) == 1 or
                                                                  len(d.args) == 2 and d.method == "StartsWith"):
            if d.method in ("startsWith", "StartsWith"):     # f.normalize() ... f.startsWith(base)
                var = self.contained(d.receiver)
                if var and self.val(d.args[0]) is None and self.cval(d.args[0]) not in ("", "/", "\\", "."):
                    out.append((True, var, ("sanitize", {"path"})))
            if d.method in self.p.EQUALS:                    # x.equals("literal") / "literal".equals(x)
                a, b = d.receiver, d.args[0]
                ca, cb = self.cval(a), self.cval(b)
                if isinstance(a, il.Var) and not a.is_temp and cb is not _NO:
                    out.append((True, a.name, ("const", cb)))
                elif isinstance(b, il.Var) and not b.is_temp and ca is not _NO:
                    out.append((True, b.name, ("const", ca)))
            elif d.method in self.p.CONTAINS:
                v = self.cval(d.args[0])
                var = self.root(d.receiver)
                from .python_taint_v2 import GUARD_SUBSTRINGS
                if var and isinstance(v, str) and v in GUARD_SUBSTRINGS:
                    out.append((False, var, ("sanitize", GUARD_SUBSTRINGS[v])))
        return out

    PATH_VIEWS = {"toPath", "toFile", "toString", "toAbsolutePath", "getPath", "getAbsolutePath", "getAbsoluteFile"}

    def contained(self, op) -> Optional[str]:
        """The variable whose normalised path ``op`` is: ``f`` assigned from ``normalize()``, or
        ``f.getCanonicalPath()`` / ``Path.GetFullPath(f)`` written in the check itself."""
        normal = False
        for _ in range(6):
            if not isinstance(op, il.Var):
                return None
            if not op.is_temp:
                return op.name if normal or op.name in self.normalised else None
            d = self.fn.defs.get(op.name)
            if not isinstance(d, il.Call):
                return None
            if d.method in self.p.NORMALISING:
                normal = True
                if d.args:                                   # Path.GetFullPath(f), path.resolve(f), realpath
                    if len(d.args) > 1:
                        return None
                    op = d.args[0]
                    continue
            elif d.method not in self.PATH_VIEWS or d.args:
                return None
            op = d.receiver
        return None

    # -- calls -------------------------------------------------------------------------------

    def map_lookup(self, ins: il.Call, arg_t):
        """``ALLOWED.get(key)`` / ``getOrDefault(key, d)``: one of the map's own values (or the
        default), never the key."""
        if ins.receiver is None or ins.method not in ("get", "getOrDefault") or not 1 <= len(ins.args) <= 2:
            return False, None
        rt = self.p.receiver_type(self.method, ins.receiver, self.types)
        if rt not in self.p.MAP_TYPES and rt not in self.p.LOOKUP_TYPES:
            return False, None
        t = merge(self.deep(ins.receiver), arg_t[1] if len(arg_t) == 2 else None)
        return True, t.step(self.ts(ins.node, f"through {ins.method}()")) if t is not None else None

    def container_call(self, ins: il.Call, arg_t):
        """Java collection methods mapped onto the solver's list and dict slots."""
        if ins.receiver is None or not ins.method or id(ins) in self.p.cg.calls:
            return False, None
        path = self.slot_path(ins.receiver)
        if not path:
            return False, None
        n = self.consts.get(path + "#len")
        m, nargs = ins.method, len(ins.args)
        alias = None
        if m == "add" and n is not None:
            alias = "append" if nargs == 1 else ("insert" if nargs == 2 else None)
        elif m == "remove" and n is not None and nargs == 1 and isinstance(self.cval(ins.args[0]), int):
            alias = "pop"
        elif m == "put" and nargs == 2:
            key = self.cval(ins.args[0])
            t = arg_t[1]
            if t is not None:
                t = t.step(self.ts(ins.node, f"stored into {path}"))
            if key is not _NO and isinstance(key, (str, int, bool)):
                self.store_slot(path, (key,), t)
            elif t is not None:
                self.flatten(path, t)
            return True, None
        elif m in ("addAll", "putAll", "set", "offer", "push", "addElement", "addFirst", "addLast", "setProperty"):
            kept = merge(*arg_t)
            if kept is not None:
                self.flatten(path, kept.step(self.ts(ins.node, f"added to {path}")))
            return False, None
        if alias is not None:
            ins2 = copy.copy(ins)
            ins2.method = alias
            return super().container_call(ins2, arg_t)
        if m == "get" and nargs == 1:
            key = self.cval(ins.args[0])
            slots = self.slots(path)
            if key is not _NO and (key,) in slots:
                return True, slots[(key,)]
            return False, None
        if m in ("append", "insert"):                        # StringBuilder: the receiver gets the text
            kept = merge(*arg_t)
            if kept is not None:
                self.env[path] = merge(self.env.get(path), kept.step(self.ts(ins.node, f"appended to {path}")))
            return False, None
        return False, None

    def write_through(self, ins: il.Call, arg_t):
        """``out.writeObject(data)``: what is written into a stream or writer is in it, and in the
        stream it wraps (``new ObjectOutputStream(bytes)``), so ``bytes.toByteArray()`` and a later
        ``readObject()`` carry it (the serialise, pass, deserialise round trip)."""
        if ins.method not in WRITE_METHODS or not isinstance(ins.receiver, il.Var) or ins.receiver.is_temp:
            return
        t = merge(*arg_t)
        if t is None or not any(ty in WRITE_TYPES or "java.io." + ty in WRITE_TYPES   # import java.io.* leaves
                                for ty in self.typed(ins.receiver)):         # the simple name
            return
        t = t.step(self.ts(ins.node, f"written into {ins.receiver.name}"))
        seen, todo = set(), [ins.receiver.name]
        while todo:
            name = todo.pop()
            if name in seen or len(seen) > 4:
                continue
            seen.add(name)
            self.bind(name, merge(self.env.get(name), t))
            todo += self.wrapped(name)

    def wrapped(self, name: str) -> List[str]:
        """Variables a wrapper stored in ``name`` was built around: ``name = new X(inner, ...)``."""
        cache = self.__dict__.setdefault("_wraps", {})
        if not cache and "_wraps_done" not in self.__dict__:
            self._wraps_done = True
            for ins in self.fn.instructions():
                if isinstance(ins, il.Assign) and isinstance(ins.src, il.Var) and ins.src.is_temp:
                    d = self.fn.defs.get(ins.src.name)
                    if isinstance(d, il.Call) and d.new:
                        cache.setdefault(ins.dst, []).extend(a.name for a in d.args[:1]
                                                             if isinstance(a, il.Var) and not a.is_temp)
        return cache.get(name, [])

    def java_call(self, ins: il.Call):
        receiver_t = self.val(ins.receiver) if ins.receiver is not None else None
        arg_t = [self.deep(a) for a in ins.args]
        if any(t is not None for t in arg_t) and id(ins) not in self.p._calls:
            self.note_param_call(ins, arg_t)
        handled, result = self.container_call(ins, arg_t)
        if handled:
            self.bind(ins.dst, result)
            return
        callees = self.p._calls.get(id(ins))
        if callees:
            if ins.receiver is None and not self.method.is_static and not callees[0].is_static:
                receiver_t = self.this_taint()               # helper() is this.helper()
            elif isinstance(ins.receiver, il.Var) and ins.receiver.name == "this":
                receiver_t = self.this_taint()
            self.bind(ins.dst, self.apply_summaries(ins, callees, receiver_t, arg_t))
            return
        looked_up, result = self.map_lookup(ins, arg_t)
        if not looked_up:
            result = self.library_call(ins, receiver_t, arg_t)
        self.bind(ins.dst, result)
        self.write_through(ins, arg_t)
        v = self.fold_call(ins, ins.name or "")
        if v is _NO:
            v = self.property_value(ins)
        self.set_const(ins.dst, v)

    def callee_summaries(self, call):
        if call.new:
            return []
        return [(self.p.summaries.get(id(c)), 0) for c in self.p._calls.get(id(call), ())]

    def this_taint(self) -> Optional[Taint]:
        """The object itself, or any field this method has put untrusted data in
        (``dataBad = data; BadSink();`` where BadSink reads the field)."""
        t = self.env.get("this")
        fields: Set[str] = set()
        c = self.method.cls
        while c is not None:
            fields.update(c.fields)
            c = c.outer
        for name, v in self.env.items():
            if v is None or name.startswith("%"):
                continue
            head = name[5:] if name.startswith("this.") else name
            head = head.split(".")[0].split("[")[0]
            if head in fields and (name.startswith("this.") or head not in self.fn.decl_types):
                t = merge(t, v)
        return t

    def parse_checked(self, var: str) -> Optional[str]:
        """``n = int.Parse(x)`` (every assignment to ``n``): the variable ``x`` that parsed."""
        found = None
        for ins in self.fn.instructions():
            if isinstance(ins, il.Assign) and ins.dst == var:
                d = self.fn.defs.get(ins.src.name) if isinstance(ins.src, il.Var) and ins.src.is_temp else None
                if isinstance(d, il.Build) and d.kind == "cast" and d.parts:
                    d = self.fn.defs.get(d.parts[0].name) if isinstance(d.parts[0], il.Var) else None
                if isinstance(d, il.Call) and d.args and d.receiver is not None and \
                        any((anc, d.method) in self.p.model.numeric for anc in self.typed(d.receiver)):
                    x = self.root(d.args[0])
                    if x and (found is None or found == x):
                        found = x
                        continue
                if isinstance(ins.src, il.Const) and ins.src.value is None:
                    continue                                 # the initial null
                return None
        return found

    def library_call(self, ins: il.Call, receiver_t, arg_t) -> Optional[Taint]:
        model = self.p.model
        rt = self.types.get(ins.dst) if ins.new else (
            self.p.receiver_type(self.method, ins.receiver, self.types) or
            self.p.static_class(self.method, ins.receiver, self.types) if ins.receiver is not None else None)
        method = "<init>" if ins.new else ins.method
        ancestors = model.ancestors(rt) if rt else []
        if ins.receiver is None and not ins.new and not rt:
            # an inherited library method called without a receiver: Redirect(url) in a controller
            ancestors = [a for a in self.p.class_ancestors(self.method.cls) if a not in self.p.classes]
            rt = ancestors[0] if ancestors else None
        node = ins.node
        self.check_values(ins, ancestors, method)
        self.model_sinks(ancestors, method, arg_t, node, rt, ins.args)   # system($cmd) is a sink and a source
        src = self.model_source(ancestors, method, node)
        if src is not None:
            return src
        if self.p.RECORD_LOOKUP is not None and ins.receiver is not None and not ins.new and method and \
                self.p.RECORD_LOOKUP.match(method) and not any(
                    (anc, method) in model.propagators or model.sinks.get((anc, method)) for anc in ancestors):
            # Folder::find($id), $repo->findOneBy(['id' => $id]): the id picks a stored record;
            # what comes back is the record, not the request data
            return None
        everything = merge(*arg_t) if (ins.new or ins.receiver is None or self.p.static_class(
            self.method, ins.receiver, self.types)) else merge(receiver_t, *arg_t)
        if everything is None:
            return None
        # sanitisers
        for anc in ancestors:
            cats = model.sanitizers.get((anc, method))
            if cats:
                by = (f"{anc.rsplit('.', 1)[-1]}.{method}()", self.m.path, getattr(node, "lineno", 0))
                if "*" in cats:
                    if (anc, method) in model.numeric:
                        return everything.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}, by)
                    return None
                return everything.sanitize(cats, by)
        if self.types.get(ins.dst) in self.p.NUMERIC_TYPES:
            # a number carries no injection, but a predictable random number stays predictable
            return everything.step(self.ts(node, f"through {method}()")) if self.scoped(everything) else None
        known = any((anc, method) in model.propagators for anc in ancestors)
        name = f"{rt.rsplit('.', 1)[-1]}.{method}" if rt else (ins.method or "call")
        if ins.new:
            name = f"new {rt.rsplit('.', 1)[-1] if rt else ins.name}"
        if not known:
            self.note_unmodelled(ins, rt, method, everything, arg_t, receiver_t, ancestors)
        result = everything if known else everything.weaken()
        if any(s.category not in PASS_THROUGH_SINKS | {"deser"}
               for anc in ancestors for s in model.sinks.get((anc, method), [])):
            # what a file read, a query or a command returns is its output, not the request
            # echoed back (an injection into the call is reported at the call); what
            # unserialize() returns is the attacker's data, though
            result = result.sanitize({"xss"})
        return result.step(self.ts(node, f"through {name}()"))

    def note_unmodelled(self, ins: il.Call, rt, method, everything: Taint, arg_t, receiver_t, ancestors):
        """Record a tainted call that no pack models, for code triage (only when the scan asks)."""
        rec = getattr(self.p, "unmodelled", None)
        model = self.p.model
        # sources are not applied in summary mode, so a modelled source can reach here
        if rec is None or any((anc, method) in model.sinks or (anc, method) in model.sources for anc in ancestors):
            return
        ts = self.ts(ins.node, "")
        rec.append({"language": self.p.LANG, "file": ts.file, "line": ts.line,
                    "name": ins.name or "", "method": method or "", "type": rt or "",
                    "args": [i for i, t in enumerate(arg_t) if t is not None],
                    "receiver": receiver_t is not None and ins.receiver is not None, "origin": everything.origin,
                    "summary": bool(self.summary_mode), "static": ins.receiver is None,
                    "steps": [(s.file, s.line) for s in everything.steps[-6:]]})

    def model_source(self, ancestors, member: str, node) -> Optional[Taint]:
        """A [[source]] on ``member`` of the receiver's type or a supertype (also a property)."""
        if self.summary_mode:
            return None
        model = self.p.model
        for anc in ancestors:
            key = (anc, member)
            label = model.sources.get(key)
            if label and (key not in model.local or self.p.local_sources):
                t = Taint(label, (self.ts(node, f"source: {label}"),))
                only = model.source_only.get(key)
                return t.sanitize(self.p.all_categories - only) if only else t
        return None

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        if self.p.param_sources and ops and not self.summary_mode:
            self.string_built_sql(ancestors, member, arg_t, node, rt, ops)
        for anc in ancestors:
            for s in self.p.model.sinks.get((anc, member), []):
                for i in s.positions(len(arg_t)):
                    t = arg_t[i]
                    if t is not None and s.category in BOUNDED and self.p.LANG in ("java", "csharp") and \
                            "numeric" not in t.sanitized:
                        continue                             # only a number can be a size: new ArrayList(list) is not
                    if s.category == "xmli" and not (ops is not None and i < len(ops) and self.markup_built(ops[i])):
                        continue
                    if s.category == "predictable" and not self.session_value(ops, i):
                        continue
                    if t is not None and s.category not in t.sanitized and self.accepts(s.category, t) and \
                            not (("numeric" in t.sanitized) and s.category not in rules.NUMERIC_SINKS and
                                 s.category not in self.p.scoped_categories) and \
                            not (s.category in QUOTED_CATEGORIES and ops is not None and i < len(ops) and
                                 self.quoted_safe(ops[i])):
                        self.sink_reached(t, s.category, s.describe(rt if anc == rt else anc, member), node)
                        break
                    if t is not None and self.p.stopped is not None and self.accepts(s.category, t) and \
                            (s.category in t.sanitized or ("numeric" in t.sanitized and
                                                           s.category not in rules.NUMERIC_SINKS and
                                                           s.category not in self.p.scoped_categories)):
                        self.sink_stopped(t, s.category, s.describe(rt if anc == rt else anc, member), node)

    def session_value(self, ops, i: int) -> bool:
        """``new Cookie("JSESSIONID"-like name, value)`` whose value has no CSPRNG part."""
        if ops is None or i >= len(ops) or self.has_random_part(ops[i]):
            return False
        if i == 0:
            return True
        name = self.cval(ops[0])
        return isinstance(name, str) and bool(SESSION_COOKIE.search(name))

    def has_random_part(self, op, depth: int = 0, seen=None) -> bool:
        """Some part of the value comes from a CSPRNG call (UUID.randomUUID(), SecureRandom, Guid.NewGuid())."""
        if depth > 8 or not isinstance(op, il.Var):
            return False
        seen = set() if seen is None else seen
        if op.name in seen:
            return False
        seen.add(op.name)
        defs = [self.fn.defs.get(op.name)] if op.is_temp else \
            self.fn.assigns(op.name)
        for d in defs:
            if isinstance(d, il.Assign):
                parts = [d.src]
            elif isinstance(d, il.Call):
                if d.method in RANDOM_METHODS:
                    return True
                parts = list(d.args) + [d.receiver]
            elif isinstance(d, il.BinOp):
                parts = [d.left, d.right]
            elif isinstance(d, il.Build):
                parts = getattr(d, "parts", None) or []
            else:
                continue
            if any(self.has_random_part(p, depth + 1, seen) for p in parts):
                return True
        return False

    def string_built_sql(self, ancestors, member: str, arg_t, node, rt, ops):
        """The coverage pass: a SQL sink whose text carries no taint but is built from a
        non-constant part (concatenation, String.format, interpolation) is SAST-SQLI-002 at low
        confidence; Semgrep and find-sec-bugs report that shape."""
        if not self.reporting:
            return
        for anc in ancestors:
            for s in self.p.model.sinks.get((anc, member), []):
                if s.category != "sql":
                    continue
                for i in s.positions(len(arg_t)):
                    if arg_t[i] is None and i < len(ops) and self.built_text(ops[i]):
                        rule = rules.get("SAST-SQLI-002")
                        line = node.lineno if node is not None else 1
                        self.value_hits[(id(node), "SAST-SQLI-002")] = Finding(
                            rule, self.m.path, line, getattr(node, "col_offset", 0) + 1,
                            f"The SQL text given to {s.describe(rt if anc == rt else anc, member)} is built from a "
                            "non-constant value; bind the value as a query parameter instead.",
                            self.line(node).strip() if node is not None else "", rule.severity, Confidence.LOW)
                        return

    FORMAT_CALLS = {"format", "Format", "Sprintf", "sprintf", "formatted", "concat", "join", "Concat", "Join"}

    def built_text(self, op, depth: int = 0) -> bool:
        """A string built from at least one non-constant part."""
        if depth > 8 or not isinstance(op, il.Var) or self.cval(op) is not _NO:
            return False
        if not op.is_temp:
            defs = self.fn.assigns(op.name)
            return any(self.built_text(d.src, depth + 1) for d in defs[:4])
        d = self.fn.defs.get(op.name)
        if isinstance(d, il.BinOp) and d.op in ("+", "."):
            parts = (d.left, d.right)
        elif isinstance(d, il.Build) and d.kind == "fstring":
            parts = d.parts
        elif isinstance(d, il.Call) and (d.method or "") in self.FORMAT_CALLS and d.args:
            parts = (*d.args, *( (d.receiver,) if d.receiver is not None else ()))
        else:
            return False
        has_text = any(isinstance(self.cval(p), str) for p in parts)
        dyn = [p for p in parts if not self.constant_text(p)]
        return bool(dyn) and (has_text or any(self.built_text(p, depth + 1) for p in dyn))

    def constant_text(self, op, depth: int = 0) -> bool:
        """A value made only of constants, folded or not ("a " + "b" over several lines)."""
        if not isinstance(op, il.Var) or self.cval(op) is not _NO or op.name.startswith("#const:"):
            return True
        if depth > 12 or not op.is_temp:
            return False
        d = self.fn.defs.get(op.name)
        if isinstance(d, il.BinOp) and d.op in ("+", "."):
            return self.constant_text(d.left, depth + 1) and self.constant_text(d.right, depth + 1)
        if isinstance(d, il.Build) and d.kind == "fstring":
            return all(self.constant_text(p, depth + 1) for p in d.parts)
        if isinstance(d, il.Build) and d.kind == "select":          # c ? 1 : 2
            return all(self.constant_text(p, depth + 1) for p in d.parts)
        return isinstance(d, (il.Compare, il.UnaryOp))               # a boolean is not text from anyone

    # -- quoting context ---------------------------------------------------------------------

    def markup_built(self, op, depth: int = 0) -> bool:
        """``"<user>" + name + "</user>"``: an unescaped untrusted piece after literal markup.
        Looks through the wrappers a parser is given (new StringReader(s), new InputSource(r), s.getBytes())."""
        if depth > 4 or not isinstance(op, il.Var):
            return False
        d = self.fn.defs.get(op.name) if op.is_temp else None
        if isinstance(d, il.Call) and len(d.args) == 1 and (d.new or d.method in ("getBytes", "toString")):
            if self.markup_built(d.args[0], depth + 1):
                return True
        if isinstance(d, il.Call) and d.method == "getBytes" and d.receiver is not None:
            if self.markup_built(d.receiver, depth + 1):
                return True
        parts = self.pieces(op, 0)
        if not parts:
            return False
        text = ""
        for p in parts:
            if isinstance(p, str):
                text += p
            elif p is not None:
                if "<" in text and not {"xmli", "xss"} & set(p.sanitized):
                    return True
                text += "x"
        return False

    def quoted_safe(self, op) -> bool:
        """True when every untrusted piece of ``op`` sits inside quotes its value cannot close:
        ``"... WHERE n='" + escaped + "'"`` with ``escaped`` from an escaper of ``'``."""
        if not any(isinstance(c, str) and c.startswith("q:") for c in (self.val(op) or Taint("", ())).sanitized):
            return False
        parts = self.pieces(op, 0)
        if parts is None:
            return False
        state, holes = None, 0
        for p in parts:
            if isinstance(p, str):
                prev = ""
                for ch in p:
                    if state is None and ch in "'\"":
                        state = ch
                    elif state == ch and prev != "\\":
                        state = None
                    prev = ch if not (prev == "\\" and ch == "\\") else ""
                continue
            if p is None:
                continue
            holes += 1
            if state is None or f"q:{state}" not in p.sanitized:
                return False
        return holes > 0

    def pieces(self, op, depth):
        """``op`` as literal text and untrusted pieces (Taint), or None when unknown."""
        if depth > 16:
            return None
        v = self.cval(op)
        if v is not _NO and v is not None and not isinstance(v, (list, tuple, dict, set)):
            return [str(v) if not isinstance(v, bool) else ("true" if v else "false")]
        if not isinstance(op, il.Var):
            return [""] if isinstance(op, il.Const) else None
        t = self.val(op)
        if t is None:
            return [""]
        d = self.fn.defs.get(op.name) if op.is_temp else None
        if d is None and not op.is_temp:
            defs = self._assigns.get(op.name) if hasattr(self, "_assigns") else None
            if defs is None:
                self._assigns = {}
                for ins in self.fn.instructions():
                    if isinstance(ins, il.Assign):
                        self._assigns.setdefault(ins.dst, []).append(ins)
                defs = self._assigns.get(op.name)
            if defs and len(defs) == 1:
                return self.pieces(defs[0].src, depth + 1)
            return [t]
        if isinstance(d, il.BinOp) and d.op in (".", "+"):
            a, b = self.pieces(d.left, depth + 1), self.pieces(d.right, depth + 1)
            return a + b if a is not None and b is not None else [t]
        if isinstance(d, il.Build) and d.kind == "fstring":
            out = []
            for part in d.parts:
                f = self.pieces(part, depth + 1)
                if f is None:
                    return [t]
                out += f
            return out
        if isinstance(d, il.Call):
            f = self.pieces_call(d, depth)
            if f is not None:
                return f
        return [t]

    def pieces_call(self, d: il.Call, depth):
        return None

    def typed(self, op) -> List[str]:
        """The type of an operand (a value or a class named as a receiver) and its supertypes."""
        if type(op) is not il.Var:
            return self._typed(op)
        found = self._types_of.get(op.name)
        if found is None:
            found = self._types_of[op.name] = self._typed(op)
        return found

    def _typed(self, op) -> List[str]:
        rt = self.p.receiver_type(self.method, op, self.types) or self.p.static_class(self.method, op, self.types)
        return self.p.model.ancestors(rt) if rt else []

    # -- callbacks: functions passed as arguments ----------------------------------------------------

    FUNCTIONAL_METHODS = {"accept", "apply", "run", "call", "test", "get", "handle", "execute", "invoke", "Invoke",
                          "DynamicInvoke", "applyAsInt", "applyAsLong", "applyAsDouble", "__invoke"}

    def param_of(self, op) -> Optional[int]:
        """The position of the method's parameter ``op`` names, if it does."""
        if isinstance(op, il.Var) and not op.is_temp:
            return self.p.param_index(self.method).get(op.name)
        return None

    def note_param_call(self, ins: il.Call, arg_t):
        """``fn(v)``, ``f.accept(v)``, ``$fn($v)`` where ``fn`` is a parameter: what it is called
        with is a summary fact (``JSummary.callbacks``)."""
        free = ins.receiver is None or isinstance(ins.receiver, il.Var) and ins.receiver.name.startswith("::")
        if ins.func is not None:
            k = self.param_of(ins.func)
        elif free and ins.method in ("?", "call_user_func") and ins.args:
            k = self.param_of(ins.args[0])                   # PHP: $fn($v), call_user_func($fn, $v)
            arg_t = arg_t[1:]
        elif ins.receiver is None:
            k = self.p.param_index(self.method).get(ins.name) if ins.name else None
        elif ins.method in self.FUNCTIONAL_METHODS:
            k = self.param_of(ins.receiver)
        else:
            k = None
        if k is None:
            return
        pname = self.method.params[k][0]
        for i, t in enumerate(arg_t):
            if t is not None:
                self.param_calls[(k, i)] = merge(self.param_calls.get((k, i)),
                                                 t.step(self.ts(ins.node, f"'{pname}' called with it")))

    def callback_arg(self, ins: il.Call) -> Optional[Taint]:
        d, i, k = ins.args
        t = self.env.get(f"@cb:{getattr(d, 'name', '')}:{getattr(i, 'value', '')}:{getattr(k, 'value', '')}")
        return t.step(self.ts(ins.node, "callback parameter")) if t is not None else None

    def apply_callbacks(self, ins: il.Call, callee: JavaMethod, s: JSummary, arg_t, fname: str):
        """The callee calls its parameter k with data the caller passed it (or its own untrusted
        data): that data reaches whatever the caller passed as argument k."""
        def pname(n):
            return callee.params[n][0] if n < len(callee.params) else f"arg{n}"
        for (k, i), by_param in s.callbacks.items():
            for j, rel in by_param.items():
                t = arg_t[j] if j < len(arg_t) else None
                if t is None:
                    continue
                entered = t.step(self.ts(ins.node, f"passed as '{pname(j)}' to {fname}()"))
                self.callback_value(ins, k, i, replace(entered, steps=entered.steps + rel.steps,
                                                       sanitized=entered.sanitized | rel.sanitized,
                                                       confidence=min(entered.confidence, rel.confidence)))
        if not self.summary_mode:
            for (k, i), src in s.callback_sources.items():
                self.callback_value(ins, k, i, src)

    def callback_value(self, ins: il.Call, k: int, i: int, t: Taint):
        args = ins.args[1:] if ins.method == "?" else ins.args
        op = args[k] if k < len(args) else None
        if op is None:
            return
        here = self.param_of(op)
        if here is not None:                                 # passed on: a fact of this method too
            self.param_calls[(here, i)] = merge(self.param_calls.get((here, i)), t)
            return
        if isinstance(op, il.Const) and op.value is None:    # a lambda or closure, lowered after the call
            key = f"@cb:{ins.dst}:{i}:{k}"
            self.env[key] = merge(self.env.get(key), t)
            return
        call = self.function_call(ins, op, k, i)
        if call is None:
            return
        self.env["%cbv"] = t
        try:
            self.java_call(call)                             # run(exec, v): exec(v), here
        finally:
            self.env.pop("%cbv", None)
            self.env.pop(call.dst, None)

    def function_call(self, ins: il.Call, op, k: int, i: int) -> Optional[il.Call]:
        """A call of the function value ``op`` with the callback's data as argument ``i``: a
        function name, ``obj.method`` or a PHP callable string. Kept for the project's lifetime,
        with the project functions it resolves to."""
        key = (id(ins), k, i)
        if key in self.p._callback_calls:
            return self.p._callback_calls[key]
        args = tuple(il.Var("%cbv") if n == i else il.Const(None) for n in range(i + 1))
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        dst = f"%cb{len(self.p._callback_calls)}"
        call = None
        if isinstance(op, il.Var) and not op.is_temp:
            call = il.Call(dst, op.name, args, method=op.name.split("@")[0])
        elif isinstance(d, il.LoadAttr):
            call = il.Call(dst, d.path or d.attr, args, receiver=d.obj, method=d.attr)
        elif isinstance(op, il.Const) and isinstance(op.value, str) and re.fullmatch(r"[A-Za-z_][\w\\:]*", op.value):
            call = il.Call(dst, op.value, args, method=op.value.rsplit(":", 1)[-1])
        if call is not None:
            call.node = ins.node
            found = self.p.callees(self.method, call, self.types)
            if found:
                self.p._calls[id(call)] = found
        self.p._callback_calls[key] = call
        return call

    def apply_summaries(self, ins: il.Call, callees: List[JavaMethod], receiver_t, arg_t) -> Optional[Taint]:
        result = None
        for callee in callees:
            s = self.p.summaries.get(id(callee))
            if s is None:
                continue
            fname = callee.cls.name if callee.is_ctor else callee.name
            if s.callbacks or s.callback_sources:
                self.apply_callbacks(ins, callee, s, arg_t, fname)
            for key, (ret, hits) in s.static_reads.items():   # the static fields the callee reads
                t = self.static_value(key)
                if t is None:
                    continue
                entered = t.step(self.ts(ins.node, f"static field {key[0].rsplit('.', 1)[-1]}.{key[1]} "
                                                   f"as {fname}() reads it"))
                for hit in hits:
                    if hit.category not in t.sanitized:
                        self.report(replace(entered, steps=entered.steps + hit.steps,
                                            confidence=min(t.confidence, hit.confidence)), hit)
                    else:
                        self.sink_stopped(t, hit.category, hit.sink, hit=hit)
                if ret is not None:
                    result = merge(result, entered.sanitize(ret, (f"{fname}()", self.m.path, ins.line)).step(
                        self.ts(ins.node, f"returned from {fname}()")))
            for i, t in enumerate(arg_t):
                if t is None:
                    continue
                idx = min(i, len(callee.params) - 1) if callee.params else i
                pname = callee.params[idx][0] if callee.params else f"arg{i}"
                entered = t.step(self.ts(ins.node, f"passed as '{pname}' to {fname}()"))
                by = (f"{fname}()", self.m.path, ins.line)
                for hit in s.sinks.get(idx, []):
                    if hit.category not in t.sanitized:
                        self.report(replace(entered, steps=entered.steps + hit.steps,
                                            confidence=min(t.confidence, hit.confidence)), hit)
                    else:
                        self.sink_stopped(t, hit.category, hit.sink, hit=hit)
                for key in s.static_stores.get(idx, ()):    # Cfg.set(x) stores x in a static field
                    self.static_put(key, entered, ins.node)
                if idx in s.returns:
                    result = merge(result, entered.sanitize(s.returns[idx], by).step(
                        self.ts(ins.node, f"returned from {fname}()")))
                if callee.is_ctor:                           # new Wrapper(request, x): the object carries x
                    result = merge(result, t.weaken().step(self.ts(ins.node, f"through new {fname}()")))
            if callee.is_ctor and s.source_object is not None and not self.summary_mode:
                result = merge(result, s.source_object.step(self.ts(ins.node, f"stored in new {fname}()")))
            if receiver_t is not None and not callee.is_ctor:
                entered = receiver_t.step(self.ts(ins.node, f"object passed to {fname}()"))
                for hit in s.sinks.get(THIS, []):
                    if hit.category not in receiver_t.sanitized:
                        self.report(replace(entered, steps=entered.steps + hit.steps,
                                            confidence=min(receiver_t.confidence, hit.confidence)), hit)
                    else:
                        self.sink_stopped(receiver_t, hit.category, hit.sink, hit=hit)
                if THIS in s.returns:
                    result = merge(result, entered.sanitize(s.returns[THIS], (f"{fname}()", self.m.path, ins.line)).step(
                        self.ts(ins.node, f"returned from {fname}()")))
            if s.source_return is not None and not self.summary_mode:
                result = merge(result, s.source_return.step(self.ts(ins.node, f"returned from {fname}()")))
        if receiver_t is not None and not callees[0].is_ctor and all(id(c) in self.p.summaries for c in callees) \
                and not any(self.p.summaries[id(c)].returns or self.p.summaries[id(c)].source_return for c in callees):
            return result                                    # a getter on a tainted object that returns none of it
        return result
