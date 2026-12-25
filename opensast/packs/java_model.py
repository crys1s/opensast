"""Java model packs: sources, sinks, sanitisers and propagators keyed by type and method.

Java code declares its types, so a Java pack names the type a method belongs to
(``java.sql.Statement`` ``executeQuery``) instead of guessing from a variable name. The
engine works out the type of each receiver from declarations, ``new``, casts, the return
types of project methods and the ``[[returns]]`` entries of the packs, and a model on a
type also applies to its subtypes (``[subtypes]``).

The built-in packs are in ``opensast/packs/java``; ``--models`` adds more (a folder can hold
Python and Java packs together: ``language`` decides). See docs/MODELS.md.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, ClassVar

from . import ModelError, _read, pack_files

PACK_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "java")
PACK_DIRS = {lang: os.path.join(os.path.dirname(os.path.abspath(__file__)), lang) for lang in ("java", "csharp", "go", "c", "ruby")}
ALL = "all"


@dataclass(frozen=True)
class JSink:
    types: Tuple[str, ...]
    methods: Tuple[str, ...]
    category: str
    args: object = (0,)                    # tuple of positions, or "all"
    label: str = ""
    pack: str = ""

    def describe(self, type_: str, method: str) -> str:
        simple = type_.rsplit(".", 1)[-1].replace("$", ".")
        return (self.label or f"{simple}.{method}()").format(type=simple, method=method)

    def positions(self, n: int) -> List[int]:
        return list(range(n)) if self.args == ALL else [i for i in self.args if i < n]


@dataclass(frozen=True)
class NameSink:
    """Assigning a value to a variable or field whose name matches ``pattern`` is a sink."""
    pattern: "re.Pattern"
    exclude: Optional["re.Pattern"]
    category: str
    label: str
    pack: str = ""

    def matches(self, name: str) -> bool:
        return bool(self.pattern.search(name)) and not (self.exclude and self.exclude.search(name))


@dataclass(frozen=True)
class ValueCheck:
    """A call whose argument, when its value is known, is checked against ``pattern``:
    ``MessageDigest.getInstance(alg)`` with ``alg`` "MD5", read from a constant, a branch,
    a collection or a .properties file."""
    arg: int
    pattern: "re.Pattern"
    rule: str
    message: str
    confidence: str = "high"
    pack: str = ""
    constant: bool = False                 # any known, non-empty value matches (a hard-coded password)

    def matches(self, v) -> bool:
        if self.constant:
            return isinstance(v, (str, bytes, tuple)) and len(v) > 0
        return isinstance(v, str) and bool(self.pattern.search(v))


@dataclass
class JavaModel:
    # Python-only tables the shared v2 solver consults; always empty for Java (ClassVar: not fields)
    STORE_SINKS: ClassVar[tuple] = ()
    HTML_ROUTE_MODULES: ClassVar[frozenset] = frozenset()
    RESPONSE_CALLS: ClassVar[frozenset] = frozenset()
    WEB_MODULES: ClassVar[frozenset] = frozenset()
    REQUEST_OBJECT_NAMES: ClassVar[frozenset] = frozenset()

    sources: Dict[Tuple[str, str], str] = field(default_factory=dict)        # (type, method) -> label
    source_only: Dict[Tuple[str, str], frozenset] = field(default_factory=dict)  # -> the only categories it matters for
    local: Set[Tuple[str, str]] = field(default_factory=set)                 # sources only with --local-sources
    name_sinks: List[NameSink] = field(default_factory=list)
    value_checks: Dict[Tuple[str, str], List[ValueCheck]] = field(default_factory=dict)
    param_sources: Dict[str, str] = field(default_factory=dict)              # annotation -> label
    sinks: Dict[Tuple[str, str], List[JSink]] = field(default_factory=dict)  # (type, method) -> sinks
    sanitizers: Dict[Tuple[str, str], Set[str]] = field(default_factory=dict)  # -> categories, or {"*"}
    numeric: Set[Tuple[str, str]] = field(default_factory=set)
    propagators: Set[Tuple[str, str]] = field(default_factory=set)
    returns: Dict[Tuple[str, str], str] = field(default_factory=dict)
    supertypes: Dict[str, Set[str]] = field(default_factory=dict)            # type -> direct supertypes
    known_types: Set[str] = field(default_factory=set)
    packs: List[str] = field(default_factory=list)

    @property
    def scoped_labels(self) -> Set[str]:
        """Labels of sources that only matter for some categories (``only_for``)."""
        return {self.sources[k] for k in self.source_only if k in self.sources}

    def ancestors(self, t: str) -> List[str]:
        """``t`` and every supertype the packs (or the project) declare, nearest first."""
        out, todo = [], [t]
        while todo:
            x = todo.pop(0)
            if x in out:
                continue
            out.append(x)
            todo.extend(sorted(self.supertypes.get(x, ())))
        return out


_TOP = {"pack", "source", "param_source", "sink", "name_sink", "value_check", "sanitizer", "propagator", "returns",
        "subtypes"}
_FIELDS = {
    "pack": {"name", "language", "description", "url"},
    "source": {"types", "methods", "label", "only_for", "local"},
    "name_sink": {"pattern", "exclude", "category", "label"},
    "value_check": {"types", "methods", "arg", "pattern", "constant", "rule", "message", "confidence"},
    "param_source": {"annotations", "label"},
    "sink": {"types", "methods", "args", "category", "label"},
    "sanitizer": {"types", "methods", "safe_for", "numeric", "escapes"},
    "propagator": {"types", "methods"},
    "returns": {"types", "method", "methods", "returns"},
}


def _regex(fail, where, value, name) -> "re.Pattern":
    if not isinstance(value, str) or not value:
        fail(where, f"'{name}' must be a regular expression")
    try:
        return re.compile(value)
    except re.error as exc:
        fail(where, f"'{name}' is not a valid regular expression: {exc}")


def _strings(fail, where, value, name) -> List[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        fail(where, f"'{name}' must be a string or a non-empty list of strings")
    return value


def add_pack(model: JavaModel, path: str, data: dict, categories: Iterable[str]) -> None:
    cats = set(categories)

    def fail(where, msg):
        raise ModelError(f"{path}: {where}: {msg}")

    unknown = set(data) - _TOP
    if unknown:
        fail("top level", f"unknown section(s) {', '.join(sorted(unknown))}; allowed for Java packs: "
                          f"{', '.join(sorted(_TOP))}")
    pack = data["pack"]
    name = pack["name"]

    def entries(section):
        for i, e in enumerate(data.get(section, []), 1):
            where = f"[[{section}]] #{i}"
            if not isinstance(e, dict):
                fail(where, "expected a table")
            bad = set(e) - _FIELDS[section]
            if bad:
                fail(where, f"unknown key(s) {', '.join(sorted(bad))}; allowed: {', '.join(sorted(_FIELDS[section]))}")
            yield where, e

    def pairs(where, e, mkey="methods"):
        types = _strings(fail, where, e.get("types"), "types")
        methods = _strings(fail, where, e.get(mkey) or e.get("method"), mkey)
        model.known_types.update(types)
        return [(t, m) for t in types for m in methods]

    for where, e in entries("source"):
        label = e.get("label") or fail(where, "'label' is required: it is shown in every finding")
        only = e.get("only_for")
        if only is not None:
            only = set(_strings(fail, where, only, "only_for"))
            if only - cats:
                fail(where, f"unknown category {sorted(only - cats)[0]!r}")
        if not isinstance(e.get("local", False), bool):
            fail(where, "'local' must be true or false")
        for t, m in pairs(where, e):
            model.sources[(t, m)] = label.replace("{method}", m)
            if only:
                model.source_only[(t, m)] = frozenset(only)
            if e.get("local"):
                model.local.add((t, m))
    for where, e in entries("name_sink"):
        cat = e.get("category")
        if cat not in cats:
            fail(where, f"unknown category {cat!r}")
        model.name_sinks.append(NameSink(_regex(fail, where, e.get("pattern"), "pattern"),
                                         _regex(fail, where, e["exclude"], "exclude") if "exclude" in e else None,
                                         cat, e.get("label") or "a variable named like a secret", name))
    for where, e in entries("value_check"):
        from .. import rules as _rules
        rule = e.get("rule")
        try:
            _rules.get(rule)
        except KeyError:
            fail(where, f"unknown rule {rule!r} (see `opensast rules`)")
        arg = e.get("arg", 0)
        if not isinstance(arg, int) or isinstance(arg, bool) or arg < 0:
            fail(where, "'arg' must be an argument position (0, 1, ...)")
        conf = e.get("confidence", "high")
        if conf not in ("high", "medium", "low"):
            fail(where, "'confidence' must be high, medium or low")
        constant = e.get("constant", False)
        if not isinstance(constant, bool) or constant == ("pattern" in e):
            fail(where, "give a 'pattern', or constant = true (any known value matches)")
        check = ValueCheck(arg, re.compile("") if constant else _regex(fail, where, e.get("pattern"), "pattern"), rule,
                           e.get("message") or fail(where, "'message' is required"), conf, name, constant)
        for p in pairs(where, e):
            model.value_checks.setdefault(p, []).append(check)
    for where, e in entries("param_source"):
        label = e.get("label") or fail(where, "'label' is required")
        for a in _strings(fail, where, e.get("annotations"), "annotations"):
            model.param_sources[a] = label.replace("{annotation}", a)
    for where, e in entries("sink"):
        cat = e.get("category")
        if cat not in cats:
            fail(where, f"unknown category {cat!r}; known: {', '.join(sorted(cats))}")
        args = e.get("args", [0])
        if args != ALL and not (isinstance(args, list) and all(isinstance(a, int) and not isinstance(a, bool) and a >= 0
                                                               for a in args)):
            fail(where, "'args' must be \"all\" or a list of argument positions (0, 1, ...)")
        types = tuple(_strings(fail, where, e.get("types"), "types"))
        methods = tuple(_strings(fail, where, e.get("methods"), "methods"))
        model.known_types.update(types)
        sink = JSink(types, methods, cat, ALL if args == ALL else tuple(args), e.get("label", ""), name)
        for t in types:
            for m in methods:
                model.sinks.setdefault((t, m), []).append(sink)
    for where, e in entries("sanitizer"):
        safe = e.get("safe_for")
        escapes = e.get("escapes", [])
        if not isinstance(escapes, list) or not all(isinstance(q, str) and len(q) == 1 for q in escapes):
            fail(where, "'escapes' must be a list of single characters (the quotes it neutralises)")
        if safe == ALL:
            safe_set = {"*"}
        elif safe is None and escapes:
            safe_set = set()
        else:
            safe_set = set(_strings(fail, where, safe, "safe_for"))
            bad = safe_set - cats
            if bad:
                fail(where, f"unknown category {sorted(bad)[0]!r}")
            if e.get("numeric"):
                fail(where, "'numeric' only applies to safe_for = \"all\"")
        for p in pairs(where, e):
            # "q:'" marks a value whose single quotes are escaped: safe inside '...' only
            model.sanitizers.setdefault(p, set()).update(safe_set | {f"q:{q}" for q in escapes})
            if e.get("numeric"):
                model.numeric.add(p)
    for where, e in entries("propagator"):
        model.propagators.update(pairs(where, e))
    for where, e in entries("returns"):
        ret = e.get("returns")
        if not isinstance(ret, str) or not ret:
            fail(where, "'returns' must be a type name")
        for p in pairs(where, e, "methods" if "methods" in e else "method"):
            model.returns[p] = ret
        model.known_types.add(ret.rstrip("[]"))
    subs = data.get("subtypes", {})
    if not isinstance(subs, dict):
        fail("[subtypes]", "expected a table of \"type\" = [\"supertype\", ...]")
    for t, supers in subs.items():
        model.supertypes.setdefault(t, set()).update(_strings(fail, f"[subtypes] {t}", supers, t))
        model.known_types.add(t)
        model.known_types.update(model.supertypes[t])
    model.packs.append(f"{name} ({os.path.basename(path)})")


CODEQL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "codeql")


def builtin_files(language: str, codeql: bool = True, codeql_sources: bool = False) -> List[str]:
    """The built-in packs of a language, plus the packs generated from GitHub CodeQL's models
    (``packs/codeql/<language>``; MIT, THIRD_PARTY.md) unless ``codeql`` is off. CodeQL sources
    (``*-sources.toml``) are left out unless ``codeql_sources``: a source affects every sink."""
    files = pack_files([PACK_DIRS[language]]) if language in PACK_DIRS else []
    d = os.path.join(CODEQL_DIR, language)
    if codeql and os.path.isdir(d):
        files += [f for f in pack_files([d]) if codeql_sources or not f.endswith("-sources.toml")]
    return files


def load(extra: Sequence[str] = (), builtin: bool = True, language: str = "java", codeql: bool = True,
         codeql_sources: bool = False) -> JavaModel:
    """The built-in packs of ``language`` ("java" or "csharp") plus that language's packs
    among ``extra`` (packs of other languages are skipped)."""
    from .. import rules
    model = JavaModel()
    files = (builtin_files(language, codeql, codeql_sources) if builtin else []) + pack_files(extra)
    for path in files:
        data = _read(path)
        pack = data.get("pack")
        if not isinstance(pack, dict) or not isinstance(pack.get("name"), str):
            raise ModelError(f"{path}: [pack]: every pack needs a [pack] table with a name")
        if pack.get("language", "python") != language:
            continue
        add_pack(model, path, data, rules.TAINT_RULE_FOR)
    return model


_DEFAULT: Dict[str, JavaModel] = {}


def default(language: str = "java") -> JavaModel:
    if language not in _DEFAULT:
        _DEFAULT[language] = load(language=language)
    return _DEFAULT[language]
