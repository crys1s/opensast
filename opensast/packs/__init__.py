"""Model packs: what the Python taint engine treats as a source, sink, sanitiser or propagator.

Each pack is a TOML file. The packs shipped with OpenSAST live in ``opensast/packs/python``,
one per library or framework (``stdlib.toml``, ``flask.toml``, ``django.toml``, ...), and
``opensast scan --models DIR`` adds a folder of your own. A pack can teach the engine about
a new framework, or about a project's own helpers (``myapp.utils.escape_html`` is an XSS
sanitiser), without touching engine code.

The format is documented in ``docs/MODELS.md``; ``load()`` validates every entry and names
the file and entry of any mistake, because a typo in a model silently weakens a scan.
"""
from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from .toml_lite import TOMLError, load_file

LANGUAGES = ("python", "java", "csharp", "php", "javascript", "go", "c")
PACK_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "python")

# Extra checks a sink can ask for, implemented in the engine (python_analyzer.check_sink).
CONDITIONS = {
    "subprocess": "only the program name matters unless shell=True",
    "yaml_unsafe": "only when no safe Loader is given",
    "receiver": "the object the method is called on is the dangerous value",
    "logger": "only calls on logger-like objects",
    "memcache": "only calls on memcache-like objects",
    "socket": "only calls on socket-like objects",
    "mongo": "only calls on MongoDB collections, with a query that is not a plain equality match",
    "numeric": "only an attacker-chosen number is dangerous (sizes, counts, delays)",
    "markup": "only text built from literal markup and an unescaped untrusted piece",
}


class ModelError(ValueError):
    """A pack that cannot be loaded; the message names the file and the entry."""


@dataclass(frozen=True)
class SinkSpec:
    name: str                 # dotted name, or "method:<attr>"
    category: str             # key into rules.TAINT_RULE_FOR
    args: Tuple[int, ...] = (0,)
    kwargs: Tuple[str, ...] = ()
    condition: Optional[str] = None   # an extra check implemented by the engine (CONDITIONS)
    label: str = ""
    receiver: Optional[str] = None    # regex the receiver's dotted name must match
    requires_import: Tuple[str, ...] = ()   # the module must import one of these
    pack: str = ""

    def describe(self) -> str:
        return self.label or self.name.replace("method:", ".") + "()"


@dataclass(frozen=True)
class StoreSink:
    """``target[key] = value`` where target's dotted name ends with ``target``."""
    target: str
    category: str
    key: bool = True          # a tainted key is dangerous
    value: bool = True        # a tainted value is dangerous
    label: str = ""
    requires_import: Tuple[str, ...] = ()
    pack: str = ""

    def describe(self) -> str:
        return self.label or f"{self.target}[...]"


@dataclass
class Model:
    """Everything the packs say, merged. The engines read only this."""
    REQUEST_ATTRS: set = field(default_factory=set)
    REQUEST_OBJECT_NAMES: set = field(default_factory=set)
    AIOHTTP_REQUEST_CALLS: set = field(default_factory=set)
    HTTP_SERVER_HANDLER_ATTRS: tuple = ()
    SOURCE_CALLS: Dict[str, str] = field(default_factory=dict)
    MODEL_CALLS: Dict[str, str] = field(default_factory=dict)    # LLM calls: their output is untrusted
    SOURCE_ATTRS: Dict[str, str] = field(default_factory=dict)
    ROUTE_DECORATOR_SUFFIXES: tuple = ()
    SINKS: List[SinkSpec] = field(default_factory=list)
    STORE_SINKS: List[StoreSink] = field(default_factory=list)
    SANITIZE_ALL: set = field(default_factory=set)
    NUMERIC_RESULT: set = field(default_factory=set)
    SANITIZERS: Dict[str, set] = field(default_factory=dict)
    KNOWN_PROPAGATORS: set = field(default_factory=set)
    KNOWN_PROPAGATOR_METHODS: set = field(default_factory=set)
    WEB_MODULES: set = field(default_factory=set)        # importing one marks a module as web code
    HTML_ROUTE_MODULES: set = field(default_factory=set)  # frameworks whose views return HTML strings
    RESPONSE_CALLS: set = field(default_factory=set)      # calls that return a response object, not a string
    packs: List[str] = field(default_factory=list)       # "name (file)" of every loaded pack


# -- validation -------------------------------------------------------------------------------

_TOP = {"pack", "request", "routes", "source", "sink", "store_sink", "sanitizer", "propagators"}
_FIELDS = {
    "pack": {"name", "language", "description", "web_modules", "url"},
    "request": {"objects", "attrs", "calls", "handler_attrs"},
    "routes": {"decorators", "returns_html", "response_calls"},
    "source": {"call", "attr", "label", "threat"},
    "sink": {"name", "names", "method", "methods", "category", "args", "kwargs", "condition", "label",
             "receiver", "requires_import"},
    "store_sink": {"target", "category", "key", "value", "label", "requires_import"},
    "sanitizer": {"name", "names", "safe_for", "numeric"},
    "propagators": {"calls", "methods"},
}


class _Checker:
    def __init__(self, path: str, categories: Iterable[str]):
        self.path = path
        self.categories = set(categories)

    def fail(self, where: str, msg: str):
        raise ModelError(f"{self.path}: {where}: {msg}")

    def keys(self, where: str, section: str, entry: dict):
        if not isinstance(entry, dict):
            self.fail(where, "expected a table")
        unknown = set(entry) - _FIELDS[section]
        if unknown:
            self.fail(where, f"unknown key(s) {', '.join(sorted(unknown))}; allowed: {', '.join(sorted(_FIELDS[section]))}")

    def strings(self, where: str, value, name: str) -> List[str]:
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            self.fail(where, f"'{name}' must be a string or a list of non-empty strings")
        return value

    def ints(self, where: str, value, name: str) -> Tuple[int, ...]:
        if not isinstance(value, list) or not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in value):
            self.fail(where, f"'{name}' must be a list of argument positions (0, 1, ...)")
        return tuple(value)

    def category(self, where: str, value) -> str:
        if value not in self.categories:
            self.fail(where, f"unknown category {value!r}; known: {', '.join(sorted(self.categories))}")
        return value

    def regex(self, where: str, value) -> str:
        try:
            re.compile(value)
        except (re.error, TypeError) as exc:
            self.fail(where, f"'receiver' is not a valid regular expression: {exc}")
        return value


def _read(path: str) -> dict:
    try:
        data, _ = load_file(path)
    except (OSError, UnicodeDecodeError) as exc:
        raise ModelError(f"{path}: cannot read: {exc}") from None
    except TOMLError as exc:
        raise ModelError(f"{path}: not valid TOML: {exc}") from None
    return data


def add_pack(model: Model, path: str, categories: Iterable[str]) -> None:
    """Validate one pack file and merge it into ``model``."""
    ck = _Checker(path, categories)
    data = _read(path)
    unknown = set(data) - _TOP
    if unknown:
        ck.fail("top level", f"unknown section(s) {', '.join(sorted(unknown))}; allowed: {', '.join(sorted(_TOP))}")
    pack = data.get("pack")
    if not isinstance(pack, dict) or not isinstance(pack.get("name"), str):
        ck.fail("[pack]", "every pack needs a [pack] table with a name")
    ck.keys("[pack]", "pack", pack)
    name = pack["name"]
    if pack.get("language", "python") not in LANGUAGES:
        ck.fail("[pack]", "language must be one of " + ", ".join(f'"{x}"' for x in LANGUAGES))
    model.WEB_MODULES |= set(ck.strings("[pack]", pack.get("web_modules", []), "web_modules"))

    req = data.get("request", {})
    ck.keys("[request]", "request", req)
    model.REQUEST_OBJECT_NAMES |= set(ck.strings("[request]", req.get("objects", []), "objects"))
    model.REQUEST_ATTRS |= set(ck.strings("[request]", req.get("attrs", []), "attrs"))
    model.AIOHTTP_REQUEST_CALLS |= set(ck.strings("[request]", req.get("calls", []), "calls"))
    model.HTTP_SERVER_HANDLER_ATTRS += tuple(a for a in ck.strings("[request]", req.get("handler_attrs", []), "handler_attrs")
                                             if a not in model.HTTP_SERVER_HANDLER_ATTRS)

    routes = data.get("routes", {})
    ck.keys("[routes]", "routes", routes)
    model.ROUTE_DECORATOR_SUFFIXES += tuple(d for d in ck.strings("[routes]", routes.get("decorators", []), "decorators")
                                            if d not in model.ROUTE_DECORATOR_SUFFIXES)
    model.RESPONSE_CALLS |= set(ck.strings("[routes]", routes.get("response_calls", []), "response_calls"))
    if routes.get("returns_html"):
        mods = pack.get("web_modules") or ck.fail("[routes]", "returns_html needs web_modules in [pack]")
        model.HTML_ROUTE_MODULES |= set(mods)

    for i, src in enumerate(data.get("source", []), 1):
        where = f"[[source]] #{i}"
        ck.keys(where, "source", src)
        if ("call" in src) == ("attr" in src):
            ck.fail(where, "give exactly one of 'call' or 'attr'")
        threat = src.get("threat", "local")
        if threat not in ("local", "model"):
            ck.fail(where, "threat must be \"local\" or \"model\" (web input is modelled in [request])")
        if threat == "model" and "call" not in src:
            ck.fail(where, "a threat = \"model\" source must be a 'call'")
        label = src.get("label") or ck.fail(where, "'label' is required: it is shown in every finding")
        target = model.MODEL_CALLS if threat == "model" else (model.SOURCE_CALLS if "call" in src else model.SOURCE_ATTRS)
        target[src.get("call") or src.get("attr")] = label

    for i, s in enumerate(data.get("sink", []), 1):
        where = f"[[sink]] #{i}"
        ck.keys(where, "sink", s)
        names = [*ck.strings(where, s.get("names", []), "names"), *ck.strings(where, s.get("name", []), "name")]
        names += [f"method:{m}" for m in ck.strings(where, s.get("methods", []), "methods") +
                  ck.strings(where, s.get("method", []), "method")]
        if not names:
            ck.fail(where, "give 'name'/'names' (dotted calls) or 'method'/'methods'")
        cat = ck.category(where, s.get("category"))
        cond = s.get("condition")
        if cond is not None and cond not in CONDITIONS:
            ck.fail(where, f"unknown condition {cond!r}; known: {', '.join(sorted(CONDITIONS))}")
        args = ck.ints(where, s["args"], "args") if "args" in s else (0,)
        kwargs = tuple(ck.strings(where, s.get("kwargs", []), "kwargs"))
        recv = ck.regex(where, s["receiver"]) if "receiver" in s else None
        needs = tuple(ck.strings(where, s.get("requires_import", []), "requires_import"))
        label = s.get("label", "")
        for n in names:
            model.SINKS.append(SinkSpec(n, cat, args, kwargs, cond, label, recv, needs, name))

    for i, s in enumerate(data.get("store_sink", []), 1):
        where = f"[[store_sink]] #{i}"
        ck.keys(where, "store_sink", s)
        target = s.get("target") or ck.fail(where, "'target' is required (e.g. \"session\")")
        model.STORE_SINKS.append(StoreSink(target, ck.category(where, s.get("category")), bool(s.get("key", True)),
                                           bool(s.get("value", True)), s.get("label", ""),
                                           tuple(ck.strings(where, s.get("requires_import", []), "requires_import")), name))

    for i, s in enumerate(data.get("sanitizer", []), 1):
        where = f"[[sanitizer]] #{i}"
        ck.keys(where, "sanitizer", s)
        names = [*ck.strings(where, s.get("names", []), "names"), *ck.strings(where, s.get("name", []), "name")]
        if not names:
            ck.fail(where, "give 'name' or 'names'")
        safe = s.get("safe_for")
        if safe == "all":
            model.SANITIZE_ALL |= set(names)
            if s.get("numeric"):
                model.NUMERIC_RESULT |= set(names)    # still an attacker-chosen number
        else:
            cats = {ck.category(where, c) for c in ck.strings(where, safe or [], "safe_for")}
            if not cats:
                ck.fail(where, "'safe_for' must be \"all\" or a list of categories")
            if s.get("numeric"):
                ck.fail(where, "'numeric' only applies to safe_for = \"all\"")
            for n in names:
                model.SANITIZERS.setdefault(n, set()).update(cats)

    prop = data.get("propagators", {})
    ck.keys("[propagators]", "propagators", prop)
    model.KNOWN_PROPAGATORS |= set(ck.strings("[propagators]", prop.get("calls", []), "calls"))
    model.KNOWN_PROPAGATOR_METHODS |= set(ck.strings("[propagators]", prop.get("methods", []), "methods"))
    model.packs.append(f"{name} ({os.path.basename(path)})")


def pack_files(dirs: Sequence[str]) -> List[str]:
    out = []
    for d in dirs:
        if os.path.isfile(d):
            out.append(d)
        elif os.path.isdir(d):
            out.extend(sorted(glob.glob(os.path.join(d, "*.toml"))))
        else:
            raise ModelError(f"{d}: no such model file or directory")
    return out


def load(extra: Sequence[str] = (), builtin: bool = True) -> Model:
    """The built-in packs (in file-name order) plus any extra files or folders."""
    from .. import rules
    model = Model()
    files = (pack_files([PACK_DIR]) if builtin else []) + pack_files(extra)
    for path in files:
        data = _read(path)
        pack = data.get("pack")
        if isinstance(pack, dict) and pack.get("language", "python") != "python":
            continue                               # Java and C# packs: packs.java_model; PHP: packs.php_model
        add_pack(model, path, rules.TAINT_RULE_FOR)
    return model


_DEFAULT: Optional[Model] = None


def default() -> Model:
    """The built-in packs, loaded once."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = load()
    return _DEFAULT
