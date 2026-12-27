"""Python analyzer: AST pattern rules plus inter-procedural taint tracking.

How it works
------------
1. Every Python file is parsed into an AST with the standard ``ast`` module.
2. Import aliases are resolved so calls can be matched by their real dotted name.
3. **Function summaries** are computed for every function in the project: for each
   parameter we record whether it flows to the return value and which sinks it reaches.
   Summaries are iterated a few times so calls between helpers are followed.
4. Each function (and the module body) is then walked statement by statement, keeping an
   environment ``variable -> Taint``. Branches are analysed separately and merged, loops are
   walked twice to approximate a fixpoint. When tainted data reaches a sink a finding is
   emitted with the full source-to-sink trace.
5. Independently of taint, a plain AST walk applies pattern rules (weak crypto, pickle,
   shell=True, verify=False, hard-coded passwords, ...).
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Optional, Tuple, Set

from .. import progress, rules
from ..models import Confidence, Finding, Severity, TraceStep
from . import python_rules as spec
from ..models import source_lines
from ..secrets.scanner import names_something_else, not_a_literal

MAX_TRACE = 14
MAX_CLEARED = 4                 # sanitisers remembered per value
MAX_STOPPED = 5000              # stopped flows recorded per project
MAX_STOPPED_PER_FILE = 20       # ... per file and sink kind
SUMMARY_ROUNDS = 3
# v2 (default): lowers each function to the IL and solves taint over its control-flow graph,
# with a call graph and constant propagation (opensast/ir, python_taint_v2.py,
# python_callgraph.py). v1: the 0.4 tree walker, kept for one release as a fallback.
PYTHON_ENGINES = ("v2", "v1")
DEFAULT_PYTHON_ENGINE = PYTHON_ENGINES[0]


# ----------------------------------------------------------------------------------------------
# Taint values
# ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Taint:
    origin: str                        # human description, or "param:<i>" in summary mode
    steps: Tuple[TraceStep, ...]
    sanitized: frozenset = frozenset()  # sink categories this value is already safe for
    confidence: Confidence = Confidence.HIGH
    # other ways in: (file, sanitised-for) of data merged into this value that entered in a
    # file other than the trace's own source (an include() of one of several files); empty in
    # the common case. A sink reports the files whose data is not safe for it.
    also: frozenset = frozenset()
    # (categories, sanitiser, file, line) of the sanitisers applied, newest last; for engine facts
    # only, so it takes no part in equality (the fixpoints compare taints)
    cleared: tuple = field(default=(), compare=False)

    def step(self, ts: TraceStep) -> "Taint":
        last = self.steps[-1] if self.steps else None
        if last and (last.file, last.line) == (ts.file, ts.line) and \
                (last.message == ts.message or ts.message.startswith(("through", "assigned"))):
            return self  # keep one step per line unless it says something new (a call hop)
        steps = self.steps + (ts,)
        if len(steps) > MAX_TRACE:
            steps = steps[:3] + steps[-(MAX_TRACE - 3):]
        return replace(self, steps=steps)

    def sanitize(self, cats: Iterable[str], by: Optional[Tuple[str, str, int]] = None) -> "Taint":
        """``by``: (sanitiser, file, line), kept in ``cleared`` for the flows it stops."""
        cats = frozenset(cats)
        extra = {"cleared": (self.cleared + ((cats,) + tuple(by),))[-MAX_CLEARED:]} if by and cats else {}
        if self.also:
            return replace(self, sanitized=self.sanitized | cats,
                           also=frozenset((f, s | cats) for f, s in self.also), **extra)
        return replace(self, sanitized=self.sanitized | cats, **extra)

    def cleared_by(self, category: str) -> Optional[Tuple[str, str, int]]:
        """The last recorded sanitiser that made this value safe for ``category``."""
        for cats, name, file, line in reversed(self.cleared):
            if category in cats:
                return name, file, line
        return None

    def other_sources(self, category: str) -> Set[str]:
        """Files besides the trace's source whose data reaches a ``category`` sink unsanitised."""
        main = self.steps[0].file if self.steps else None
        return {f for f, s in self.also if category not in s and f != main}

    def weaken(self) -> "Taint":
        if self.confidence == Confidence.HIGH:
            return replace(self, confidence=Confidence.MEDIUM)
        return self


def merge(*taints: Optional[Taint]) -> Optional[Taint]:
    """Join of two abstract values: tainted if either is, safe only where both are safe."""
    live = [t for t in taints if t is not None]
    if not live:
        return None
    best = min(live, key=lambda t: (len(t.sanitized), -int(t.confidence)))
    common = frozenset.intersection(*[t.sanitized for t in live])
    out = replace(best, sanitized=common) if common != best.sanitized else best
    if len(live) > 1:
        ways = set()
        for t in live:
            ways |= t.also
            if t.steps:
                ways.add((t.steps[0].file, t.sanitized))
        main = out.steps[0].file if out.steps else None
        ways = frozenset(w for w in ways if w[0] != main)
        if ways != out.also:
            out = replace(out, also=ways)
    return out


def record_stopped(project, t: Taint, category: str, sink: str, file: str, line: int):
    """Add a stopped flow to ``project.stopped`` (a dict, so a site analysed twice counts once)."""
    rec = project.stopped
    key = (file, line, category)
    if key in rec or len(rec) >= MAX_STOPPED:
        return
    per = project.__dict__.setdefault("_stopped_per", {})
    if per.get((file, category), 0) >= MAX_STOPPED_PER_FILE:
        return
    per[(file, category)] = per.get((file, category), 0) + 1
    numeric = category not in t.sanitized
    by = t.cleared_by("numeric" if numeric else category)
    first = t.steps[0] if t.steps else None
    rec[key] = {"language": getattr(project, "LANG", "python"), "category": category, "sink": sink,
                "file": file, "line": line, "source": t.origin,
                "source_file": first.file if first else "", "source_line": first.line if first else 0,
                "sanitiser": by[0] if by else "", "sanitiser_file": by[1] if by else "",
                "sanitiser_line": by[2] if by else 0,
                "how": "made a number" if numeric else "sanitised for " + category,
                "trace": [(s.file, s.line) for s in t.steps[-8:]]}


Env = Dict[str, Optional[Taint]]
UNRESOLVED = object()      # summary_call(): the callee is not a known project function


def merge_env(a: Env, b: Env) -> Env:
    out = dict(a)
    for k, v in b.items():
        out[k] = merge(out.get(k), v)
    return out


# ----------------------------------------------------------------------------------------------
# Function summaries
# ----------------------------------------------------------------------------------------------

@dataclass
class SinkHit:
    category: str
    sink: str
    file: str
    line: int
    column: int
    snippet: str
    steps: Tuple[TraceStep, ...]
    confidence: Confidence


# Objects that hand back what was kept under a key
_KEYED = re.compile(r"(?i)(?:store|cache|registry|repo|repository|index|lookup|table|_map|_dict|by_id|sessions|jobs|flows|pending)$")


@dataclass
class Summary:
    """What a function does with its inputs, computed once and applied at every call site.

    An input is a parameter (keyed by its index) or, in engine v2, a field of the object the
    method is called on (keyed by ``"self.<attr>"``).
    """
    returns: Dict[object, frozenset] = field(default_factory=dict)  # input -> sanitized cats
    sinks: Dict[object, List[SinkHit]] = field(default_factory=dict)
    # engine v2 only
    stores: Dict[object, Dict[str, frozenset]] = field(default_factory=dict)  # input -> {attr of self: sanitized}
    source_return: Optional[Taint] = None            # returns untrusted data whatever it is given
    source_stores: Dict[str, Taint] = field(default_factory=dict)   # attr of self <- untrusted data
    # callbacks: (k, i) -> {j: taint} when the function calls its parameter k with parameter j's
    # data as argument i; (k, i) -> taint for untrusted data of its own
    callbacks: Dict[Tuple[int, int], Dict[int, Taint]] = field(default_factory=dict)
    callback_sources: Dict[Tuple[int, int], Taint] = field(default_factory=dict)
    # (parameter, answer) -> sinks it is safe for when the function answers True or False, or returns at all (None)
    proves: Dict[Tuple[int, Optional[bool]], frozenset] = field(default_factory=dict)

    def signature(self):
        return (tuple(sorted((k[0], str(k[1]), tuple(sorted(v))) for k, v in self.proves.items())),
                tuple(sorted(((str(k), tuple(sorted(v))) for k, v in self.returns.items()))),
                tuple(sorted(((str(k), len(v)) for k, v in self.sinks.items()))),
                tuple(sorted(((str(k), tuple(sorted((a, tuple(sorted(c))) for a, c in v.items())))
                              for k, v in self.stores.items()))),
                None if self.source_return is None else (self.source_return.sanitized, self.source_return.confidence),
                tuple(sorted((a, tuple(sorted(t.sanitized)), int(t.confidence)) for a, t in self.source_stores.items())),
                tuple(sorted((k, tuple(sorted((j, tuple(sorted(t.sanitized))) for j, t in d.items())))
                             for k, d in self.callbacks.items())),
                tuple(sorted((k, tuple(sorted(t.sanitized))) for k, t in self.callback_sources.items())))


@dataclass
class FunctionInfo:
    node: ast.AST
    module: "ModuleInfo"
    params: List[str]
    is_method: bool
    is_route: bool
    cls: Optional[str] = None


@dataclass
class ModuleInfo:
    path: str
    tree: ast.Module
    lines: List[str]
    aliases: Dict[str, str]
    name: str = ""
    funcs: Dict[str, FunctionInfo] = field(default_factory=dict)              # top-level defs
    classes: Dict[str, Dict[str, FunctionInfo]] = field(default_factory=dict)  # class -> methods


def module_name(path: str) -> str:
    name = path[:-3] if path.endswith(".py") else path
    name = name.replace("/", ".").replace("\\", ".")
    return name[: -len(".__init__")] if name.endswith(".__init__") else name


# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------

def dotted(node: ast.AST) -> Optional[str]:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = dotted(node.func)
        if inner:
            parts.append(inner + "()")
            return ".".join(reversed(parts))
    return None


def collect_aliases(tree: ast.Module) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def resolve(name: Optional[str], aliases: Dict[str, str]) -> Optional[str]:
    if not name:
        return None
    head, _, rest = name.partition(".")
    if head in aliases:
        return aliases[head] + ("." + rest if rest else "")
    return name


def matches(qualified: str, target: str) -> bool:
    """``flask.request.args`` should match ``flask.request.args`` and ``request.args``."""
    return qualified == target or qualified.endswith("." + target)


JWT_SENSITIVE = re.compile(r"^(?:password|passwd|pwd|password_?hash|hash|salt|ssn|social_security|credit_?card|"
                           r"card_?number|cvv|pin|secret|api_?key)$", re.I)
# Flask-JWT-Extended, djangorestframework-simplejwt, PyJWT wrappers
JWT_SETTING = re.compile(r"^(?:JWT_(?:ACCESS|REFRESH)_TOKEN_EXPIRES|JWT_EXPIRATION_DELTA|JWT_SECRET_KEY|JWT_SECRET|"
                         r"ACCESS_TOKEN_LIFETIME|REFRESH_TOKEN_LIFETIME|SLIDING_TOKEN_LIFETIME|SIGNING_KEY|"
                         r"ACCESS_TOKEN_EXPIRE_MINUTES)$")


def _long_timedelta(node) -> bool:
    """timedelta(days=31), timedelta(weeks=5), datetime.utcnow() + timedelta(days=365), 60 * 24 * 60 (minutes)."""
    for n in ast.walk(node) if node is not None else []:
        if isinstance(n, ast.Call) and (dotted(n.func) or "").split(".")[-1] == "timedelta":
            secs = 0.0
            unit = {"days": 86400, "weeks": 604800, "hours": 3600, "minutes": 60, "seconds": 1}
            for i, a in enumerate(n.args[:1]):
                if isinstance(a, ast.Constant) and isinstance(a.value, (int, float)):
                    secs += a.value * 86400
            for k in n.keywords:
                if k.arg in unit and isinstance(k.value, ast.Constant) and isinstance(k.value.value, (int, float)):
                    secs += k.value.value * unit[k.arg]
            if secs > 30 * 86400:
                return True
    return False


def kwarg(call: ast.Call, name: str) -> Optional[ast.expr]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def is_true(node: Optional[ast.expr]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def is_false(node: Optional[ast.expr]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def is_string_building(node: ast.expr) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr in ("format", "format_map") and isinstance(node.func.value, ast.Constant)
    return False


def function_params(fn) -> List[str]:
    a = fn.args
    return [p.arg for p in (a.posonlyargs + a.args + a.kwonlyargs)] + \
        ([a.vararg.arg] if a.vararg else []) + ([a.kwarg.arg] if a.kwarg else [])


def is_route_handler(fn, aliases, model=None) -> bool:
    model = model or spec.default()
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = resolve(dotted(target), aliases) or ""
        last = name.rsplit(".", 1)[-1]
        if "." in name and last in model.ROUTE_DECORATOR_SUFFIXES:
            return True
        if last == "api_view":
            return True
    return False


def is_tool_function(fn, aliases) -> bool:
    """``@mcp.tool()`` or ``@server.call_tool()`` of a Model Context Protocol server."""
    if not fn.decorator_list or not any(v.split(".")[0] in ("mcp", "fastmcp") for v in aliases.values()):
        return False
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in ("tool", "call_tool", "resource"):
            return True
    return False


NUMBER_ANNOTATIONS = {"int", "float", "Decimal", "PositiveInt", "NonNegativeInt", "PositiveFloat", "conint"}
PARSED_ANNOTATIONS = {"bool", "UUID", "UUID1", "UUID3", "UUID4", "UUID5", "date", "datetime", "time", "timedelta"}
_WRAPPERS = {"Optional", "Annotated", "List", "list", "Set", "set", "Sequence", "Tuple", "tuple"}


ONE_SEGMENT = " (one part of the URL, without a slash)"


def is_one_segment(fn, param: str) -> bool:
    """``/files/{name}`` (FastAPI) and ``/files/<name>`` (Flask) match the decoded URL up to the next slash; ``{name:path}``
    and ``<path:name>`` take slashes too."""
    paths = [a.value for d in fn.decorator_list if isinstance(d, ast.Call) for a in d.args[:1] + [k.value for k in d.keywords if k.arg in ("path", "rule")]
             if isinstance(a, ast.Constant) and isinstance(a.value, str)]
    one = re.compile(r"\{%s\}|<(?:string(?:\([^)]*\))?:)?%s>" % (re.escape(param), re.escape(param)))
    return bool(paths) and all(one.search(p) for p in paths)


def route_value_kind(fn, param: str, m: "ModuleInfo") -> str:
    """What the framework makes of a route parameter before the handler sees it: "number",
    "parsed" (a UUID, a date, an enum constant: no free text) or "text".

    Flask converts by the URL rule (``<int:n>``) and ignores annotations. FastAPI and its like
    validate the annotation, so it counts only when no rule names the parameter in ``<>``."""
    for dec in fn.decorator_list:
        for a in (list(dec.args) + [k.value for k in dec.keywords] if isinstance(dec, ast.Call) else []):
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                rule = re.search(r"<(?:(\w+)(?:\([^)]*\))?:)?" + re.escape(param) + r">", a.value)
                if rule:
                    return {"int": "number", "float": "number", "uuid": "parsed"}.get(rule.group(1) or "", "text")
    arg = next((a for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if a.arg == param), None)
    return _annotation_kind(arg.annotation, m) if arg is not None and arg.annotation is not None else "text"


def declared_with(fn, param: str, names) -> Optional[ast.Call]:
    """The ``Depends(...)`` or ``Query(...)`` a parameter is declared with, as its default or inside ``Annotated[...]``."""
    a = fn.args
    pos = a.posonlyargs + a.args
    defaults = dict(zip([x.arg for x in pos[len(pos) - len(a.defaults):]], a.defaults))
    defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
    arg = next((x for x in pos + a.kwonlyargs if x.arg == param), None)
    places = [defaults.get(param)] + (list(ast.walk(arg.annotation)) if arg is not None and arg.annotation is not None else [])
    return next((c for c in places if isinstance(c, ast.Call) and (dotted(c.func) or "").rsplit(".", 1)[-1] in names), None)


def declared_pattern(fn, param: str) -> frozenset:
    """``base: str = Query(pattern="^[A-Z]{3}$")``: FastAPI refuses everything else."""
    from .checks import regex_proves
    call = declared_with(fn, param, ("Query", "Path", "Header", "Cookie", "Form", "Body"))
    for k in call.keywords if call is not None else ():
        if k.arg in ("pattern", "regex") and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str):
            return regex_proves(k.value.value)
    return frozenset()


def hands_back(fn) -> bool:
    """Does a dependency return what the client sent (``return {"q": q}``), rather than a record or a connection it looked up?"""
    own = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if a.arg not in ("self", "cls") and
           declared_with(fn, a.arg, ("Depends", "Security")) is None}

    def names(node) -> set:
        if isinstance(node, ast.Call):
            made = (dotted(node.func) or "").rsplit(".", 1)[-1]
            if made not in ("dict", "str") and not made[:1].isupper() and not (isinstance(node.func, ast.Attribute) and
                                                                              made in ("strip", "lower", "upper", "format")):
                return set()                                # a lookup: what comes back is a record
        found = {node.id} if isinstance(node, ast.Name) else set()
        for c in ast.iter_child_nodes(node):
            found |= names(c)
        return found

    for _ in range(3):
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and names(n.value) & own:
                own |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    return any(names(n.value) & own for n in ast.walk(fn) if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None)


def _annotation_kind(ann, m: "ModuleInfo") -> str:
    if isinstance(ann, ast.Constant):                    # "int", or the None of `int | None`
        try:
            return _annotation_kind(ast.parse(ann.value, mode="eval").body, m) if isinstance(ann.value, str) else "none"
        except SyntaxError:
            return "text"
    if isinstance(ann, ast.BinOp):                       # int | None
        return _join_kinds(_annotation_kind(ann.left, m), _annotation_kind(ann.right, m))
    if isinstance(ann, ast.Subscript):
        name = (dotted(ann.value) or "").rsplit(".", 1)[-1]
        inner = ann.slice.value if type(ann.slice).__name__ == "Index" else ann.slice    # Python 3.8
        parts = list(inner.elts) if isinstance(inner, ast.Tuple) else [inner]
        if name == "Literal":
            return "parsed"
        if name == "Union":
            return _join_kinds(*[_annotation_kind(p, m) for p in parts])
        return _annotation_kind(parts[0], m) if name in _WRAPPERS and parts else "text"
    name = dotted(ann) or ""
    simple = name.rsplit(".", 1)[-1]
    for c in m.tree.body:
        if isinstance(c, ast.ClassDef) and c.name == name:
            return "parsed" if any((dotted(b) or "").rsplit(".", 1)[-1] in ("Enum", "IntEnum", "StrEnum")
                                   for b in c.bases) else "text"
    return "number" if simple in NUMBER_ANNOTATIONS else "parsed" if simple in PARSED_ANNOTATIONS else "text"


def _join_kinds(*kinds: str) -> str:
    kinds = [k for k in kinds if k != "none"]
    return "text" if not kinds or "text" in kinds else "number" if "number" in kinds else "parsed"


SECRET_NAME = re.compile(
    r"(?:(?:^|[_.\-])(?i:pass(?:word|wd)?|pwd|secret|token|api_?key|apikey|access_?key|private_?key|"
    r"auth_?key|client_?secret|credentials?)(?i:_?(?:key|value|str|hash))?"
    r"|[a-z](?:Pass(?:word|wd)?|Pwd|Secret|Token|ApiKey|AccessKey|PrivateKey|ClientSecret)(?:Key|Value)?)$")
SECURITY_NAME = re.compile(r"(token|password|passwd|secret|nonce|salt|otp|session|key|csrf)", re.I)
PLACEHOLDER = re.compile(r"^(|x+|\*+|\.+|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|none|null|"
                         r"changeme|change_me|your[_-].*|example|test|dummy|placeholder|todo)$", re.I)

# ----------------------------------------------------------------------------------------------
# Taint engine (one function at a time)
# ----------------------------------------------------------------------------------------------


class FunctionAnalysis:
    """Abstract interpretation of a single function body (or module body)."""

    def __init__(self, project: "PythonProject", module: ModuleInfo, body: List[ast.stmt],
                 env: Env, summary_mode: bool, is_route: bool = False, cls: Optional[str] = None):
        self.p = project
        self.m = module
        self.cls = cls
        self.body = body
        self.env: Env = dict(env)
        self.summary_mode = summary_mode
        self.is_route = is_route
        self.return_taint: Optional[Taint] = None
        self.hits: List[Tuple[Taint, SinkHit]] = []

    # -- utilities ---------------------------------------------------------------------------

    def ts(self, node: ast.AST, msg: str) -> TraceStep:
        return TraceStep(self.m.path, getattr(node, "lineno", 0), getattr(node, "col_offset", 0) + 1, msg)

    def line(self, node: ast.AST) -> str:
        n = getattr(node, "lineno", 0)
        return self.m.lines[n - 1].strip() if 0 < n <= len(self.m.lines) else ""

    def qn(self, node: ast.AST) -> Optional[str]:
        return resolve(dotted(node), self.m.aliases)

    # -- statements --------------------------------------------------------------------------

    def run(self):
        self.block(self.body)
        return self

    def block(self, stmts: List[ast.stmt]):
        for s in stmts:
            self.stmt(s)

    def stmt(self, s: ast.stmt):
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # analysed separately
        if isinstance(s, ast.Assign):
            t = self.expr(s.value)
            for target in s.targets:
                self.assign(target, t, s)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign(s.target, self.expr(s.value), s)
        elif isinstance(s, ast.AugAssign):
            t = self.expr(s.value)
            name = dotted(s.target)
            if name:
                self.assign(s.target, merge(self.env.get(name), t), s)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            t = self.expr(s.iter)
            before = dict(self.env)
            for _ in range(2):
                self.assign(s.target, t, s)
                self.block(s.body)
            self.env = merge_env(before, self.env)
            self.block(s.orelse)
        elif isinstance(s, ast.While):
            self.expr(s.test)
            before = dict(self.env)
            for _ in range(2):
                self.block(s.body)
            self.env = merge_env(before, self.env)
            self.block(s.orelse)
        elif isinstance(s, ast.If):
            self.expr(s.test)
            start = dict(self.env)
            self.block(s.body)
            after_body = self.env
            self.env = dict(start)
            self.block(s.orelse)
            self.env = merge_env(after_body, self.env)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                t = self.expr(item.context_expr)
                if item.optional_vars is not None:
                    # A file opened from a tainted path is not itself attacker data.
                    is_open = isinstance(item.context_expr, ast.Call) and \
                        (self.qn(item.context_expr.func) or "").endswith("open")
                    self.assign(item.optional_vars, None if is_open else t, s)
            self.block(s.body)
        elif isinstance(s, ast.Try) or (hasattr(ast, "TryStar") and isinstance(s, ast.TryStar)):
            start = dict(self.env)
            self.block(s.body)
            merged = merge_env(start, self.env)
            for h in s.handlers:
                self.env = dict(merged)
                self.block(h.body)
                merged = merge_env(merged, self.env)
            self.env = merged
            self.block(s.orelse)
            self.block(s.finalbody)
        elif isinstance(s, ast.Return):
            if s.value is not None:
                t = self.expr(s.value)
                self.return_taint = merge(self.return_taint, t)
                if self.is_route and t is not None and "xss" not in t.sanitized and is_string_building(s.value):
                    self.sink_reached(t, "xss", "HTTP response body (route return value)", s)
        elif isinstance(s, ast.Expr):
            self.expr(s.value)
        elif hasattr(ast, "Match") and isinstance(s, ast.Match):
            t = self.expr(s.subject)
            start = dict(self.env)
            merged = dict(start)
            for case in s.cases:
                self.env = dict(start)
                for n in ast.walk(case.pattern):
                    if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                        self.env[n.name] = t
                self.block(case.body)
                merged = merge_env(merged, self.env)
            self.env = merged
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.expr(child)

    def assign(self, target: ast.expr, t: Optional[Taint], at: ast.AST):
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.assign(elt, t, at)
            return
        if isinstance(target, ast.Starred):
            return self.assign(target.value, t, at)
        if isinstance(target, ast.Subscript):
            # d["k"] = tainted  ->  the container is now tainted too
            name = dotted(target.value)
            if name and t is not None and (name == "headers" or name.endswith(".headers")) and "header" not in t.sanitized:
                self.sink_reached(t, "header", f"{name}[...] (HTTP response header)", at)
            if name and t is not None:
                self.env[name] = merge(self.env.get(name), t.step(self.ts(at, f"stored into {name}[...]")))
            return
        name = dotted(target)
        if not name:
            return
        if t is not None:
            t = t.step(self.ts(at, f"assigned to '{name}'"))
        self.env[name] = t
        # Re-assigning `x` invalidates facts about `x.attr`.
        for k in [k for k in self.env if k.startswith(name + ".")]:
            del self.env[k]

    # -- expressions -------------------------------------------------------------------------

    def expr(self, e: Optional[ast.expr]) -> Optional[Taint]:
        if e is None or isinstance(e, ast.Constant):
            return None
        if isinstance(e, ast.Name):
            return self.env.get(e.id)
        if isinstance(e, ast.Attribute):
            return self.attribute(e)
        if isinstance(e, ast.Subscript):
            base = self.expr(e.value)
            self.expr(e.slice)
            return base
        if isinstance(e, ast.Call):
            return self.call(e)
        if isinstance(e, ast.JoinedStr):
            return merge(*[self.expr(v) for v in e.values])
        if isinstance(e, ast.FormattedValue):
            return self.expr(e.value)
        if isinstance(e, ast.BinOp):
            return merge(self.expr(e.left), self.expr(e.right))
        if isinstance(e, ast.BoolOp):
            return merge(*[self.expr(v) for v in e.values])
        if isinstance(e, ast.Compare):
            self.expr(e.left)
            for c in e.comparators:
                self.expr(c)
            return None  # a boolean is not attacker-controlled text
        if isinstance(e, ast.UnaryOp):
            t = self.expr(e.operand)
            return None if isinstance(e.op, ast.Not) else t
        if isinstance(e, ast.IfExp):
            self.expr(e.test)
            return merge(self.expr(e.body), self.expr(e.orelse))
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return merge(*[self.expr(x) for x in e.elts])
        if isinstance(e, ast.Dict):
            return merge(*[self.expr(x) for x in list(e.keys) + list(e.values) if x is not None])
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            saved = dict(self.env)
            for g in e.generators:
                self.assign(g.target, self.expr(g.iter), e)
                for cond in g.ifs:
                    self.expr(cond)
            if isinstance(e, ast.DictComp):
                t = merge(self.expr(e.key), self.expr(e.value))
            else:
                t = self.expr(e.elt)
            self.env = saved
            return t
        if isinstance(e, ast.NamedExpr):
            t = self.expr(e.value)
            self.assign(e.target, t, e)
            return t
        if isinstance(e, (ast.Await, ast.Starred, ast.YieldFrom)):
            return self.expr(e.value)
        if isinstance(e, ast.Yield):
            return self.expr(e.value) if e.value else None
        if isinstance(e, ast.Lambda):
            return None
        for child in ast.iter_child_nodes(e):
            if isinstance(child, ast.expr):
                self.expr(child)
        return None

    def source_for_name(self, qualified: str) -> Optional[str]:
        if self.summary_mode:
            return None
        if self.p.local_sources:
            for name, label in self.p.model.SOURCE_ATTRS.items():
                if matches(qualified, name):
                    return label
        parts = qualified.split(".")
        if len(parts) >= 2 and parts[-2] in self.p.model.REQUEST_OBJECT_NAMES and parts[-1] in self.p.model.REQUEST_ATTRS:
            return f"HTTP request data ({parts[-2]}.{parts[-1]})"
        if len(parts) >= 2 and parts[-2] == "request" and parts[-1] in self.p.model.AIOHTTP_REQUEST_CALLS:
            return f"HTTP request data (request.{parts[-1]}())"
        return None

    def attribute(self, e: ast.Attribute) -> Optional[Taint]:
        q = self.qn(e)
        if q:
            label = self.source_for_name(q)
            if label:
                return Taint(label, (self.ts(e, f"source: {label}"),))
        raw = dotted(e)
        if raw and raw in self.env:
            return self.env[raw]
        return self.expr(e.value)

    def call(self, c: ast.Call) -> Optional[Taint]:
        q = self.qn(c.func) or ""
        receiver = self.expr(c.func.value) if isinstance(c.func, ast.Attribute) else None
        if not isinstance(c.func, (ast.Attribute, ast.Name)):
            self.expr(c.func)
        arg_t = [self.expr(a) for a in c.args]
        kw_t = {kw.arg: self.expr(kw.value) for kw in c.keywords}
        return self.call_effect(c, q, receiver, arg_t, kw_t)

    def call_effect(self, c: ast.Call, q: str, receiver: Optional[Taint], arg_t: List[Optional[Taint]],
                    kw_t: Dict[Optional[str], Optional[Taint]]) -> Optional[Taint]:
        """What a call does once its operands are known: sources, sinks, summaries, sanitisers
        and propagation. Shared by the v1 tree walker and the v2 IL solver."""
        # Sources
        if not self.summary_mode:
            if self.p.local_sources:
                for name, label in self.p.model.SOURCE_CALLS.items():
                    if q == name or matches(q, name):
                        return Taint(label, (self.ts(c, f"source: {label}"),))
            label = self.source_for_name(q)
            if label:
                return Taint(label, (self.ts(c, f"source: {label}"),))
            for name, label in self.p.model.MODEL_CALLS.items():
                if matches(q, name):
                    # what a language model returns: it follows instructions injected into its
                    # input (OWASP LLM01), so its output is untrusted (LLM05)
                    return Taint(label, (self.ts(c, f"source: {label}"),))

        # Sinks
        for s in self.p.sinks_for(q, c):
            self.check_sink(s, c, receiver, arg_t, kw_t)

        # User-defined functions with summaries
        result = self.summary_call(c, receiver, arg_t, kw_t)
        if result is not UNRESOLVED:
            return result

        everything = merge(receiver, *arg_t, *kw_t.values())
        if everything is None:
            return None

        # Sanitisers
        by = (f"{q}()", self.m.path, getattr(c, "lineno", 0))
        if any(matches(q, n) or q == n for n in self.p.model.SANITIZE_ALL):
            if q in self.p.model.NUMERIC_RESULT:
                # int(user) cannot inject text, but is still an attacker-chosen size/count
                return everything.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}, by)
            return None
        for name, cats in self.p.model.SANITIZERS.items():
            if q == name or matches(q, name) or q == name.rsplit(".", 1)[-1]:
                return everything.sanitize(cats, by)

        # Propagation
        method = c.func.attr if isinstance(c.func, ast.Attribute) else None
        if method in ("get", "pop") and receiver is None and 1 <= len(arg_t) <= 2 and not kw_t and \
                _KEYED.search(dotted(c.func.value) or ""):
            default = arg_t[1] if len(arg_t) == 2 else None      # session_store.get(id): the stored record, not the id
            return default.step(self.ts(c, f"default of {method}()")) if default is not None else None
        known = q in self.p.model.KNOWN_PROPAGATORS or (method in self.p.model.KNOWN_PROPAGATOR_METHODS)
        if not known and self.p.unmodelled is not None and not self.p.sinks_for(q, c):
            self.p.unmodelled.append({
                "language": "python", "file": self.m.path, "line": getattr(c, "lineno", 0),
                "name": q, "method": method or "", "type": "",
                "args": [i for i, t in enumerate(arg_t) if t is not None],
                "receiver": receiver is not None, "origin": everything.origin,
                "summary": bool(self.summary_mode),
                "steps": [(s.file, s.line) for s in everything.steps[-6:]]})
        result = everything if known else everything.weaken()
        return result.step(self.ts(c, f"through {q or method or 'call'}()"))

    def summary_call(self, c: ast.Call, receiver, arg_t, kw_t):
        """The effect of a call to a project function, or UNRESOLVED if the callee is unknown."""
        callee = self.p.resolve_callee(self.m, c, self.cls)
        if callee is not None and id(callee.node) in self.p.summaries:
            return self.apply_summary(c, callee, self.p.summaries[id(callee.node)], arg_t, kw_t)
        return UNRESOLVED

    def apply_summary(self, c, callee: FunctionInfo, summary: Summary, arg_t, kw_t) -> Optional[Taint]:
        params = callee.params
        fname = callee.node.name
        offset = 1 if callee.is_method else 0
        bound: Dict[int, Optional[Taint]] = {}
        for i, t in enumerate(arg_t):
            bound[i + offset] = t
        for k, t in kw_t.items():
            if k in params:
                bound[params.index(k)] = t
        result = None
        for idx, t in bound.items():
            if t is None:
                continue
            pname = params[idx] if idx < len(params) else f"arg{idx}"
            entered = t.step(self.ts(c, f"passed as '{pname}' to {fname}()"))
            for hit in summary.sinks.get(idx, []):
                if hit.category in t.sanitized:
                    self.sink_stopped(t, hit.category, hit.sink, hit=hit)
                    continue
                combined = replace(entered, steps=entered.steps + hit.steps,
                                   confidence=min(t.confidence, hit.confidence))
                self.report(combined, hit)
            if idx in summary.returns:
                r = entered.sanitize(summary.returns[idx], (f"{fname}()", self.m.path, getattr(c, "lineno", 0)))
                result = merge(result, r.step(self.ts(c, f"returned from {fname}()")))
        return result

    def imports_any(self, modules) -> bool:
        """Whether this module imports one of ``modules`` (top-level package names)."""
        return any(v.split(".")[0] in modules for v in self.m.aliases.values())

    def sink_applies(self, s: spec.SinkSpec, c: ast.Call) -> bool:
        """Whether a sink matched by name really is that sink here: its import, receiver and
        engine conditions hold (``get`` is only a memcache sink on a memcache client)."""
        if s.requires_import and not self.imports_any(s.requires_import):
            return False
        if s.receiver is not None and not (isinstance(c.func, ast.Attribute) and
                                           re.search(s.receiver, dotted(c.func.value) or "")):
            return False
        if s.category == "xss":
            kind = kwarg(c, "content_type") or kwarg(c, "mimetype") or kwarg(c, "media_type")
            if isinstance(kind, ast.Constant) and isinstance(kind.value, str) and re.match(
                    r"(?:application/(?:[\w.+-]*json|octet-stream|pdf|zip|javascript)|text/(?:plain|csv|javascript|css|event-stream))\b",
                    kind.value.strip(), re.I):
                return False                         # HttpResponse(json.dumps(x), content_type="application/json"): not a page
        if s.condition == "logger" and not (isinstance(c.func, ast.Attribute) and
                                            LOGGER_NAME.search(dotted(c.func.value) or "")):
            return False
        recv_name = dotted(c.func.value) if isinstance(c.func, ast.Attribute) else ""
        recv_name = recv_name or ""
        if s.category == "sql" and isinstance(c.func, ast.Attribute) and RUNS_THINGS.search(recv_name) and not self.p.uses_database():
            return False                         # executor.execute(request): something runs, but not a query
        if s.condition == "memcache" and not MEMCACHE_NAME.search(recv_name):
            return False
        if s.condition == "socket" and not SOCKET_NAME.search(recv_name):
            return False
        if s.condition == "mongo":
            if not MONGO_NAME.search(recv_name):
                return False
            first = c.args[0] if c.args else kwarg(c, "filter")
            # {"name": value} is an equality match; only a whole query from the client, or $where, is injectable
            if isinstance(first, ast.Dict) and not any(
                    isinstance(k, ast.Constant) and str(k.value).startswith("$") for k in first.keys if k is not None):
                return False
        if s.condition == "yaml_unsafe":
            loader = kwarg(c, "Loader") or (c.args[1] if len(c.args) > 1 else None)
            if loader is not None and "Safe" in (dotted(loader) or ""):
                return False
        return True

    def check_sink(self, s: spec.SinkSpec, c: ast.Call, receiver, arg_t, kw_t):
        if not self.sink_applies(s, c):
            return
        candidates: List[Tuple[Optional[Taint], ast.AST]] = []
        if s.condition == "receiver":
            candidates.append((receiver, c.func))
        if s.condition == "subprocess" and not is_true(kwarg(c, "shell")):
            # Without a shell only the program itself is dangerous.
            if c.args:
                first = c.args[0]
                if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
                    candidates.append((self.expr(first.elts[0]), first))
                else:
                    candidates.append((arg_t[0], first))
        else:
            for i in s.args:
                if i < len(arg_t):
                    candidates.append((arg_t[i], c.args[i]))
            for k in s.kwargs:
                if k in kw_t:
                    candidates.append((kw_t[k], kwarg(c, k)))
        if s.condition == "numeric":
            candidates = [(t, n) for t, n in candidates if t is not None and "numeric" in t.sanitized]
        if s.condition == "markup":
            candidates = [(t, n) for t, n in candidates if self.markup_built(n)]
        for t, node in candidates:
            if t is not None and s.category not in t.sanitized:
                self.sink_reached(t, s.category, s.describe(), c)
                return
        for t, node in candidates:
            self.sink_stopped(t, s.category, s.describe(), c)

    def markup_built(self, node, depth: int = 0) -> bool:
        """``f"<user>{name}</user>"``: an unescaped untrusted piece after literal markup."""
        if node is None or depth > 4:
            return False
        if isinstance(node, ast.Name):
            last = None
            for st in ast.walk(ast.Module(body=self.body, type_ignores=[])):
                if isinstance(st, ast.Assign) and any(isinstance(x, ast.Name) and x.id == node.id
                                                      for x in st.targets):
                    if getattr(st, "lineno", 0) <= getattr(node, "lineno", 0):
                        last = st
            return last is not None and self.markup_built(last.value, depth + 1)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "encode":
            return self.markup_built(node.func.value, depth + 1)

        def unescaped(piece) -> bool:
            t = self.expr(piece)
            return t is not None and not {"xmli", "xss"} & set(t.sanitized)

        def literal(piece) -> str:
            return piece.value if isinstance(piece, ast.Constant) and isinstance(piece.value, str) else ""

        if isinstance(node, ast.JoinedStr):
            text = ""
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    if "<" in text and unescaped(v.value):
                        return True
                    text += "x"
                else:
                    text += literal(v)
            return False
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            flat, stack = [], [node]
            while stack:
                n = stack.pop()
                if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                    stack += [n.right, n.left]
                else:
                    flat.append(n)
            text = ""
            for p in flat:
                if literal(p):
                    text += literal(p)
                elif "<" in text and unescaped(p):
                    return True
            return False
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and "<" in literal(node.left):
            return unescaped(node.right)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
                and "<" in literal(node.func.value):
            return any(unescaped(a) for a in list(node.args) + [k.value for k in node.keywords])
        return False

    def sink_reached(self, t: Taint, category: str, sink: str, node: ast.AST):
        step = self.ts(node, f"sink: {sink}")
        hit = SinkHit(category, sink, self.m.path, step.line, step.column, self.line(node),
                      (step,), t.confidence)
        full = replace(t, steps=t.steps + (step,))
        self.report(full, hit)

    def report(self, t: Taint, hit: SinkHit):
        self.hits.append((t, hit))
        if t.cleared and getattr(self.p, "stopped", None) is not None and not self.summary_mode \
                and not t.origin.startswith("param:"):
            # sanitisers on a reported flow's path, none of them for this sink kind
            applied = self.p.__dict__.setdefault("applied", {})
            if len(applied) < MAX_STOPPED:
                applied.setdefault((hit.file, hit.line, hit.category), [
                    {"sanitiser": name, "file": file, "line": line, "safe_for": sorted(cats)}
                    for cats, name, file, line in t.cleared])

    def sink_stopped(self, t: Optional[Taint], category: str, sink: str, node=None, hit: Optional[SinkHit] = None):
        """Untrusted data that reached a ``category`` sink already made safe for it: a flow a
        sanitiser stopped, kept for the triage tools (only when the project records them)."""
        if t is None or getattr(self.p, "stopped", None) is None or self.summary_mode or t.origin.startswith("param:"):
            return
        if hit is None:
            step = self.ts(node, "")
            file, line = step.file, step.line
        else:
            file, line = hit.file, hit.line
        record_stopped(self.p, t, category, sink, file, line)


# ----------------------------------------------------------------------------------------------
# Project-level driver
# ----------------------------------------------------------------------------------------------

class PythonProject:
    def uses_database(self) -> bool:
        """Whether any module of the project imports something that looks like a database library."""
        if self._database is None:
            self._database = any(DATABASE.search(v) for m in self.modules for v in m.aliases.values())
        return self._database

    _database: Optional[bool] = None

    def has_function(self, name: str) -> bool:
        if getattr(self, "_names", None) is None:
            self._names = {i.node.name for i in self.functions if not i.is_method}
        return name in self._names

    def is_body_model(self, fn, param: str) -> bool:
        """``request: CreateUserRequest``, a class of the project with fields: the client's body, not the framework's request."""
        arg = next((a for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if a.arg == param), None)
        name = (dotted(arg.annotation) or "").rsplit(".", 1)[-1] if arg is not None and arg.annotation is not None else ""
        if not name:
            return False
        if getattr(self, "_models_for", None) != len(self.modules):
            self._models_for, self._models = len(self.modules), {
                c.name for m in self.modules for c in m.tree.body if isinstance(c, ast.ClassDef) and
                any(isinstance(n, ast.AnnAssign) for n in c.body) and
                not any((dotted(b) or "").rsplit(".", 1)[-1] in ("Request", "HttpRequest", "HTTPConnection") for b in c.bases)}
        return name in self._models

    def alias_dependency(self, fn, param: str) -> Optional[ast.Call]:
        """``user: CurrentUser`` where some module says ``CurrentUser = Annotated[User, Depends(get_current_user)]``."""
        if getattr(self, "_aliases_for", None) != len(self.modules):
            self._aliases_for, self._dependency_aliases = len(self.modules), {}
            for mod in self.modules:
                for n in mod.tree.body:
                    if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Subscript) and \
                            (dotted(n.value.value) or "").rsplit(".", 1)[-1] == "Annotated":
                        call = next((c for c in ast.walk(n.value) if isinstance(c, ast.Call) and
                                     (dotted(c.func) or "").rsplit(".", 1)[-1] in ("Depends", "Security")), None)
                        for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                            if isinstance(t, ast.Name):
                                same = t.id not in self._dependency_aliases
                                self._dependency_aliases[t.id] = call if same else None        # one name, two meanings: unknown
        arg = next((a for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if a.arg == param), None)
        name = (dotted(arg.annotation) or "").rsplit(".", 1)[-1] if arg is not None and arg.annotation is not None else ""
        return self._dependency_aliases.get(name)

    def injected(self, fn, param: str, m: "ModuleInfo") -> bool:
        """``db = Depends(get_db)``: made by the application, not sent by the client."""
        call = declared_with(fn, param, ("Depends", "Security")) or self.alias_dependency(fn, param)
        if call is None or not call.args:
            return False                                    # Depends() on a class: its fields come from the request
        name = (dotted(call.args[0]) or "").rsplit(".", 1)[-1]
        found = [i.node for i in self.functions if i.node.name == name and not i.is_method]
        if found:
            return not any(hands_back(f) for f in found)
        if any(isinstance(c, ast.ClassDef) and c.name == name for mod in self.modules for c in mod.tree.body):
            return False
        arg = next((a for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if a.arg == param), None)
        return arg is None or (dotted(arg.annotation) if arg.annotation is not None else "") != "str"

    def __init__(self, local_sources: bool = False, engine: str = DEFAULT_PYTHON_ENGINE, model=None):
        # local sources (argv, stdin, input()) only matter if the threat model includes
        # the local user, e.g. setuid tools or services that shell out to CLI scripts.
        self.local_sources = local_sources
        self.param_sources = False      # the coverage pass: parameters of public functions are sources
        if engine not in PYTHON_ENGINES:
            raise ValueError(f"unknown Python engine '{engine}' (choose from {', '.join(PYTHON_ENGINES)})")
        self.engine = engine
        self.model = model or spec.default()       # sources, sinks, sanitisers: opensast/packs
        self._il_cache: Dict[int, object] = {}     # v2: id(body) -> lowered FunctionIL
        self._sink_cache: Dict[tuple, List[spec.SinkSpec]] = {}
        self._main_runs: Dict[int, object] = {}    # v2: id(function node) -> finished analysis to reuse
        self.cg = None                             # v2: the call graph (python_callgraph.CallGraph)
        self.modules: List[ModuleInfo] = []
        self.functions: List[FunctionInfo] = []
        self.summaries: Dict[int, Summary] = {}
        self.errors: List[Tuple[str, str]] = []    # files skipped (could not parse)
        self.crashes: List[Tuple[str, str]] = []   # analysis failures, isolated per function/module
        self.unmodelled: Optional[List[dict]] = None   # a list to record tainted calls no pack models (code triage)
        self.stopped: Optional[Dict[tuple, dict]] = None   # a dict to record flows a sanitiser stopped (facts)
        self._exact = {s.name: [] for s in self.model.SINKS}
        # classes whose methods are sinks by name (requests.Session.get): an object built from one
        # is typed, so s = requests.Session(); s.get(url) resolves to requests.Session.get
        self.client_classes = {s.name.rsplit(".", 1)[0] for s in self.model.SINKS
                               if s.name.count(".") >= 2 and s.name.rsplit(".", 2)[1][:1].isupper()}
        for s in self.model.SINKS:
            self._exact[s.name].append(s)

    def add_file(self, path: str, source: str):
        try:
            tree = ast.parse(source, filename=path)
        except (SyntaxError, ValueError) as exc:
            self.errors.append((path, f"could not parse: {exc}"))
            return
        m = ModuleInfo(path, tree, source_lines(source), collect_aliases(tree), module_name(path))
        self.modules.append(m)
        self._index(m, tree.body, None)

    def _index(self, m: ModuleInfo, body, cls: Optional[str], nested: bool = False):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = function_params(node)
                is_method = cls is not None and bool(params) and params[0] in ("self", "cls") and \
                    not any((dotted(d) or "").endswith("staticmethod") for d in node.decorator_list)
                info = FunctionInfo(node, m, params, is_method, is_route_handler(node, m.aliases, self.model), cls)
                self.functions.append(info)
                if cls is not None:
                    m.classes.setdefault(cls, {})[node.name] = info
                elif not nested:
                    m.funcs[node.name] = info
                self._index(m, node.body, None, nested=True)
            elif isinstance(node, ast.ClassDef):
                self._index(m, node.body, node.name, nested)
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                self._index(m, [n for n in ast.iter_child_nodes(node) if isinstance(n, ast.stmt)], cls, nested)

    def function_analysis(self, module: ModuleInfo, body, env: Env, summary_mode: bool,
                          is_route: bool = False, cls: Optional[str] = None, name: str = "<module>"):
        """The per-function taint analysis of the selected engine."""
        if self.engine == "v2":
            from .python_taint_v2 import FunctionAnalysisV2
            return FunctionAnalysisV2(self, module, body, env, summary_mode, is_route, cls, name=name)
        return FunctionAnalysis(self, module, body, env, summary_mode, is_route, cls)

    def find_module(self, dotted_name: str) -> Optional[ModuleInfo]:
        cache = self.__dict__.setdefault("_module_cache", {})
        if len(cache) and cache.get("#n") != len(self.modules):
            cache.clear()                          # files were added since the last lookup
        if dotted_name not in cache:
            cache["#n"] = len(self.modules)
            cache[dotted_name] = next((m for m in self.modules if m.name == dotted_name or
                                       m.name.endswith("." + dotted_name) or dotted_name.endswith("." + m.name)), None)
        return cache[dotted_name]

    def resolve_callee(self, m: ModuleInfo, c: ast.Call, cls: Optional[str]) -> Optional[FunctionInfo]:
        """Resolve a call to a project function using scoping and imports, never bare names."""
        f = c.func
        if isinstance(f, ast.Name):
            if f.id in m.funcs:
                return m.funcs[f.id]
            target = m.aliases.get(f.id)
            if target and "." in target:
                mod, _, name = target.rpartition(".")
                other = self.find_module(mod)
                return other.funcs.get(name) if other else None
            return None
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            base = f.value.id
            if base in ("self", "cls") and cls is not None:
                return m.classes.get(cls, {}).get(f.attr)
            if base in m.classes:                      # ClassName.method(...)
                return m.classes[base].get(f.attr)
            if base in m.aliases:                      # module.func(...)
                target = m.aliases[base]
                other = self.find_module(target)
                if other is not None and f.attr in other.funcs:
                    return other.funcs.get(f.attr)
                mod, _, cls_name = target.rpartition(".")   # ImportedClass.method(...)
                other = self.find_module(mod) if mod else None
                if other is not None:
                    return other.classes.get(cls_name, {}).get(f.attr)
        return None

    def sinks_for(self, q: str, c: ast.Call) -> List[spec.SinkSpec]:
        attr = c.func.attr if isinstance(c.func, ast.Attribute) else None
        key = (q, attr)
        found = self._sink_cache.get(key)
        if found is None:
            found = []
            if attr is not None:
                found += self._exact.get("method:" + attr, [])
            if q:
                for name, specs in self._exact.items():
                    if not name.startswith("method:") and (q == name or q.endswith("." + name) and "." in name):
                        found += specs
            self._sink_cache[key] = found
        return found

    # -- summaries ---------------------------------------------------------------------------

    def compute_summaries(self):
        prog = progress.current()
        if self.engine == "v2":
            from .python_callgraph import CallGraph
            prog.phase(f"python: call graph ({len(self.functions):,} functions)")
            self.cg = CallGraph(self)
            self.cg.compute_summaries()
            return
        # Iterate so that helper -> helper -> sink chains are discovered (bounded depth).
        for rnd in range(SUMMARY_ROUNDS):
            changed = False
            tick = prog.ticker(f"python: call summaries, round {rnd + 1} (at most {SUMMARY_ROUNDS})",
                               len(self.functions), "functions")
            for info in self.functions:
                if prog.active:
                    tick(f"{info.module.path}: {info.node.name}")
                try:
                    new = self.summarise(info)
                except RecursionError:
                    raise
                except Exception as exc:  # isolate: one function must not stop the project
                    self._crash(info.module.path, f"summary of {info.node.name}()", exc)
                    new = Summary()
                old = self.summaries.get(id(info.node))
                if old is None or old.signature() != new.signature():
                    changed = True
                self.summaries[id(info.node)] = new
            if not changed:
                break

    def summarise(self, info: FunctionInfo) -> Summary:
        s = Summary()
        for i, p in enumerate(info.params):
            if info.is_method and i == 0:
                continue
            seed = Taint(f"param:{i}", (), confidence=Confidence.HIGH)
            fa = self.function_analysis(info.module, info.node.body, {p: seed}, summary_mode=True,
                                        cls=info.cls, name=info.node.name).run()
            if fa.return_taint is not None and fa.return_taint.origin == f"param:{i}":
                s.returns[i] = fa.return_taint.sanitized
            hits = []
            seen = set()
            for t, hit in fa.hits:
                if t.origin != f"param:{i}":
                    continue
                key = (hit.category, hit.file, hit.line)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(replace(hit, steps=t.steps, confidence=t.confidence))
            if hits:
                s.sinks[i] = hits
        return s

    # -- main analysis -----------------------------------------------------------------------

    def analyze(self) -> List[Finding]:
        if not self.modules:
            return []
        self.compute_summaries()
        findings: Dict[tuple, Finding] = {}
        prog = progress.current()
        tick = prog.ticker("python: taint analysis", len(self.modules) * 2 + len(self.functions), "units")

        def collect(fa):
            for t, hit in fa.hits:
                if t.origin.startswith("param:"):
                    continue
                rule = rules.get(rules.TAINT_RULE_FOR[hit.category])
                src = t.steps[0] if t.steps else None
                where = f" (line {src.line})" if src and src.file == hit.file else \
                    (f" ({src.file}:{src.line})" if src else "")
                msg = f"{t.origin}{where} flows into {hit.sink} without sanitisation."
                f = Finding(rule, hit.file, hit.line, hit.column, msg, hit.snippet, rule.severity,
                            t.confidence, trace=list(t.steps))
                key = (rule.id, hit.file, hit.line)
                if key not in findings or findings[key].confidence < f.confidence:
                    findings[key] = f

        for m in self.modules:
            if prog.active:
                tick(f"{m.path}: module body")
            try:
                collect(self.function_analysis(m, m.tree.body, {}, summary_mode=False).run())
            except RecursionError:
                raise
            except Exception as exc:
                self._crash(m.path, "module body", exc)
        for info in self.functions:
            m, node = info.module, info.node
            if prog.active:
                tick(f"{m.path}: {node.name}")
            env: Env = {}
            if info.is_method and info.cls and node.name.startswith("do_") and node.name[3:].isupper():
                for attr in self.model.HTTP_SERVER_HANDLER_ATTRS:   # http.server.BaseHTTPRequestHandler
                    label = f"HTTP request data ({attr})"
                    env[attr] = Taint(label, (TraceStep(m.path, node.lineno, node.col_offset + 1, f"source: {label}"),))
            if info.is_route:
                for p in info.params:
                    if p in ("self", "cls") or p in ("request", "req") and not self.is_body_model(node, p):
                        continue
                    label = f"route parameter '{p}'"
                    kind = route_value_kind(node, p, m)
                    if kind == "parsed" or self.injected(node, p, m):
                        continue
                    t = Taint(label, (TraceStep(m.path, node.lineno, node.col_offset + 1, f"source: {label}" +
                                                (ONE_SEGMENT if is_one_segment(node, p) else "")),))
                    declared = declared_pattern(node, p)
                    if declared:
                        t = t.sanitize(declared, ("the pattern declared for the parameter", m.path, node.lineno))
                    env[p] = t if kind != "number" else \
                        t.sanitize(set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"})
            elif is_tool_function(node, m.aliases):
                for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                    kind = _annotation_kind(arg.annotation, m) if arg.annotation is not None else "text"
                    if arg.arg in ("self", "cls") or kind == "parsed" or "Context" in ast.dump(arg.annotation or ast.Constant(0)) or \
                            "Literal" in ast.dump(arg.annotation or ast.Constant(0)) or self.injected(node, arg.arg, m):
                        continue
                    label = f"MCP tool-call argument '{arg.arg}'"
                    t = Taint(label, (TraceStep(m.path, node.lineno, node.col_offset + 1, f"source: {label}"),)).sanitize(
                        set(rules.TAINT_RULE_FOR) - {"cmd", "code", "sql", "nosql"})     # reading the file or address it is given is its job
                    env[arg.arg] = t if kind != "number" else t.sanitize(set(rules.TAINT_RULE_FOR) | {"numeric"})
            elif self.param_sources and not node.name.startswith("_"):
                # the coverage pass: any caller may pass anything (low confidence; triage decides)
                for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                    ann = getattr(arg.annotation, "id", None) if arg.annotation is not None else None
                    if arg.arg in ("self", "cls") or ann in ("int", "float", "bool"):
                        continue
                    label = f"parameter '{arg.arg}' of {node.name}() (any caller; coverage tier)"
                    env[arg.arg] = Taint(label, (TraceStep(m.path, node.lineno, node.col_offset + 1,
                                                           f"source: {label}"),), confidence=Confidence.LOW)
            try:
                done = None if env or info.is_route else self._main_runs.get(id(node))
                collect(done or self.function_analysis(m, node.body, env, summary_mode=False,
                                                       is_route=info.is_route, cls=info.cls, name=node.name).run())
            except RecursionError:
                raise
            except Exception as exc:
                self._crash(m.path, f"taint analysis of {node.name}()", exc)
        for m in self.modules:
            if prog.active:
                tick(f"{m.path}: pattern rules")
            try:
                for f in PatternChecker(m, self.model).run():
                    findings.setdefault((f.rule.id, f.file, f.line), f)
                if self.param_sources:                   # the coverage pass: string-built SQL (SAST-SQLI-002)
                    from . import dynamic_sql
                    rule = rules.get("SAST-SQLI-002")
                    for line, col, how, snippet in dynamic_sql.scan_module(m.path, m.tree, m.lines):
                        f = Finding(rule, m.path, line, col, f"The SQL text of this query is built with {how} from a "
                                    "non-constant value; bind the value as a query parameter instead.", snippet,
                                    rule.severity, Confidence.LOW)
                        findings.setdefault((f.rule.id, f.file, f.line), f)
            except RecursionError:
                raise
            except Exception as exc:
                self._crash(m.path, "pattern rules", exc)
        return list(findings.values())

    def _crash(self, path: str, where: str, exc: Exception):
        self.crashes.append((path, f"{where} failed: {type(exc).__name__}: {exc}"))


# ----------------------------------------------------------------------------------------------
# Pattern rules (no data flow needed)
# ----------------------------------------------------------------------------------------------

WEAK_RANDOM_FUNCS = {"random", "randint", "choice", "choices", "randrange", "getrandbits", "sample", "uniform",
                     "normalvariate", "gauss", "triangular", "betavariate", "expovariate", "gammavariate",
                     "lognormvariate", "paretovariate", "vonmisesvariate", "weibullvariate", "randbytes"}
WEAK_HASHES = {"md5", "sha1", "md4", "md2", "sha"}
SESSION_COOKIE = re.compile(r"sess|token|auth|sid\b|remember|login", re.I)
CLOCK_CALLS = {"time.time", "time.time_ns", "time.monotonic", "time.perf_counter", "datetime.datetime.now",
               "datetime.datetime.utcnow", "datetime.now", "datetime.utcnow"}
RANDOM_CALL = re.compile(r"^(?:secrets|os\.urandom|uuid\.uuid4|random\.SystemRandom)")
RESET_FUNC = re.compile(r"reset|recover|forgot|verif|confirm|activat|magic_link|invite", re.I)
HOST_ATTRS = {"host", "host_url", "url_root", "base_url"}
# receivers whose .execute() runs a request, a command or a job, in a project with no database library
RUNS_THINGS = re.compile(r"(?i)(?:executor|runner|client|command|cmd|task|job|tool|action|workflow|pipeline|agent|handler|plan)s?$")
DATABASE = re.compile(r"(?i)sql|(?:^|[._])db|database|psycopg|asyncpg|odbc|oracle|cx_|duck|snowflake|clickhouse|trino|presto|bigquery|"
                      r"redshift|cassandra|databricks|peewee|pony|tortoise|django|orm\b|hive|firebird|ibm_db|records")
MEMCACHE_NAME = re.compile(r"(?:^|\.)(?:mc|memcache\w*|memcached|mc_client|\w*_mc|pymemcache\w*|cache)$", re.I)
SOCKET_NAME = re.compile(r"(?:^|\.)(?:s|sock\w*|\w*_sock(?:et)?|socket|conn_sock)$", re.I)
MONGO_NAME = re.compile(r"(?:^|\.)(?:db|mongo\w*|collection|coll|\w+_collection|\w+_coll)$|(?:^|\.)db\.\w+$|\bdb\b", re.I)
NESTED_QUANTIFIER = re.compile(r"\((?:\?:)?(?:\\[wdsSW.]|\.|\[[^\]]+\]|\w)[+*]\)(?:[+*]|\{\d+,\d*\})")
SECRET_QUERY = re.compile(r"[?&](?:password|passwd|pwd|token|secret|api_?key|apikey|access_token)=", re.I)
PASSWORD_NAME = re.compile(r"\b\w*(?:password|passwd|pwd)\w*\b", re.I)
TIMING_NAME = re.compile(r"(?:secret|signature|hmac|api_?key|csrf|(?:auth|access|reset|api)_?token)", re.I)
SENSITIVE_PARAM = re.compile(r"(?:price|amount|total|discount|role|is_?admin|admin|user_?id|balance|credit)", re.I)
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
LOGGER_NAME = re.compile(r"(?:^|\.)(?:_?log(?:ger)?|LOG(?:GER)?|logging|app\.logger|current_app\.logger)$")


def _is_request_data(name: str, model=None) -> bool:
    model = model or spec.default()
    parts = name.replace("()", "").split(".")
    return len(parts) >= 2 and parts[-2] in model.REQUEST_OBJECT_NAMES and parts[-1] in model.REQUEST_ATTRS
WEAK_CIPHERS = {"DES", "DES3", "ARC4", "ARC2", "Blowfish", "TripleDES", "IDEA", "CAST5", "XOR", "SEED"}


class PatternChecker(ast.NodeVisitor):
    def __init__(self, module: ModuleInfo, model=None):
        self.m = module
        self.model = model or spec.default()
        self.out: List[Finding] = []
        self.func_stack: List[str] = []
        self.route_stack: List[bool] = []
        self._origins = None                          # what each expression of the module can hold (dynamic_sql.Origins)
        self.except_names: List[Optional[str]] = []   # exception variables of enclosing handlers

    def run(self) -> List[Finding]:
        self.visit(self.m.tree)
        return self.out

    def add(self, rule_id: str, node: ast.AST, msg: str, conf=Confidence.HIGH, sev: Severity = None):
        r = rules.get(rule_id)
        n = getattr(node, "lineno", 1)
        snippet = self.m.lines[n - 1].strip() if 0 < n <= len(self.m.lines) else ""
        self.out.append(Finding(r, self.m.path, n, getattr(node, "col_offset", 0) + 1, msg, snippet,
                                sev or r.severity, conf, end_line=getattr(node, "end_lineno", n)))

    def origins(self, make):
        if self._origins is None:
            self._origins = make(self.m.tree)
        return self._origins

    def qn(self, node) -> str:
        return resolve(dotted(node), self.m.aliases) or ""

    def visit_FunctionDef(self, node):
        for dec in node.decorator_list:
            if (dotted(dec.func if isinstance(dec, ast.Call) else dec) or "").endswith("csrf_exempt"):
                self.add("SAST-AUTHZ-001", dec, f"@csrf_exempt removes CSRF protection from {node.name}().",
                         Confidence.MEDIUM)
        self._weak_random_into_session(node)
        self._host_header_in_reset_link(node)
        self.func_stack.append(node.name)
        self.route_stack.append(is_route_handler(node, self.m.aliases, self.model))
        self.generic_visit(node)
        self.route_stack.pop()
        self.func_stack.pop()

    def _weak_random_into_session(self, fn):
        """random.* whose value reaches a cookie or session store in the same function (CWE-330).

        Name-based detection misses `value = str(random.random())` stored as a remember-me
        cookie; this follows the value to set_cookie() / session[...] = instead.
        """
        calls: Dict[str, ast.Call] = {}
        for st in ast.walk(fn):
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                for sub in ast.walk(st.value):
                    if isinstance(sub, ast.Call) and self.qn(sub.func).startswith("random.") and \
                            "SystemRandom" not in self.qn(sub.func) and \
                            self.qn(sub.func).split(".")[-1] in WEAK_RANDOM_FUNCS:
                        calls[st.targets[0].id] = sub
                        break
                else:
                    if any(isinstance(n, ast.Name) and n.id in calls for n in ast.walk(st.value)):
                        calls[st.targets[0].id] = calls[next(n.id for n in ast.walk(st.value)
                                                             if isinstance(n, ast.Name) and n.id in calls)]
        if not calls:
            return

        def uses(expr):
            return [n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and n.id in calls]

        for st in ast.walk(fn):
            hit = []
            if isinstance(st, ast.Call) and isinstance(st.func, ast.Attribute) and st.func.attr == "set_cookie":
                hit = [u for a in list(st.args) + [k.value for k in st.keywords] for u in uses(a)]
            elif isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Subscript) and re.search(r"session", dotted(t.value) or "", re.I):
                        hit = uses(st.value)
            for name in hit:
                c = calls[name]
                self.add("SAST-CRYPTO-003", c, f"{self.qn(c.func)}() is predictable but its value is stored "
                         "in a cookie or session; use the secrets module.", Confidence.MEDIUM)

    def _host_header_in_reset_link(self, fn):
        """request.host / the Host header inside a string built in a reset or verification view (CWE-640)."""
        if not RESET_FUNC.search(fn.name):
            return
        for st in ast.walk(fn):
            if not isinstance(st, (ast.JoinedStr, ast.BinOp, ast.Call)):
                continue
            if isinstance(st, ast.Call) and not (isinstance(st.func, ast.Attribute) and st.func.attr == "format"):
                continue
            for n in ast.walk(st):
                host = isinstance(n, ast.Attribute) and n.attr in HOST_ATTRS and dotted(n.value) == "request"
                if not host and isinstance(n, ast.Subscript) and dotted(n.value) == "request.headers" and \
                        isinstance(n.slice, ast.Constant) and str(n.slice.value).lower() in ("host", "x-forwarded-host"):
                    host = True
                if host:
                    self.add("SAST-RESET-001", n, "A reset or verification link is built from the Host header, "
                             "which the client controls.", Confidence.MEDIUM)
                    return

    # -- exception handling (A04 error leaks, A09 swallowed exceptions) ---------------------

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        body = [b for b in node.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant))]
        broad = node.type is None or (dotted(node.type) or "") in ("Exception", "BaseException")
        if broad and all(isinstance(b, (ast.Pass, ast.Continue)) for b in body):
            self.add("SAST-LOG-003", node, "A broad exception handler silently discards the error.",
                     Confidence.MEDIUM)
        self.except_names.append(node.name)
        self.generic_visit(node)
        self.except_names.pop()

    def visit_Return(self, node: ast.Return):
        if self.route_stack and self.route_stack[-1] and node.value is not None and self.except_names:
            names = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            calls = {self.qn(n.func) for n in ast.walk(node.value) if isinstance(n, ast.Call)}
            if (names & {e for e in self.except_names if e}) or calls & {"traceback.format_exc", "traceback.format_exception"}:
                self.add("SAST-DESIGN-002", node, "The exception or its traceback is returned to the client.")
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _check_autoescape(self, c: ast.Call):
        q = self.qn(c.func)
        kw = {k.arg: k.value for k in c.keywords if k.arg}
        auto = kw.get("autoescape")
        if isinstance(auto, ast.Constant) and auto.value is False:
            self.add("SAST-XSS-002", auto, f"{q or 'template engine'}(autoescape=False) renders values without "
                     "HTML escaping.", Confidence.HIGH)
        elif auto is None and q in ("jinja2.Environment", "jinja2.Template") and not \
                any(k.arg is None for k in c.keywords):
            self.add("SAST-XSS-002", c, f"{q}() escapes nothing by default; pass autoescape=select_autoescape().",
                     Confidence.MEDIUM)

    # -- calls -------------------------------------------------------------------------------

    def visit_Call(self, c: ast.Call):
        self._check_autoescape(c)
        q = self.qn(c.func)
        attr = c.func.attr if isinstance(c.func, ast.Attribute) else None
        first = c.args[0] if c.args else None

        # Weak hashes
        if q.startswith("hashlib.") and q.split(".")[-1] in WEAK_HASHES and \
                not is_false(kwarg(c, "usedforsecurity")):
            self.add("SAST-CRYPTO-001", c, f"{q}() uses a broken hash algorithm.")
        elif q == "hashlib.new" and isinstance(first, ast.Constant) and \
                str(first.value).lower() in WEAK_HASHES and not is_false(kwarg(c, "usedforsecurity")):
            self.add("SAST-CRYPTO-001", c, f"hashlib.new('{first.value}') uses a broken hash algorithm.")
        elif re.search(r"(Crypto|Cryptodome)\.Hash\.(MD5|SHA1|MD4)\.new$", q):
            self.add("SAST-CRYPTO-001", c, f"{q}() uses a broken hash algorithm.")

        # Weak ciphers / modes
        m = re.search(r"(?:Crypto|Cryptodome)\.Cipher\.(\w+)\.new$", q)
        if m and m.group(1) in WEAK_CIPHERS:
            self.add("SAST-CRYPTO-002", c, f"{m.group(1)} is a broken or weak cipher.")
        if re.search(r"algorithms\.(\w+)$", q) and q.rsplit(".", 1)[-1] in WEAK_CIPHERS:
            self.add("SAST-CRYPTO-002", c, f"{q.rsplit('.', 1)[-1]} is a broken or weak cipher.")
        if q.endswith("modes.ECB"):
            self.add("SAST-CRYPTO-002", c, "ECB mode leaks plaintext patterns.")
        for a in c.args:
            if (dotted(a) or "").endswith("MODE_ECB"):
                self.add("SAST-CRYPTO-002", c, "ECB mode leaks plaintext patterns.")

        # Key size
        size = kwarg(c, "key_size")
        if q.endswith(("rsa.generate_private_key", "dsa.generate_private_key")) and \
                isinstance(size, ast.Constant) and isinstance(size.value, int) and size.value < 2048:
            self.add("SAST-CRYPTO-005", c, f"{size.value}-bit key is too short.")
        if re.search(r"(RSA|DSA)\.generate$", q) and isinstance(first, ast.Constant) and \
                isinstance(first.value, int) and first.value < 2048:
            self.add("SAST-CRYPTO-005", c, f"{first.value}-bit key is too short.")

        # TLS verification
        if is_false(kwarg(c, "verify")) and (q.startswith(("requests", "httpx")) or attr in
                                             ("get", "post", "put", "patch", "delete", "request", "head")):
            self.add("SAST-CRYPTO-004", c, "verify=False disables TLS certificate validation.")
        if q in ("ssl._create_unverified_context",):
            self.add("SAST-CRYPTO-004", c, "An unverified SSL context disables certificate checks.")

        # Deserialisation
        if any(q == n or q.endswith("." + n) for n in (
                "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "dill.loads",
                "marshal.loads", "marshal.load", "jsonpickle.decode", "shelve.open",
                "yaml.unsafe_load", "pandas.read_pickle")):
            self.add("SAST-DESER-002", c, f"{q}() can execute arbitrary code on malicious input.")
        if attr == "recv_pyobj":
            self.add("SAST-DESER-002", c, "recv_pyobj() unpickles what the other side sent, which can execute code; use recv_json().")
        if q in ("yaml.load", "yaml.load_all"):
            loader = kwarg(c, "Loader") or (c.args[1] if len(c.args) > 1 else None)
            if loader is None or "Safe" not in (dotted(loader) or ""):
                self.add("SAST-DESER-002", c, "yaml.load() without SafeLoader can construct arbitrary objects.")

        # Eval / exec on non-literals
        if q in ("eval", "exec", "builtins.eval", "builtins.exec") and first is not None and \
                not isinstance(first, ast.Constant):
            self.add("SAST-CODE-002", c, f"{q}() is called with a dynamic expression.", Confidence.MEDIUM)

        # Shell
        if q.startswith("subprocess.") and is_true(kwarg(c, "shell")):
            conf = Confidence.LOW if isinstance(first, ast.Constant) else Confidence.MEDIUM
            self.add("SAST-CMDI-002", c, f"{q}(shell=True) runs the command through a shell.", conf,
                     sev=Severity.LOW if conf == Confidence.LOW else None)
        if q in ("os.system", "os.popen") and first is not None and not isinstance(first, ast.Constant):
            self.add("SAST-CMDI-002", c, f"{q}() runs a dynamically built shell command.", Confidence.MEDIUM)

        # SQL string building
        if attr in ("execute", "executemany", "raw") or q.endswith("sqlalchemy.text"):
            sql = first if first is not None else kwarg(c, "sql")
            from .dynamic_sql import Origins, non_constant
            if sql is not None and is_string_building(sql) and non_constant(sql) and self.origins(Origins).own(sql) is False:
                self.add("SAST-SQLI-002", c, "SQL is built with string formatting; use bound parameters.",
                         Confidence.MEDIUM)

        # Temp files, archives
        if q == "tempfile.mktemp":
            self.add("SAST-TEMP-001", c, "tempfile.mktemp() is vulnerable to race conditions.")
        if attr == "extractall" and kwarg(c, "filter") is None:
            self.add("SAST-PATH-002", c, "extractall() trusts member paths from the archive.", Confidence.LOW)

        # XML
        if q.startswith(("xml.dom.minidom.parse", "xml.sax.parse", "xml.dom.pulldom.parse",
                         "xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring",
                         "lxml.etree.parse", "lxml.etree.fromstring")):
            self.add("SAST-XXE-001", c, f"{q}() is not hardened against entity attacks; use defusedxml.",
                     Confidence.LOW, sev=Severity.MEDIUM)
        if q.endswith("etree.XMLParser") and is_true(kwarg(c, "resolve_entities")):
            self.add("SAST-XXE-001", c, "XMLParser(resolve_entities=True) enables XXE.")

        # App config
        if attr == "run" and is_true(kwarg(c, "debug")):
            self.add("SAST-CONF-001", c, "The app is started with debug=True.")
        host = kwarg(c, "host")
        if attr == "run" and isinstance(host, ast.Constant) and host.value == "0.0.0.0":
            self.add("SAST-CONF-002", c, "The server listens on all interfaces.", Confidence.MEDIUM)

        # A01: permissive file modes
        mode = c.args[1] if q in ("os.chmod", "os.fchmod", "os.lchmod") and len(c.args) > 1 else \
            (kwarg(c, "mode") if q in ("os.chmod", "os.makedirs", "os.mkdir", "os.open") else None)
        if q == "os.makedirs" and mode is None and len(c.args) > 1:
            mode = c.args[1]
        if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
            self.add("SAST-AUTHZ-002", c, f"{q}() with mode {oct(mode.value)} makes the file world-writable.")
        elif mode is not None and "S_IWOTH" in ast.unparse(mode):
            self.add("SAST-AUTHZ-002", c, f"{q}() grants write permission to every user.")
        if q == "os.umask" and isinstance(first, ast.Constant) and first.value == 0:
            self.add("SAST-AUTHZ-002", c, "os.umask(0) makes every new file world-writable.", Confidence.MEDIUM)

        # A08: mass assignment - Model(**request.json), .create(**request.POST), .update(**request.form)
        for kw in c.keywords:
            if kw.arg is None and _is_request_data(resolve(dotted(kw.value), self.m.aliases) or
                                                   dotted(getattr(kw.value, "func", kw.value)) or "", self.model):
                self.add("SAST-INTEG-004", c, "All request fields are passed as keyword arguments.")

        # CWE-330: a session or token cookie set from the clock
        if attr == "set_cookie" and len(c.args) >= 2 and isinstance(c.args[0], ast.Constant) and \
                isinstance(c.args[0].value, str) and SESSION_COOKIE.search(c.args[0].value):
            calls = {self.qn(n.func) or "" for n in ast.walk(c.args[1]) if isinstance(n, ast.Call)}
            if calls & CLOCK_CALLS and not any(RANDOM_CALL.search(q) for q in calls):
                self.add("SAST-SESS-001", c, f"The '{c.args[0].value}' cookie is set from the clock: anyone can guess "
                         "the next one. Use secrets.token_urlsafe().")

        # A04: saving an upload under the client's file name
        if attr == "save" and c.args:
            arg_src = ast.unparse(c.args[0])
            if ".filename" in arg_src and "secure_filename" not in arg_src:
                self.add("SAST-DESIGN-001", c, "The upload is saved using the client-supplied filename.")

        # A07: JWT decoded without verification
        if q.endswith("jwt.decode") or q == "jwt.decode":
            opts = kwarg(c, "options")
            src = ast.unparse(opts) if opts is not None else ""
            algs = kwarg(c, "algorithms")
            if is_false(kwarg(c, "verify")) or ("verify_signature" in src and "False" in src):
                self.add("SAST-AUTH-001", c, "jwt.decode() is called with signature verification disabled.")
            elif algs is not None and "none" in ast.unparse(algs).lower():
                self.add("SAST-AUTH-001", c, "The 'none' algorithm is accepted, so unsigned tokens pass.")
            elif algs is None and len(c.args) >= 2:
                self.add("SAST-JWT-001", c, "jwt.decode() is called without an algorithms list.", Confidence.LOW)
            elif algs is not None:
                names = ast.unparse(algs)
                if re.search(r"HS\d{3}", names) and re.search(r"(?:RS|ES|PS)\d{3}", names):
                    self.add("SAST-JWT-001", c, "The allowed algorithms mix HMAC and public-key algorithms "
                             "(algorithm confusion).")
            if re.search(r"['\"]verify_(?:aud|iss)['\"]\s*:\s*False", src):
                self.add("SAST-JWT-005", c, "jwt.decode() does not check the token's audience or issuer.", Confidence.MEDIUM)
        if q.endswith("jwt.encode") or q.endswith("jwt.decode") or q in ("jwt.encode", "jwt.decode"):
            key = c.args[1] if len(c.args) >= 2 else kwarg(c, "key")
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, bytes)) and key.value:
                self.add("SAST-JWT-002", key, "The JWT key is a string literal.")
            elif isinstance(key, ast.Call) and self.qn(key.func) in ("os.getenv", "os.environ.get") and len(key.args) >= 2 \
                    and isinstance(key.args[1], ast.Constant) and key.args[1].value:
                self.add("SAST-JWT-002", key, "The JWT key falls back to a literal when the variable is unset.",
                         Confidence.MEDIUM)
        if (q.endswith("jwt.encode") or q == "jwt.encode") and c.args and isinstance(c.args[0], ast.Dict):
            for k, v in zip(c.args[0].keys, c.args[0].values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and JWT_SENSITIVE.search(k.value):
                    self.add("SAST-JWT-003", k, f"'{k.value}' is put into the JWT payload, which anyone holding the "
                             "token can read.", Confidence.MEDIUM)
                if isinstance(k, ast.Constant) and k.value == "exp" and _long_timedelta(v):
                    self.add("SAST-JWT-004", v, "The token lifetime is longer than 30 days.")

        # A05: cookies without Secure/HttpOnly
        if attr == "set_cookie":
            for flag in ("secure", "httponly"):
                if is_false(kwarg(c, flag)):
                    self.add("SAST-CONF-004", c, f"set_cookie(..., {flag}=False).")

        # A02: obsolete TLS / SSL versions
        for n in [c.func, *c.args, *(kw.value for kw in c.keywords)]:
            name = dotted(n) or ""
            if re.search(r"PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)$|TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)$", name):
                self.add("SAST-CRYPTO-006", c, f"{name.rsplit('.', 1)[-1]} is obsolete and insecure.")
                break

        # A09: secrets written to logs
        if attr in LOG_METHODS and isinstance(c.func, ast.Attribute) and \
                LOGGER_NAME.search(dotted(c.func.value) or ""):
            for a in list(c.args) + [kw.value for kw in c.keywords]:
                hit = next((n for n in ast.walk(a) if isinstance(n, (ast.Name, ast.Attribute))
                            and SECRET_NAME.search((dotted(n) or "").rsplit(".", 1)[-1])), None)
                if hit is not None:
                    self.add("SAST-LOG-002", c, f"'{dotted(hit)}' is written to the log.", Confidence.MEDIUM)
                    break

        self._cwe_checks(c, q, attr, first)

        # Hard-coded credentials passed as keyword arguments
        for kw in c.keywords:
            if kw.arg and SECRET_NAME.search(kw.arg) and self._secret_literal(kw.value, kw.arg):
                self.add("SAST-SECRET-001", kw.value, f"Hard-coded value for '{kw.arg}'.", Confidence.MEDIUM)

        self.generic_visit(c)

    def _cwe_checks(self, c: ast.Call, q: str, attr: Optional[str], first):
        """Checks added for the Mend CWE list (v0.3)."""
        const = lambda n: isinstance(n, ast.Constant)
        bytes_lit = lambda n: isinstance(n, ast.Constant) and isinstance(n.value, (bytes, str))
        # CWE-1333: catastrophic backtracking in a literal pattern
        if q.startswith(("re.", "regex.")) and isinstance(first, ast.Constant) and isinstance(first.value, str) \
                and NESTED_QUANTIFIER.search(first.value):
            self.add("SAST-DOS-002", c, "Nested quantifier in the pattern can backtrack exponentially.", Confidence.MEDIUM)
        # CWE-377 / CWE-59: predictable names in shared temp directories
        if q in ("open", "io.open", "os.open", "codecs.open", "pathlib.Path") and isinstance(first, ast.Constant) \
                and isinstance(first.value, str) and first.value.startswith(("/tmp/", "/var/tmp/")):
            self.add("SAST-TEMP-001", c, f"Predictable file '{first.value}' in a shared temp directory; use tempfile.",
                     Confidence.MEDIUM)
        # CWE-322: SSH host keys
        if attr == "set_missing_host_key_policy" and first is not None and \
                re.search(r"(AutoAddPolicy|WarningPolicy)", ast.unparse(first)):
            self.add("SAST-CRYPTO-008", c, "Unknown SSH host keys are accepted automatically.")
        # CWE-319: cleartext protocols
        if q in ("ftplib.FTP", "telnetlib.Telnet", "poplib.POP3", "imaplib.IMAP4"):
            self.add("SAST-NET-001", c, f"{q} sends credentials and data in cleartext.", Confidence.MEDIUM)
        host = first.value if isinstance(first, ast.Constant) else None
        if q == "smtplib.SMTP" and not any("starttls" in ln for ln in self.m.lines) and \
                not (isinstance(host, str) and re.match(r"(?:localhost|127\.|::1$)", host)):
            self.add("SAST-NET-001", c, "SMTP without starttls() sends mail in cleartext.", Confidence.MEDIUM)
        url = first if first is not None else kwarg(c, "url")
        if (q.startswith(("requests.", "httpx.", "urllib.request.", "aiohttp.")) or attr in ("get", "post", "put", "request")) \
                and isinstance(url, ast.Constant) and isinstance(url.value, str):
            if re.match(r"(?:http|ftp)://(?!localhost\b|127\.|0\.0\.0\.0|\[::1\])", url.value):
                self.add("SAST-NET-001", c, "Request sent over plain HTTP.", Confidence.MEDIUM)
            if SECRET_QUERY.search(url.value):
                self.add("SAST-WEB-002", c, "A secret is placed in the URL query string.", Confidence.MEDIUM)
        params = kwarg(c, "params")
        if isinstance(params, ast.Dict) and attr in ("get", "head", "delete") and any(
                isinstance(k, ast.Constant) and SECRET_NAME.search(str(k.value)) for k in params.keys if k is not None):
            self.add("SAST-WEB-002", c, "A secret is sent as a GET query parameter.", Confidence.MEDIUM)
        # CWE-676: deprecated, dangerous APIs
        if q in ("ssl.wrap_socket", "os.tempnam", "os.tmpnam", "imp.load_source", "imp.load_module"):
            self.add("SAST-MEM-004", c, f"{q}() is deprecated and unsafe.", Confidence.MEDIUM)
        # CWE-538: the project folder served as static files
        root = kwarg(c, "directory") if q.endswith("StaticFiles") else \
            kwarg(c, "static_folder") if q.endswith(("Flask", "Blueprint")) else None
        if isinstance(root, ast.Constant) and str(root.value).rstrip("/") in (".", "..", "./", ""):
            self.add("SAST-CONF-009", c, "The project folder is served as static files.")
        # CWE-1004: cookies without HttpOnly (Secure is CONF-004)
        if attr == "set_cookie" and is_false(kwarg(c, "httponly")):
            self.add("SAST-CONF-007", c, "set_cookie(..., httponly=False).")
        # CWE-916: fast hashes / weak parameters for passwords
        if q.startswith("hashlib.") and q not in ("hashlib.scrypt", "hashlib.pbkdf2_hmac") and any(PASSWORD_NAME.search(ast.unparse(a)) for a in c.args):
            self.add("SAST-CRYPTO-013", c, f"Password hashed with {q}(); use argon2/bcrypt/scrypt.")
        if q == "hashlib.pbkdf2_hmac":
            it = c.args[3] if len(c.args) > 3 else kwarg(c, "iterations")
            if isinstance(it, ast.Constant) and isinstance(it.value, int) and it.value < 10000:
                self.add("SAST-CRYPTO-013", c, f"PBKDF2 with only {it.value} iterations.")
        if q.endswith("bcrypt.gensalt"):
            r = first if first is not None else kwarg(c, "rounds")
            if isinstance(r, ast.Constant) and isinstance(r.value, int) and r.value < 10:
                self.add("SAST-CRYPTO-013", c, f"bcrypt cost {r.value} is too low.")
        # CWE-321 / CWE-1204: literal keys and IVs
        m = re.search(r"(?:Crypto|Cryptodome)\.Cipher\.(\w+)\.new$", q)
        if m:
            if bytes_lit(first):
                self.add("SAST-CRYPTO-007", c, "Literal encryption key.")
            iv = kwarg(c, "iv") or kwarg(c, "nonce") or (c.args[2] if len(c.args) > 2 else None)
            if iv is not None and (bytes_lit(iv) or (isinstance(iv, ast.BinOp) and bytes_lit(iv.left))):
                self.add("SAST-CRYPTO-012", c, "Constant IV/nonce.")
        if q.endswith(("fernet.Fernet", "Fernet")) and bytes_lit(first):
            self.add("SAST-CRYPTO-007", c, "Literal Fernet key.")
        if re.search(r"modes\.(?:CBC|CTR|OFB|CFB|GCM)$", q) and first is not None and \
                (bytes_lit(first) or (isinstance(first, ast.BinOp) and bytes_lit(first.left))):
            self.add("SAST-CRYPTO-012", c, "Constant IV/nonce.")
        if re.search(r"algorithms\.AES$", q) and bytes_lit(first):
            self.add("SAST-CRYPTO-007", c, "Literal encryption key.")
        # CWE-780: RSA encryption without OAEP
        if re.search(r"(?:Crypto|Cryptodome)\.Cipher\.PKCS1_v1_5\.new$", q):
            self.add("SAST-CRYPTO-011", c, "RSA PKCS#1 v1.5 encryption; use PKCS1_OAEP.")
        if attr == "encrypt" and any("PKCS1v15" in ast.unparse(a) for a in c.args):
            self.add("SAST-CRYPTO-011", c, "RSA PKCS#1 v1.5 encryption; use padding.OAEP.")
        # CWE-335: constant seeds
        if q in ("random.seed", "random.Random", "numpy.random.seed") and const(first):
            self.add("SAST-CRYPTO-010", c, "Random generator seeded with a constant.", Confidence.LOW, Severity.LOW)
        # CWE-776: entity expansion
        if q.endswith("etree.XMLParser") and is_true(kwarg(c, "huge_tree")):
            self.add("SAST-XXE-002", c, "huge_tree=True removes entity-expansion limits.")
        # CWE-943: $where in a literal query
        if attr in ("find", "find_one", "update_one", "update_many", "delete_many", "count_documents") and \
                isinstance(first, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "$where" for k in first.keys):
            self.add("SAST-NOSQL-001", c, "$where runs JavaScript inside MongoDB.", Confidence.MEDIUM)
        # CWE-472: security-relevant values read from the client
        if attr in ("get", "getlist") and isinstance(c.func, ast.Attribute) and isinstance(first, ast.Constant) and \
                _is_request_data(self.qn(c.func.value), self.model) and SENSITIVE_PARAM.fullmatch(str(first.value)):
            self.add("SAST-DESIGN-003", c, f"'{first.value}' is taken from the request; look it up server-side.",
                     Confidence.MEDIUM)

    def visit_Subscript(self, node: ast.Subscript):
        if isinstance(node.slice, ast.Constant) and _is_request_data(self.qn(node.value), self.model) and \
                SENSITIVE_PARAM.fullmatch(str(node.slice.value)):
            self.add("SAST-DESIGN-003", node, f"'{node.slice.value}' is taken from the request; look it up server-side.",
                     Confidence.MEDIUM)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        # CWE-208: secrets compared with == (timing side channel)
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left, right = node.left, node.comparators[0]
            names = [(dotted(x) or "").rsplit(".", 1)[-1] for x in (left, right)]
            if any(TIMING_NAME.search(n) for n in names) and not any(
                    isinstance(x, ast.Constant) for x in (left, right)):
                self.add("SAST-CRYPTO-014", node, "Secret compared with ==; use hmac.compare_digest().", Confidence.LOW)
        self.generic_visit(node)

    # -- assignments -------------------------------------------------------------------------

    def _secret_literal(self, v, name: str = "") -> bool:
        if not (isinstance(v, ast.Constant) and isinstance(v.value, str)):
            return False
        val = v.value.strip()
        if names_something_else(name) or not_a_literal(name, val):
            return False
        return len(val) >= 4 and not PLACEHOLDER.match(val) and " " not in val and \
            not (name and val.lower().startswith(name.lower()))

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            name = (dotted(target) or "").rsplit(".", 1)[-1]
            if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
                name = str(target.slice.value)
            self._check_named_value(name, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self._check_named_value((dotted(node.target) or "").rsplit(".", 1)[-1], node.value, node)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and JWT_SETTING.search(k.value):
                self._check_named_value(k.value, v, v)
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and SECRET_NAME.search(k.value) \
                    and self._secret_literal(v, k.value):
                self.add("SAST-SECRET-001", v, f"Hard-coded value for '{k.value}'.", Confidence.MEDIUM)
        self.generic_visit(node)

    def _check_named_value(self, name: str, value: ast.expr, node: ast.AST):
        if not name:
            return
        if JWT_SETTING.search(name):
            if isinstance(value, ast.Constant) and value.value is False and "EXPIRES" in name.upper():
                self.add("SAST-JWT-004", node, f"{name} = False: tokens never expire.")
            elif _long_timedelta(value):
                self.add("SAST-JWT-004", node, f"{name} is longer than 30 days.")
            elif isinstance(value, ast.Constant) and isinstance(value.value, str) and "KEY" in name.upper() and \
                    self._secret_literal(value, name):
                self.add("SAST-JWT-002", node, f"{name} is a string literal.")
        if SECRET_NAME.search(name) and self._secret_literal(value, name):
            self.add("SAST-SECRET-001", node, f"Hard-coded value assigned to '{name}'.")
        if PASSWORD_NAME.search(name) and isinstance(value, ast.Call) and self.qn(value.func) == "getpass.getpass":
            self.add("SAST-MEM-012", node, "The password stays in an immutable str until garbage collection; keep it "
                     "short-lived or use a bytearray you can clear.", Confidence.LOW, Severity.LOW)
        if (dotted(value) or "").endswith("CERT_NONE"):
            self.add("SAST-CRYPTO-004", node, "ssl.CERT_NONE disables certificate validation.")
        if name in ("CORS_ORIGIN_ALLOW_ALL", "CORS_ALLOW_ALL_ORIGINS") and is_true(value):
            self.add("SAST-CONF-003", node, "CORS allows every origin.")
        if name == "DEBUG" and is_true(value):
            self.add("SAST-CONF-001", node, "DEBUG = True.", Confidence.MEDIUM)
        if name == "X_FRAME_OPTIONS" and isinstance(value, ast.Constant) and \
                str(value.value).upper() not in ("DENY", "SAMEORIGIN"):
            self.add("SAST-HDR-001", node, f"X_FRAME_OPTIONS = {value.value!r} lets other sites frame these pages.")
        if name in ("SECURE_CONTENT_TYPE_NOSNIFF", "SECURE_BROWSER_XSS_FILTER") and is_false(value):
            self.add("SAST-HDR-002", node, f"{name} = False.", Confidence.MEDIUM)
        if name in ("DATA_UPLOAD_MAX_MEMORY_SIZE", "DATA_UPLOAD_MAX_NUMBER_FIELDS") and \
                isinstance(value, ast.Constant) and value.value is None:
            self.add("SAST-DOS-003", node, f"{name} = None removes the request size limit.", Confidence.HIGH)
        if name in ("WTF_CSRF_ENABLED", "CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT") and is_false(value):
            self.add("SAST-AUTHZ-001", node, f"{name} = False disables CSRF protection.")
        if name in ("SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "REMEMBER_COOKIE_SECURE") and is_false(value):
            self.add("SAST-CONF-004", node, f"{name} = False.")
        if name in ("SESSION_COOKIE_HTTPONLY", "REMEMBER_COOKIE_HTTPONLY", "CSRF_COOKIE_HTTPONLY") and is_false(value):
            self.add("SAST-CONF-007", node, f"{name} = False.")
        if name == "check_hostname" and is_false(value):
            self.add("SAST-CRYPTO-015", node, "check_hostname = False accepts certificates for any host.")
        if name == "PASSWORD_HASHERS" and isinstance(value, (ast.List, ast.Tuple)) and value.elts and \
                isinstance(value.elts[0], ast.Constant) and re.search(r"(MD5|SHA1|Unsalted|Crypt)PasswordHasher", str(value.elts[0].value)):
            self.add("SAST-CRYPTO-013", node, "The default Django password hasher is a fast hash.")
        if name == "AUTH_PASSWORD_VALIDATORS" and isinstance(value, ast.List) and not value.elts:
            self.add("SAST-AUTH-002", node, "Django password validation is disabled (empty validator list).")
        if (dotted(value) or "").endswith(("PROTOCOL_SSLv3", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1",
                                           "TLSVersion.TLSv1", "TLSVersion.TLSv1_1")):
            self.add("SAST-CRYPTO-006", node, f"{dotted(value)} allows an obsolete protocol version.")
        context = name + " " + " ".join(self.func_stack[-1:])
        if SECURITY_NAME.search(context):
            for sub in ast.walk(value):
                if isinstance(sub, ast.Call):
                    q = self.qn(sub.func)
                    if q.startswith("random.") and q.split(".")[-1] in (
                            "random", "randint", "choice", "choices", "randrange", "getrandbits",
                            "sample", "uniform"):
                        self.add("SAST-CRYPTO-003", sub, f"{q}() is predictable; use the secrets module.")
                        break
