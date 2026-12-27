"""Python taint engine v2: a worklist dataflow solver over the IL control-flow graph.

Select it with ``opensast scan --engine python=v2``. It answers the same question as the v1
tree walker in ``python_analyzer`` (which values are attacker-controlled at each point of a
function, and do any reach a sink) but computes it differently:

1. The function body is lowered to the IL (``opensast.ir.lower_python``): flat
   three-address instructions in basic blocks joined by control-flow edges.
2. Each block gets an *in-state* mapping ``variable -> Taint``. A worklist repeatedly takes
   a block, applies its instructions to a copy of the in-state (the *transfer function*)
   and joins the result into every successor's in-state. A successor whose in-state changed
   goes back on the worklist. When nothing changes any more the states are a fixpoint: they
   hold for every path through the function, however many times loops run.
3. One final pass over the blocks, each from its fixpoint in-state, reports sink hits and
   the return value. Reporting only then means each hit is seen once, with final facts.

While it solves taint, the same pass also propagates **constants** (``num = 86``,
``guess = "ABC"[1]``) and uses them to decide conditions. A branch whose condition is a
known constant (``if 7 * 42 - num > 200``, ``match guess: case 'A'``) only follows the edge
that can be taken, so code on the other side is never analysed. Edges also carry what a
check proves: past ``if "../" in name: return`` the name is safe for file paths. Containers
are tracked per constant key (``d["safe"]`` stays clean when ``d["user"]`` is tainted), and
lists of known length per index.

What that buys over v1:

* loops run to a real fixpoint (v1 walks a loop body twice);
* code after ``return``/``break``/``continue``/``raise`` is not analysed, and a variable
  tainted only on a path that returned does not leak into the code below it;
* ``except`` handlers see the state at any point of the ``try`` body;
* comprehension variables are scoped.

The meaning of sources, sinks, sanitisers and function summaries is unchanged: this class
reuses ``FunctionAnalysis.call_effect`` and the rest of the v1 sink logic, so both engines
read the same tables in ``python_rules``. Cross-function flow still uses v1's summaries;
the call graph that replaces them is the next step of the rebuild.
"""
from __future__ import annotations

import ast
import heapq
import operator
import re
from typing import Dict, Optional, Tuple

from ..ir import il
from ..ir.lower_python import lower_body
from dataclasses import replace

from .. import rules
from ..models import Confidence
from ..record import TESTED
from .checks import HANDLER, SUPER, Checks
from .python_analyzer import (UNRESOLVED, Env, FunctionAnalysis, Taint, dotted, is_string_building, merge,
                              resolve)

MAX_VISITS_PER_BLOCK = 60     # safety net; the join is monotone, so real code converges far sooner
MAX_CONST_LEN = 10_000        # longest string or sequence the constant folder will build

_NO = object()                # "not a known constant"


# the start of an address that already says which host it leads to: this one, or a named one
_HOST_FIXED = re.compile(r"/[\w.~%-]|(?:https?:)?//[^/?#\\]+[/?#]", re.I)
# Sinks whose result is still the input text (a format string, a logged value, a regex
# pattern), or a number. A call matching any other sink returns its own output.
PASS_THROUGH_SINKS = {"fmt", "log", "header", "regex", "dos", "alloc", "xss", "redirect"}


class _Response:
    """Marks a variable that holds a framework response object (make_response(), Response(),
    redirect()): returning it from a view is not returning an HTML string. Kept with the
    constants so it follows the same paths and joins."""
    def __repr__(self):
        return "<response object>"


RESPONSE = _Response()
_BINOPS = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": operator.truediv,
           "//": operator.floordiv, "%": operator.mod, "**": operator.pow, "|": operator.or_,
           "&": operator.and_, "^": operator.xor, "<<": operator.lshift, ">>": operator.rshift}
_CMPS = {"==": operator.eq, "!=": operator.ne, "<": operator.lt, "<=": operator.le, ">": operator.gt,
         ">=": operator.ge, "is": operator.is_, "is not": operator.is_not,
         "in": lambda a, b: a in b, "not in": lambda a, b: a not in b}
_CONST_TYPES = (str, bytes, int, float, bool, type(None), tuple)
_PURE_CALLS = {"len": len, "str": str, "int": int, "bool": bool, "abs": abs}
_PURE_METHODS = {"lower", "upper", "strip", "lstrip", "rstrip", "startswith", "endswith", "replace",
                 "find", "count", "isdigit", "isalnum", "title"}

# Substrings whose absence, once checked, makes a value safe for these sink categories.
GUARD_SUBSTRINGS = {"..": {"path"}, "../": {"path"}, "..\\": {"path"}, "'": {"xpath"}, '"': {"xpath"}}
NORMALISING_CALLS = ("resolve", "realpath", "abspath", "normpath")
CONTAINMENT_CHECKS = ("startswith", "is_relative_to")
NORMALISING_TEXT = ("lower", "upper", "strip", "casefold")      # x.lower() is still "about" x
# functions that raise or exit, so code after them does not run (when they fail a check, the rest passed it)
NEVER_RETURN = {"flask.abort", "werkzeug.exceptions.abort", "quart.abort", "bottle.abort", "flask_restful.abort",
                "flask_restx.abort", "flask_smorest.abort", "sys.exit", "os._exit", "os.abort"}
CHARCLASS_CHECKS = ("isalnum", "isdigit", "isdecimal", "isnumeric", "isalpha")
# Methods that put their argument into the object they are called on.
MUTATORS = {"append", "appendleft", "extend", "insert", "add", "update", "setdefault", "write", "writelines"}
# Outbound HTTP clients: a local `req = requests.get(...)` is a response, not the user's request.
CLIENT_PREFIXES = ("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.", "http.client.")
CLIENT_RECEIVER = re.compile(r"(?:^|\.)(?:\w*session|\w*client|http\w*|s)$", re.I)
CLIENT_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "send", "urlopen", "fetch"}


def _same(a, b) -> bool:
    return type(a) is type(b) and a == b


def _fold(fn, *args):
    try:
        v = fn(*args)
    except Exception:
        return _NO
    if not isinstance(v, _CONST_TYPES) or (isinstance(v, (str, bytes, tuple)) and len(v) > MAX_CONST_LEN):
        return _NO
    return v


def _safe_binop(op, a, b):
    if op == "**" and not (isinstance(b, int) and 0 <= b <= 64 and isinstance(a, (int, float)) and abs(a) < 2 ** 32):
        return _NO
    if op == "*" and isinstance(a, (str, bytes, tuple)) and isinstance(b, int) and len(a) * b > MAX_CONST_LEN:
        return _NO
    if op == "*" and isinstance(b, (str, bytes, tuple)) and isinstance(a, int) and len(b) * a > MAX_CONST_LEN:
        return _NO
    if op in ("<<",) and isinstance(b, int) and b > 64:
        return _NO
    f = _BINOPS.get(op)
    return _fold(f, a, b) if f else _NO


def key_name(path: str, key: tuple) -> str:
    """Env key of one constant-keyed slot of a container: ``d[('user',)]``."""
    return f"{path}[{key!r}]"


def slot_parent(name: str) -> str:
    """The container a slot key belongs to: ``d`` for ``d[('user',)]``."""
    return name[:name.rindex("[(")]


# A call that looks like it judges its argument: is_allowed(x), name_ok($n), validatePath(p), ALLOWED.has(x), isset($map[$x]).
_TEST_NAME = re.compile(r"(?:^|_)(?:is|has|known|in_array|isset)(?:_|$|(?=[A-Z]))|(?:_ok|Ok|OK)$|(?i:valid|allow|permit|safe|legal|trust|"
                        r"whitelist|verif|check(?!out|box|sum|point|ed$)|contain(?!er)|includes$|within|inside|match|starts_?with|"
                        r"ends_?with|exists$|index_?of|^test$)")
_TEST_NOT = re.compile(r"^(?:is_?(?:null|array|string|object|file|dir|directory|link|readable|writable|empty|blank|present|undefined|"
                       r"none|nan|numeric|int|integer|bool|uploaded_file|instance|resource|callable|regular_?file)|isinstance|"
                       r"has_?(?:next|text|length)|(?:file|function|method|class|property)_exists|exists)$", re.I)
_THROWS_NAME = re.compile(r"(?:must|require)(?=_|[A-Z])|(?i:valid(?!ity)(?<!invalid)|check(?!out|box|sum|point)|ensure|assert|verif|guard|"
                          r"reject|deny)")
MANY_ELEMENTS = 400              # a larger list or dict display is not tracked element by element
MEMBERSHIP = ("isset", "array_key_exists")


def _explains(t: Taint) -> tuple:
    """Which of two equally tainted paths to show: one that skips the tests first, then the longer one."""
    return -sum(1 for s in t.steps if s.message.startswith(TESTED)), len(t.steps)


def _sig(t: Optional[Taint]):
    """What the fixpoint compares: trace steps differ between iterations but do not matter."""
    return None if t is None else (t.sanitized, t.confidence)


def join_into(states: Dict[int, Env], block: il.BasicBlock, out: Env) -> bool:
    """Join ``out`` into the in-state of ``block``; True if that in-state changed.

    A variable is tainted after the join if it is tainted on either path, and sanitised only
    for the sink categories both paths sanitised. A key that is present-but-clean on one path
    only (``obj.attr = "constant"``) is dropped, so reads fall back to the taint of ``obj``.
    """
    old = states.get(id(block))
    if old is None:
        states[id(block)] = {k: v for k, v in out.items()}
        return True
    if old.keys() == out.keys() and all(map(operator.is_, old.values(), map(out.__getitem__, old))):
        return False                          # nothing happened on this path: the usual case in a long function
    changed = False
    new: Env = {}
    for k, a in old.items():
        if k not in out and k.startswith(SUPER):
            changed = True            # not checked on this path
            continue
        if k not in out and a is not None and "[(" in k:
            whole = out.get(slot_parent(k))      # this path never split the slot off: it holds
            if whole is not None:                # whatever the whole container holds there
                m = merge(a, whole)
                new[k] = m
                changed = changed or _sig(m) != _sig(a)
                continue
        if k in out:
            b = out[k]
            if a is b:                # unchanged on this path: the common case
                new[k] = a
                continue
            m = merge(a, b)
            if a is not None and b is not None and _sig(a) == _sig(b) and len(b.steps) != len(a.steps) and \
                    _explains(b) > _explains(a):
                m = merge(b, a)       # equally tainted: keep the path that explains more
            new[k] = m
            if _sig(m) != _sig(a):
                changed = True
        elif a is not None:
            new[k] = a
        elif "." in k or "[" in k:
            changed = True            # the known-clean fact about an attribute or key is lost
    for k, v in out.items():
        if k not in old and v is not None and not k.startswith(SUPER):
            whole = old.get(slot_parent(k)) if "[(" in k else None
            new[k] = merge(v, whole) if whole is not None else v
            changed = True
    states[id(block)] = new
    return changed


def join_consts(cstates: Dict[int, dict], block: il.BasicBlock, out: dict) -> bool:
    """A variable stays a constant after a join only if it has the same value on both paths."""
    old = cstates.get(id(block))
    if old is None:
        cstates[id(block)] = dict(out)
        return True
    new = {k: v for k, v in old.items() if k in out and _same(out[k], v)}
    if len(new) != len(old):
        cstates[id(block)] = new
        return True
    return False


def dict_names(body) -> set:
    """Names these statements bind to dict displays, and to nothing else."""
    yes, no = set(), set()
    for n in body:
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            is_dict = isinstance(n.value, (ast.Dict, ast.DictComp))
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Name):
                    (yes if is_dict else no).add(t.id)
    return yes - no


_BUILT = "sqlalchemy.<statement>"
_SQL_PARTS = frozenset("""select insert update delete and_ or_ not_ union union_all exists case cast desc asc distinct tuple_ literal extract
    lateral intersect except_ nullslast nulls_last nullsfirst nulls_first between aliased over join outerjoin""".split())


class FunctionAnalysisV2(Checks, FunctionAnalysis):
    """Taint analysis of one function body over its CFG. Same interface as FunctionAnalysis:
    ``run()`` fills ``hits`` and ``return_taint``."""

    ONE_PASS = True                              # a summary of a function without loops needs one pass over it

    def __init__(self, project, module, body, env: Env, summary_mode: bool, is_route: bool = False,
                 cls: Optional[str] = None, name: str = "<module>"):
        super().__init__(project, module, body, env, summary_mode, is_route, cls)
        self.name = name
        self.reporting = False
        self.fn: Optional[il.FunctionIL] = None
        self.converged = True
        self.cur: Optional[il.Instr] = None      # the call instruction being applied
        self.exit_env: Env = {}                  # the state when the function returns
        # the state at the end on the paths that carry on (not ended by exit(): stops_here)
        self.fallthrough_env: Env = {}
        self.fallthrough_consts: dict = {}
        # True once a field of an object is tracked; until then assignments skip the field copy
        self.has_fields = any("." in k for k in env)
        self.has_keys = False                    # True once a container slot is tracked
        self.consts: dict = {}                   # variable -> known constant value
        self.super_taint: Dict[str, Taint] = {}  # PHP: what a superglobal's entry held when it was read
        self.obj_class: Dict[str, str] = {}      # variable -> client class it was built from (requests.Session)
        self.not_request: set = set()            # local names that hold an outbound HTTP response
        self.normalised: set = set()             # local names that only hold resolve()d / realpath()s
        self.params: tuple = ()                  # the function's parameters (set for summary runs)
        self.before_check: Dict[str, Taint] = {}   # this block's values from before a helper that throws passed them
        self.proofs: Dict[Optional[bool], frozenset] = {}      # what each way out proves about prove_for (checks.py)
        self._facts_depth = 0
        self.param_calls: Dict[Tuple[int, int], Taint] = {}   # (parameter k, argument i) -> what k is called with

    # -- driver ------------------------------------------------------------------------------

    def lower(self) -> il.FunctionIL:
        """This function's IL (lowered once per body and cached on the project)."""
        cache = self.p._il_cache
        fn = cache.get(id(self.body))
        if fn is None:
            fn = cache[id(self.body)] = lower_body(self.name, self.body)
        return fn

    def run(self):
        fn = self.fn = self.lower()
        self.scan_locals()
        bare = self.bare_tests()
        states: Dict[int, Env] = {id(fn.entry): dict(self.env)}
        cstates: Dict[int, dict] = {id(fn.entry): dict(getattr(self, "initial_consts", {}))}
        by_id = {b.id: b for b in fn.blocks}
        work, queued = [fn.entry.id], {fn.entry.id}
        visits: Dict[int, int] = {}
        # Without a loop every block is reached once, with its final state: a summary run can report in that same pass.
        # The run that reports findings keeps two passes; its checks look at what the whole function does.
        once = self.ONE_PASS and self.summary_mode and all(s.id > b.id for b in fn.blocks for s in b.succs)
        self.reporting = once
        while work:
            b = by_id[heapq.heappop(work)]       # lowest id first = reverse post-order
            queued.discard(b.id)
            visits[b.id] = visits.get(b.id, 0) + 1
            if visits[b.id] > MAX_VISITS_PER_BLOCK:
                self.converged = False
                continue
            self.env, self.consts, self.before_check = dict(states[id(b)]), dict(cstates[id(b)]), {}
            for ins in b.instrs:
                self.step_over(ins)
                self.after_call(ins)
                if id(ins) in bare:
                    self.note_test(self.call_of(ins))
            if once and self.prove_for is not None and fn.exit in b.succs:
                self.note_exit(b)
            for s, env, consts in self.out_edges(b):
                changed = join_into(states, s, env)
                changed = join_consts(cstates, s, consts) or changed
                if changed and s.id not in queued:
                    queued.add(s.id)
                    heapq.heappush(work, s.id)

        self.exit_env = states.get(id(fn.exit), {})
        if once:
            return self
        self.reporting = True
        self.return_taint = None
        ft: Dict[int, Env] = {}
        ftc: Dict[int, dict] = {}
        for b in fn.blocks:
            if id(b) in states:
                self.env, self.consts, self.before_check = dict(states[id(b)]), dict(cstates[id(b)]), {}
                for ins in b.instrs:
                    self.step_over(ins)
                    self.after_call(ins)
                    if id(ins) in bare:
                        self.note_test(self.call_of(ins))
                if self.prove_for is not None and fn.exit in b.succs:
                    self.note_exit(b)
                if fn.exit in b.succs and not self.stops_here(b):
                    for s, env, consts in self.out_edges(b):
                        if s is fn.exit:
                            join_into(ft, s, env)
                            join_consts(ftc, s, consts)
        self.fallthrough_env = ft.get(id(fn.exit), {})
        self.fallthrough_consts = ftc.get(id(fn.exit), {})
        return self

    def stops_here(self, b: il.BasicBlock) -> bool:
        """True when ``b`` ends the whole run, not just this function (PHP's ``exit``)."""
        return False

    def ends_here(self, b: il.BasicBlock) -> bool:
        """True when the last thing ``b`` does is a call that never returns: ``abort(400)``."""
        last = b.instrs[-1] if b.instrs else None
        if not isinstance(last, il.Call) or not last.name:
            return False
        q = resolve(last.name, self.m.aliases) or ""
        return q in NEVER_RETURN or q in ("exit", "quit") and q not in self.m.funcs

    # -- edges -------------------------------------------------------------------------------

    def out_edges(self, b: il.BasicBlock):
        for s, env, consts in self._out_edges(b):
            if self.before_check and s.note in HANDLER:
                env = {**env, **self.before_check}
            yield s, env, consts

    def _out_edges(self, b: il.BasicBlock):
        """(successor, state on that edge, constants on that edge) for each edge that can be
        taken. A branch on a known constant takes one side only; a branch on a check refines
        the state on the side where the check passed."""
        last = b.instrs[-1] if b.instrs else None
        if self.ends_here(b):                    # only an enclosing try sees what happens next
            for s in b.succs:
                if s.note in ("exception dispatch", "except", "catch"):
                    yield s, self.env, self.consts
            return
        if not isinstance(last, il.Branch) or (last.on_true is None and last.on_false is None):
            for s in b.succs:
                yield s, self.env, self.consts
            return
        known = self.cval(last.cond)
        facts = self.facts_of(last.cond)
        self.note_unread(last.cond, {var for _, var, _ in facts})
        for s in b.succs:
            sides = [side for side, target in ((True, last.on_true), (False, last.on_false)) if target is s]
            if not sides or len(sides) == 2:     # handler edge, or both sides lead here
                yield s, self.env, self.consts
                continue
            side = sides[0]
            if known is not _NO and bool(known) != side:
                continue                         # this side is never taken
            env, consts = self.env, self.consts
            for good_side, var, action in facts:
                if good_side != side:
                    continue
                if env is self.env:
                    env, consts = dict(env), dict(consts)
                kind, arg = action
                by = ("a check in an if condition", self.m.path, getattr(last, "line", 0))
                split = kind == "sanitize" and var not in env and "[(" in var
                if kind == "sanitize" and var not in env and var.startswith(SUPER) and var in self.super_taint:
                    env[var] = self.super_taint[var].sanitize(arg, by)
                    continue
                if split and env.get(slot_parent(var)) is not None:
                    env[var] = env[slot_parent(var)].sanitize(arg, by)   # the slot, split off
                    self.has_keys = True
                elif kind == "sanitize" and env.get(var) is not None:
                    env[var] = env[var].sanitize(arg, by)
                elif kind == "const":
                    env[var] = None
                    consts[var] = arg
                elif kind == "clean":
                    env[var] = None
            yield s, env, consts

    # -- checks nobody could read ------------------------------------------------------------

    def bare_tests(self) -> set:
        """Calls written as a statement whose name says they throw when the value is bad: ``assertInside(path)``."""
        found = self.fn.__dict__.get("_bare_tests")
        if found is None:
            calls = [i for i in self.fn.instructions() for c in (self.call_of(i),)
                     if c is not None and _THROWS_NAME.search(c.method or c.name or "")]
            used = {o.name for i in self.fn.instructions() for o in i.uses() if isinstance(o, il.Var)} if calls else set()
            found = self.fn.__dict__["_bare_tests"] = {id(i) for i in calls if i.dst not in used}
        return found

    @staticmethod
    def call_of(ins) -> Optional[il.Call]:
        """The call an instruction is, or stands for (a helper whose body was lowered in place)."""
        return ins if isinstance(ins, il.Call) else ins.inlined if isinstance(ins, il.Build) else None

    def note_test(self, call: il.Call, known=()):
        """Leave a step on each tainted argument: the engine saw a test it cannot judge, and the finding has to say so."""
        name = (call.method or (call.name or "").rsplit(".", 1)[-1]).lstrip("\\")
        subjects = list(call.args)
        if call.receiver is not None and self.val(call.receiver) is not None:
            subjects.append(call.receiver)       # name.matches(PATTERN)
        for op in subjects:
            var = self.root(op)
            if var is None and isinstance(op, il.Var) and op.is_temp:
                d = self.fn.defs.get(op.name)
                if isinstance(d, il.LoadSub) and self.val(d.obj) is None:
                    var = self.root(d.index)     # isset($allowed[$x])
            elif name in MEMBERSHIP[:1]:
                continue                         # isset($x) only asks whether there is a value
            t = self.env.get(var) if var and var not in known else None
            if t is not None and not any(s.message.startswith(TESTED) for s in t.steps):
                self.env[var] = t.step(self.ts(call.node, f"{TESTED}{name}()"))

    def note_unread(self, cond, known: set):
        """The tests in a condition that proved nothing about the value they look at."""
        todo, left = [cond], 40
        while todo and left:
            op, left = todo.pop(), left - 1
            if not isinstance(op, il.Var):
                continue
            d = self.fn.defs.get(op.name)
            if d is None and not op.is_temp:     # const ok = isAllowed(x); if (!ok) return
                srcs = [i.src for i in self.fn.assigns(op.name)]
                if len(srcs) == 1 and isinstance(srcs[0], il.Var) and srcs[0].is_temp:
                    todo.append(srcs[0])
            elif isinstance(d, il.UnaryOp):
                todo.append(d.operand)
            elif isinstance(d, il.Compare):
                todo += [o for o in d.operands if isinstance(o, il.Var) and o.is_temp]
            elif self.call_of(d) is not None:
                call = self.call_of(d)
                name = call.method or (call.name or "").rsplit(".", 1)[-1]
                if call.node is not None and _TEST_NAME.search(name) and not _TEST_NOT.match(name):
                    self.note_test(call, known)
            elif isinstance(d, il.Build) and d.kind in ("and", "or"):
                todo += d.parts

    def root(self, op) -> Optional[str]:
        """The source variable a check is about: ``x`` for ``x``, ``str(x)`` or ``x.lower()``."""
        for _ in range(4):
            if not isinstance(op, il.Var):
                return None
            if not op.is_temp:
                return op.name
            d = self.fn.defs.get(op.name)
            if isinstance(d, il.Call) and d.name in ("str", "os.fspath") and len(d.args) == 1:
                op = d.args[0]
            elif isinstance(d, il.Call) and d.receiver is not None and not d.args and \
                    d.method in NORMALISING_TEXT:
                op = d.receiver
            else:
                return None
        return None

    def guard_facts(self, cond, good: bool = True):
        """What a condition proves on the side where it holds (``good=True``) or fails:
        a list of (side, variable, action)."""
        if not isinstance(cond, il.Var) or not cond.is_temp:
            return []
        d = self.fn.defs.get(cond.name)
        if isinstance(d, il.UnaryOp) and d.op == "not":
            return [(not side, v, a) for side, v, a in self.facts_of(d.operand)]
        if isinstance(d, il.Build) and d.kind in ("or", "and"):
            # `a or b` is false only if both are; `a and b` is true only if both are
            side = d.kind == "and"
            facts = [self.facts_of(part) for part in d.parts]     # once each: a || b || c ... nests as deep as it is long
            return [f for part in facts for f in part if f[0] == side] + self.either_proves(d.parts, facts, not side)
        out = []
        if isinstance(d, il.Compare) and len(d.ops) == 1:
            op, (a, b) = d.ops[0], d.operands
            ca, cb = self.cval(a), self.cval(b)
            host = self.url_part(a)
            if host is not None and ((op in ("in", "not in") and cb is not _NO and not isinstance(cb, str)) or
                                     (op in ("==", "!=") and isinstance(cb, str))):
                # urlparse(u).netloc in allowed_hosts: u is safe to redirect to or fetch
                out.append((op in ("in", "=="), host, ("sanitize", {"redirect", "ssrf"})))
            elif op in ("in", "not in") and isinstance(ca, str) and ca in GUARD_SUBSTRINGS:
                var = self.root(b)
                if var:                          # `".." in x`: safe where it is false
                    out.append((op == "not in", var, ("sanitize", GUARD_SUBSTRINGS[ca])))
            elif op in ("in", "not in") and isinstance(a, il.Var) and not a.is_temp and \
                    ((cb is not _NO and not isinstance(cb, str)) or (cb is _NO and isinstance(b, il.Var) and self.val(b) is None)):
                # allow-list: `x in ("a", "b")`, or `x in KNOWN_USERS` for any collection that holds
                # no untrusted data. Where it holds, x equals one of the collection's own values.
                out.append((op == "in", a.name, ("clean", None)))
            elif op in ("==", "!="):
                var, value = (a.name, cb) if isinstance(a, il.Var) and not a.is_temp and cb is not _NO else \
                    ((b.name, ca) if isinstance(b, il.Var) and not b.is_temp and ca is not _NO else (None, None))
                if var:
                    out.append((op == "==", var, ("const", value)))
        elif isinstance(d, il.Call) and d.receiver is not None and d.method:
            method = d.method
            var = self.root(d.receiver)
            if var and method in CONTAINMENT_CHECKS and var in self.normalised and d.args and \
                    all(self.val(x) is None for x in d.args):
                out.append((True, var, ("sanitize", {"path"})))
            elif var and method in CHARCLASS_CHECKS and not d.args:
                out.append((True, var, ("sanitize", set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"})))
        return out

    def either_proves(self, parts, facts, side: bool) -> list:
        """``p == base or p.startswith(base + os.sep)``, or its negation with an early return: which half holds is unknown,
        but each one alone puts ``p`` inside ``base``. A fact counts when every half proves it for the same variable."""
        everything = set(rules.TAINT_RULE_FOR)
        proofs = []
        for part, known in zip(parts, facts):
            proved: Dict[str, set] = {}
            for s, var, (action, what) in known + self.equals_trusted(part):
                if s == side:
                    proved.setdefault(var, set()).update(what if action == "sanitize" else everything)
            proofs.append(proved)
        out = []
        for var in set.intersection(*(set(p) for p in proofs)) if proofs else ():
            cats = set.intersection(*(p[var] for p in proofs))
            if cats:
                out.append((side, var, ("sanitize", cats)))
        return out

    def equals_trusted(self, cond) -> list:
        """``p == BASE``: where it holds, ``p`` is a value nobody else controls."""
        d = self.fn.defs.get(cond.name) if isinstance(cond, il.Var) and cond.is_temp else None
        if isinstance(d, il.UnaryOp) and d.op == "not":
            return [(not s, v, a) for s, v, a in self.equals_trusted(d.operand)]
        if not isinstance(d, il.Compare) or len(d.ops) != 1 or d.ops[0] not in ("==", "!="):
            return []
        a, b = d.operands
        return [(d.ops[0] == "==", x.name, ("clean", None)) for x, y in ((a, b), (b, a))
                if isinstance(x, il.Var) and not x.is_temp and isinstance(y, il.Var) and self.val(y) is None
                and self.val(x) is not None]

    def url_part(self, op) -> Optional[str]:
        """For ``<parsed>.netloc`` / ``.hostname`` where ``parsed = urlparse(u)``: the name u."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if not isinstance(d, il.LoadAttr) or d.attr not in ("netloc", "hostname") or not isinstance(d.obj, il.Var):
            return None
        parsed = d.obj
        if not parsed.is_temp:                   # parsed = urlparse(u) earlier in the function
            calls = [self.fn.defs.get(i.src.name) for i in self.fn.instructions()
                     if isinstance(i, il.Assign) and i.dst == parsed.name and isinstance(i.src, il.Var)]
            if len(calls) != 1:
                return None
            call = calls[0]
        else:
            call = self.fn.defs.get(parsed.name)
        if isinstance(call, il.Call) and (resolve(call.name, self.m.aliases) or "").endswith(("urlparse", "urlsplit")) \
                and call.args:
            return self.root(call.args[0])
        return None

    def scan_locals(self):
        """Facts about local names that hold for the whole function."""
        assigned: Dict[str, list] = {}
        for ins in self.fn.instructions():
            if isinstance(ins, il.Assign):
                assigned.setdefault(ins.dst, []).append(self.fn.defs.get(ins.src.name) if isinstance(ins.src, il.Var) else None)
        for name, defs in assigned.items():
            calls = [d for d in defs if isinstance(d, il.Call)]
            if calls and len(calls) == len(defs):
                if all(self.is_outbound(d) for d in calls):
                    self.not_request.add(name)
                if all(d.method in NORMALISING_CALLS or
                       (d.name or "").rsplit(".", 1)[-1] in NORMALISING_CALLS for d in calls):
                    self.normalised.add(name)

    def is_outbound(self, d: il.Call) -> bool:
        q = resolve(d.name, self.m.aliases) or ""
        if q.startswith(CLIENT_PREFIXES):
            return True
        f = d.node.func
        return d.method in CLIENT_METHODS and isinstance(f, ast.Attribute) and \
            bool(CLIENT_RECEIVER.search(dotted(f.value) or ""))

    def source_for_name(self, qualified: str):
        parts = qualified.split(".")
        # the object is the second-to-last name, as the shared check reads it; a local of that
        # name shadows the imported flask.request
        if len(parts) >= 2 and parts[-2] in self.p.model.REQUEST_OBJECT_NAMES:
            if parts[-2] in self.not_request:
                return None                      # probe 6.1: an outbound response named `req`
            # `req` is also the usual name for an outbound request or response, so it is taken for
            # the web request only in a module that imports a web framework (the packs' web_modules).
            # `request` always is: views modules often get it as a parameter without an import.
            if parts[-2] != "request" and not self.is_web_module():
                return None                      # probe 6.1: a `req` in code with no web framework
        return super().source_for_name(qualified)

    def is_web_module(self) -> bool:
        cache = self.p.__dict__.setdefault("_web_modules", {})
        if self.m.path not in cache:
            cache[self.m.path] = any(v.split(".")[0] in self.p.model.WEB_MODULES for v in self.m.aliases.values())
        return cache[self.m.path]

    def report(self, t, hit):
        if self.reporting:
            super().report(t, hit)

    # -- values ------------------------------------------------------------------------------

    def val(self, op) -> Optional[Taint]:
        """Taint of an operand. For a container, slots stored under a constant key count too."""
        if not isinstance(op, il.Var):
            return None
        t = self.env.get(op.name)
        if self.has_keys and not op.is_temp:
            prefix = op.name + "["
            slots = [v for k, v in self.env.items() if v is not None and k.startswith(prefix)]
            if slots:
                return merge(t, *slots)
        return t

    def cval(self, op):
        """The constant value of an operand, or _NO."""
        if isinstance(op, il.Const):
            return op.value if isinstance(op.value, _CONST_TYPES) else _NO
        if isinstance(op, il.Var):
            v = self.consts.get(op.name, _NO)
            return _NO if v is RESPONSE else v
        return _NO

    def set_const(self, name: str, value):
        if value is _NO:
            self.consts.pop(name, None)
        else:
            self.consts[name] = value

    def expr(self, e):
        """Taint of a syntax node that was already lowered (the shared sink checks ask for it)."""
        op = self.fn.operand_of.get(id(e)) if e is not None else None
        return self.val(op) if op is not None else None

    def bind(self, name: str, t: Optional[Taint]):
        if name.startswith("%"):                 # temporaries: assigned once, never have attributes
            if t is None:
                self.env.pop(name, None)
            else:
                self.env[name] = t
            return
        self.env[name] = t
        # Re-assigning `x` invalidates facts about `x.attr`, `x[key]` and its length.
        inside = (name + ".", name + "[")
        for k in [k for k in self.env if k.startswith(inside)]:
            del self.env[k]
        self.consts.pop(name + "#len", None)

    # -- transfer function -------------------------------------------------------------------

    def transfer(self, ins: il.Instr):
        dst = ins.defines()
        if dst is not None:
            self.consts.pop(dst, None)
        if isinstance(ins, il.Call) and ins.name == "@cbarg" and len(ins.args) == 3:
            d, i, k = ins.args                   # a lambda's parameter: what the callee calls it with
            t = self.env.get(f"@cb:{getattr(d, 'name', '')}:{getattr(i, 'value', '')}:{getattr(k, 'value', '')}")
            self.bind(ins.dst, t.step(self.ts(ins.node, "lambda parameter")) if t is not None else None)
        elif isinstance(ins, il.Call):
            c = ins.node
            q = resolve(ins.name, self.m.aliases) or ""
            if ins.receiver is not None and isinstance(ins.receiver, il.Var) and ins.method and \
                    ins.receiver.name in self.obj_class:
                q = f"{self.obj_class[ins.receiver.name]}.{ins.method}"     # s.get(url), Session().get(url)
            if q in self.p.client_classes:
                self.obj_class[ins.dst] = q
            receiver = self.val(ins.receiver) if ins.receiver is not None else None
            arg_t = [self.deep(a) for a in ins.args]
            kw_t = {k: self.deep(v) for k, v in ins.kwargs}
            if q.endswith("make_response") and ins.args:
                # make_response((body, headers)): only the body is HTML
                d = self.fn.defs.get(ins.args[0].name) if isinstance(ins.args[0], il.Var) else None
                if isinstance(d, il.Build) and d.kind == "tuple" and d.parts:
                    arg_t[0] = self.deep(d.parts[0])
            if self.params and ins.receiver is None and any(t is not None for t in arg_t):
                self.note_param_call(ins, arg_t)
            handled, result = self.container_call(ins, arg_t)
            if not handled:
                self.cur = ins
                result = self.call_effect(c, q, receiver, arg_t, kw_t)
                self.cur = None
                self.keeps_on_self(ins, q, arg_t, kw_t)
            if result is not None:
                result = self.escaping(ins, result)
            if self.sql_builder(ins, q) and result is not None:
                result = result.sanitize({"sql"}, ("SQLAlchemy binds the values", self.m.path, ins.line))
            self.bind(ins.dst, result)
            self.set_const(ins.dst, self.fold_call(ins, q))
            if self.p.model.HTML_ROUTE_MODULES:
                if q in self.p.model.RESPONSE_CALLS or self.answers_itself(ins) or \
                        any(s.category in ("xss", "redirect") and self.sink_applies(s, c) for s in self.p.sinks_for(q, c)):
                    self.consts[ins.dst] = RESPONSE  # a response object, not a string for the view to return
                elif result is not None and not handled and ins.args and any(
                        s.category == "regex" and self.sink_applies(s, c) for s in self.p.sinks_for(q, c)):
                    # re.search(pattern, text): the result is made of the text, not of the pattern
                    rest = [t for t in arg_t[1:]] + [t for k, t in kw_t.items() if k != "pattern"]
                    self.env[ins.dst] = merge(*rest)
                    if self.env[ins.dst] is None:
                        del self.env[ins.dst]
                elif result is not None and not handled and any(
                        s.category not in PASS_THROUGH_SINKS and self.sink_applies(s, c) for s in self.p.sinks_for(q, c)):
                    # a command, query, eval, fetch or file read: what it returns is its output, not
                    # the request echoed back (an injection into the call is reported at the call)
                    self.env[ins.dst] = result.sanitize({"xss"})
        elif isinstance(ins, il.Assign):
            if isinstance(ins.src, il.Var) and ins.src.name in self.obj_class:
                self.obj_class[ins.dst] = self.obj_class[ins.src.name]
            t = self.val(ins.src)
            if t is not None and not ins.quiet:
                t = t.step(self.ts(ins.node, f"assigned to '{ins.label or ins.dst}'"))
            self.bind(ins.dst, t)
            self.copy_fields(ins.src, ins.dst)
            if isinstance(ins.src, il.Var) and self.consts.get(ins.src.name) is RESPONSE:
                self.consts[ins.dst] = RESPONSE
            else:
                self.set_const(ins.dst, self.cval(ins.src))
            self.copy_shape(ins.src, ins.dst)
        elif isinstance(ins, il.LoadAttr):
            self.bind(ins.dst, self.load_attr(ins))
        elif isinstance(ins, il.StoreAttr):
            if ins.path:
                self.has_fields = True
                t = self.val(ins.src)
                if t is not None:
                    t = t.step(self.ts(ins.node, f"assigned to '{ins.label or ins.path}'"))
                self.bind(ins.path, t)
                self.copy_fields(ins.src, ins.path)
        elif isinstance(ins, il.LoadSub):
            self.bind(ins.dst, self.load_sub(ins))
            self.set_const(ins.dst, _fold(lambda a, i: a[i], self.cval(ins.obj), self.cval(ins.index))
                           if self.cval(ins.obj) is not _NO and self.cval(ins.index) is not _NO else _NO)
        elif isinstance(ins, il.StoreSub):
            t = self.val(ins.src)
            name = ins.label or ins.path or ""
            if ins.path and t is not None and (name == "headers" or name.endswith(".headers")) \
                    and "header" not in t.sanitized:
                self.sink_reached(t, "header", f"{name}[...] (HTTP response header)", ins.node)
            if ins.path and self.p.model.STORE_SINKS:
                self.store_sinks(ins, name, t)
            if ins.path:
                if t is not None:
                    t = t.step(self.ts(ins.node, f"stored into {name}[...]"))
                key = self.cval(ins.index)
                if key is not _NO and isinstance(key, (str, int, bytes, bool, type(None))):
                    self.store_slot(ins.path, (key,), t)
                elif t is not None:
                    self.flatten(ins.path, t)
        elif isinstance(ins, il.BinOp):
            self.bind(ins.dst, merge(self.val(ins.left), self.val(ins.right)))
            a, b = self.cval(ins.left), self.cval(ins.right)
            if ins.op == "+":
                self.stays_on_host(ins, a)
            self.set_const(ins.dst, _safe_binop(ins.op, a, b) if a is not _NO and b is not _NO else _NO)
        elif isinstance(ins, il.Build):
            self.build(ins)
            if ins.kind == "fstring" and ins.parts:
                self.stays_on_host(ins, self.cval(ins.parts[0]))
        elif isinstance(ins, il.UnaryOp):
            self.bind(ins.dst, None if ins.op == "not" else self.val(ins.operand))
            v = self.cval(ins.operand)
            if v is not _NO:
                f = {"not": operator.not_, "-": operator.neg, "+": operator.pos, "~": operator.invert}.get(ins.op)
                self.set_const(ins.dst, _fold(f, v) if f else _NO)
        elif isinstance(ins, il.Compare):
            self.bind(ins.dst, None)             # a boolean is not attacker-controlled text
            vals = [self.cval(o) for o in ins.operands]
            if all(v is not _NO for v in vals) and all(op in _CMPS for op in ins.ops):
                result = True
                for op, a, b in zip(ins.ops, vals, vals[1:]):
                    r = _fold(_CMPS[op], a, b)
                    if r is _NO:
                        result = _NO
                        break
                    result = result and bool(r)
                self.set_const(ins.dst, result)
        elif isinstance(ins, il.Return):
            t = self.val(ins.src)
            self.return_taint = merge(self.return_taint, t)
            value = getattr(ins.node, "value", None)
            if self.p.model.HTML_ROUTE_MODULES:
                self.p.__dict__.setdefault("_returns", {}).setdefault(id(self.body), {})[id(ins)] = (
                    isinstance(ins.src, il.Var) and self.consts.get(ins.src.name) is RESPONSE, ins.src == il.Const(None) or value is None)
            if self.is_route and t is not None and "xss" not in t.sanitized and \
                    isinstance(value, ast.expr) and is_string_building(value):
                self.sink_reached(t, "xss", "HTTP response body (route return value)", ins.node)
            elif self.is_route and self.p.model.HTML_ROUTE_MODULES and self.imports_any(self.p.model.HTML_ROUTE_MODULES):
                body = self.response_body(ins.src)
                bt = self.val(body) if body is not None else None
                if bt is not None and "xss" not in bt.sanitized:
                    self.sink_reached(bt, "xss", "HTTP response body (string returned from a view)", ins.node)
        # Branch and Raise carry no data flow

    # -- constants and containers ------------------------------------------------------------

    def build(self, ins: il.Build):
        if ins.kind == "select" and ins.cond is not None:
            c = self.cval(ins.cond)
            if c is not _NO:                     # `a if <constant> else b` is one of them, statically
                chosen = ins.parts[0] if c else ins.parts[1]
                self.bind(ins.dst, self.val(chosen))
                self.set_const(ins.dst, self.cval(chosen))
                return
            facts = self.facts_of(ins.cond)      # in_array($x, LIST) ? $x : 'default'
            self.bind(ins.dst, merge(*[self.checked(p, side, facts) for p, side in zip(ins.parts, (True, False))]))
            return
        self.bind(ins.dst, merge(*[self.val(p) for p in ins.parts]))
        if ins.kind in ("tuple", "list", "set"):
            vals = [self.cval(p) for p in ins.parts]
            if all(v is not _NO for v in vals) and len(vals) < 256:
                self.set_const(ins.dst, tuple(vals))

    def shape(self, op) -> Optional[Tuple[str, Optional[tuple], Optional[list]]]:
        """For a temporary built by a list or dict display with constant keys: (kind, keys,
        values) so the slots can be tracked once it is assigned to a variable."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if not isinstance(d, il.Build):
            return None
        if d.kind == "list" and isinstance(d.node, ast.List) and not any(isinstance(e, ast.Starred) for e in d.node.elts):
            return "list", tuple((i,) for i in range(len(d.parts))), list(d.parts)
        if d.kind == "dict" and isinstance(d.node, ast.Dict) and None not in d.node.keys:
            n = len(d.node.keys)
            keys = [self.cval(k) for k in d.parts[:n]]
            if all(k is not _NO and isinstance(k, (str, int, bytes, bool)) for k in keys):
                return "dict", tuple((k,) for k in keys), list(d.parts[n:])
        return None

    def copy_shape(self, src, dst: str):
        sh = self.shape(src)
        if sh is not None:
            kind, keys, values = sh
            if len(keys) > MANY_ELEMENTS:        # a data table: one value for all of it
                self.env[dst] = merge(*(self.val(v) for v in values))
                return
            self.env[dst] = None
            for key, v in zip(keys, values):
                self.store_slot(dst, key, self.val(v))
            if kind == "list":
                self.consts[dst + "#len"] = len(keys)
        elif isinstance(src, il.Var) and not src.is_temp and self.has_keys:
            prefix = src.name + "["              # an alias: same slots
            for k in [k for k in self.env if k.startswith(prefix)]:
                self.env[dst + k[len(src.name):]] = self.env[k]
            n = self.consts.get(src.name + "#len")
            if n is not None:
                self.consts[dst + "#len"] = n

    def store_slot(self, path: str, key: tuple, t: Optional[Taint]):
        self.env[key_name(path, key)] = t
        self.has_keys = True
        n = self.consts.get(path + "#len")
        if n is not None and not (len(key) == 1 and isinstance(key[0], int) and 0 <= key[0] < n):
            self.consts.pop(path + "#len", None)  # not a list index we know: no longer a known list

    def slots(self, path: str) -> Dict[tuple, Optional[Taint]]:
        prefix = path + "["
        out = {}
        for k, v in self.env.items():
            if k.startswith(prefix) and k.endswith("]"):
                try:
                    out[ast.literal_eval(k[len(prefix):-1])] = v
                except (ValueError, SyntaxError):
                    pass
        return out

    def flatten(self, path: str, extra: Optional[Taint] = None):
        """Forget the per-key slots of a container: everything goes into the whole value."""
        slots = self.slots(path)
        for key in slots:
            del self.env[key_name(path, key)]
        self.consts.pop(path + "#len", None)
        whole = merge(self.env.get(path), extra, *slots.values())
        self.env[path] = whole

    def slot_path(self, op) -> Optional[str]:
        if not isinstance(op, il.Var):
            return None
        return self.p.cg.path_of(self.fn, op) if self.p.cg is not None else (None if op.is_temp else op.name)

    def load_sub(self, ins: il.LoadSub) -> Optional[Taint]:
        whole = self.val(ins.obj)
        path = self.slot_path(ins.obj)
        if path and self.has_keys:
            slots = self.slots(path)
            if not slots:
                return whole
            if path in self.env:
                whole = self.env[path]
            key = self.cval(ins.index)
            if isinstance(key, int) and key < 0 and path + "#len" in self.consts:
                key = key + self.consts[path + "#len"]
            if key is not _NO and (key,) in slots:
                return slots[(key,)]
            return merge(whole, *slots.values()) if key is _NO else whole
        return whole

    def dict_get(self, ins: il.Call, arg_t) -> Tuple[bool, Optional[Taint]]:
        """``ALLOWED.get(key, default)`` on a dict: one of its own values or the default, never the key."""
        if ins.method != "get" or not 1 <= len(ins.args) <= 2 or not self.is_dict(ins.receiver):
            return False, None
        t = merge(self.deep(ins.receiver), arg_t[1] if len(arg_t) == 2 else None)
        return True, t.step(self.ts(ins.node, "through get()")) if t is not None else None

    def is_dict(self, op) -> bool:
        """``op`` is a dict display, or a name only ever assigned one: here, at the top of this
        module, in the class body (``self.NAMES``), or in the project module it is imported from."""
        if not isinstance(op, il.Var):
            return False
        d = self.fn.defs.get(op.name) if op.is_temp else None
        if d is not None:
            if isinstance(d, il.LoadAttr) and isinstance(d.obj, il.Var) and d.obj.name in ("self", "cls") and self.cls:
                body = next((n.body for n in self.m.tree.body if isinstance(n, ast.ClassDef) and n.name == self.cls), [])
                return d.attr in dict_names(body)
            return isinstance(d, il.Build) and d.kind == "dict"
        local = self.fn.assigns(op.name)
        if local:
            return all(isinstance(i.src, il.Var) and isinstance(self.fn.defs.get(i.src.name), il.Build) and
                       self.fn.defs[i.src.name].kind == "dict" for i in local)
        if op.name in self.params or op.name in self.env:
            return False
        if op.name in dict_names(self.m.tree.body):
            return True
        mod, _, name = (self.m.aliases.get(op.name) or "").rpartition(".")
        other = self.p.find_module(mod) if mod else None
        return other is not None and name in dict_names(other.tree.body)

    def container_call(self, ins: il.Call, arg_t) -> Tuple[bool, Optional[Taint]]:
        """Methods that read or write a container slot under a constant key, and methods that
        put a value into the object they are called on. Returns (handled, result)."""
        if ins.receiver is None or not ins.method:
            return False, None
        method, path = ins.method, self.slot_path(ins.receiver)
        if not path or (self.p.cg is not None and id(ins) in self.p.cg.calls):
            return self.dict_get(ins, arg_t)
        consts = [self.cval(a) for a in ins.args]
        n = self.consts.get(path + "#len")
        if method == "get" and 1 <= len(ins.args) <= 2 and consts[0] is not _NO:
            slots = self.slots(path)
            key = tuple(consts) if len(ins.args) == 2 and tuple(consts) in slots else (consts[0],)
            if key in slots:                     # d.get("k", default) / config.get(section, option)
                default = arg_t[1] if len(arg_t) == 2 and key == (consts[0],) else None
                return True, merge(slots[key], default)
        if method == "get":
            return self.dict_get(ins, arg_t)
        if method == "set" and len(ins.args) == 3 and consts[0] is not _NO and consts[1] is not _NO:
            t = arg_t[2]
            if t is not None:
                t = t.step(self.ts(ins.node, f"stored into {path}[...]"))
            self.store_slot(path, (consts[0], consts[1]), t)   # configparser.set(section, option, value)
            return True, None
        if n is not None and method == "append" and len(ins.args) == 1:
            self.store_slot(path, (n,), arg_t[0])
            self.consts[path + "#len"] = n + 1
            return True, None
        if n is not None and method == "pop" and len(ins.args) <= 1 and (not ins.args or isinstance(consts[0], int)):
            i = consts[0] if ins.args else n - 1
            i = i + n if i < 0 else i
            if 0 <= i < n:
                slots = self.slots(path)
                result = slots.get((i,))
                for j in range(i, n):
                    self.env.pop(key_name(path, (j,)), None)
                for j in range(i + 1, n):
                    if (j,) in slots:
                        self.env[key_name(path, (j - 1,))] = slots[(j,)]
                self.consts[path + "#len"] = n - 1
                return True, result
        if n is not None and method == "insert" and len(ins.args) == 2 and isinstance(consts[0], int) and 0 <= consts[0] <= n:
            i, slots = consts[0], self.slots(path)
            for j in range(i, n):
                self.env.pop(key_name(path, (j,)), None)
            for j in range(i, n):
                if (j,) in slots:
                    self.env[key_name(path, (j + 1,))] = slots[(j,)]
            self.store_slot(path, (i,), arg_t[1])
            self.consts[path + "#len"] = n + 1
            return True, None
        if method in MUTATORS or (n is not None and method in ("remove", "sort", "reverse", "clear", "pop", "insert")):
            kept = merge(*arg_t)
            if kept is not None:
                kept = kept.step(self.ts(ins.node, f"added to {path}"))
            if self.slots(path) or n is not None or kept is not None:
                self.flatten(path, kept)
        return False, None

    def project_uses_sqlalchemy(self) -> bool:
        known = getattr(self.p, "_sqlalchemy", None)
        if known is None:
            known = self.p._sqlalchemy = any(v.split(".")[0] in ("sqlalchemy", "sqlmodel")
                                             for mod in self.p.modules for v in mod.aliases.values())
        return known

    def sql_builder(self, ins: il.Call, q: str) -> bool:
        """``select(User).where(User.name == x)``: an object SQLAlchemy turns into SQL with bound values. Text inside it goes
        through ``text()``, which is a sink of its own."""
        root, _, rest = q.partition(".")
        made = root in ("sqlalchemy", "sqlmodel") and (rest.rsplit(".", 1)[-1] in _SQL_PARTS or ".func." in q) or \
            q.startswith(_BUILT + ".") and ins.method not in ("compile", "text", "columns", "prefix_with", "suffix_with")
        if not made and not rest and ins.receiver is None and ins.args and self.project_uses_sqlalchemy():
            # select(...) that came through the project's own module (from ._shared import *), insert = pg_insert if pg else ...
            made = root in ("select", "insert", "update", "delete") and self.val(ins.args[0]) is None and \
                not isinstance(self.cval(ins.args[0]), str) and not self.p.has_function(root)
        if not made and self.project_uses_sqlalchemy():
            d = self.fn.defs.get(ins.receiver.name) if isinstance(ins.receiver, il.Var) else None
            made = ins.method in ("values", "where") and isinstance(d, il.Call) and d.method in ("insert", "update", "delete", "select")
            # query = await _apply_filters(db, query=query, ...): a statement goes in, a statement comes back
            made = made or ins.receiver is None and self.p.has_function(root) and \
                any(isinstance(a, il.Var) and self.obj_class.get(a.name) == _BUILT for a in list(ins.args) + [v for _k, v in ins.kwargs])
        if made:
            self.obj_class[ins.dst] = _BUILT
        return made

    def escaping(self, ins: il.Call, t: Taint) -> Taint:
        """``s.replace("'", "&apos;")`` (or doubling the quote) leaves no way to end a quoted
        XPath string. Not counted for SQL: a numeric context (``WHERE id = 1 OR 1=1``) needs
        no quote at all."""
        if ins.method == "replace" and len(ins.args) == 2:
            old, new = self.cval(ins.args[0]), self.cval(ins.args[1])
            if old in ("'", '"') and isinstance(new, str) and (old not in new or new == old * 2):
                return t.sanitize({"xpath"}, ("replacing the quote character", self.m.path, ins.line))
        return t

    # constant folding of str methods: name -> lambda receiver: bound method
    pure_methods = {m: (lambda r, _m=m: getattr(r, _m)) for m in _PURE_METHODS}

    def fold_call(self, ins: il.Call, q: str):
        vals = [self.cval(a) for a in ins.args]
        if ins.kwargs or any(v is _NO for v in vals):
            return _NO
        if q in _PURE_CALLS and ins.receiver is None:
            return _fold(_PURE_CALLS[q], *vals)
        if ins.receiver is not None and ins.method in self.pure_methods:
            r = self.cval(ins.receiver)
            if isinstance(r, (str, bytes)):
                return _fold(self.pure_methods[ins.method](r), *vals)
        return _NO

    def load_attr(self, ins: il.LoadAttr) -> Optional[Taint]:
        if ins.path:
            q = resolve(ins.path, self.m.aliases)
            label = self.source_for_name(q) if q else None
            if label:
                return Taint(label, (self.ts(ins.node, f"source: {label}"),))
            if ins.env_path in self.env:
                return self.env[ins.env_path]
        if ins.attr == "name":
            made = self.made_by(ins.obj)                  # tmp.write(upload): the content is theirs, the file's name is not
            if made is not None and (made.method or (made.name or "").rsplit(".", 1)[-1]) in ("NamedTemporaryFile", "SpooledTemporaryFile",
                                                                                               "TemporaryDirectory"):
                return merge(*[self.deep(a) for a in [*made.args, *(v for _, v in made.kwargs)]])
        return self.val(ins.obj)

    def made_by(self, op) -> Optional[il.Call]:
        """The one call a variable's value comes from, over the whole function."""
        src = self.single(op)
        d = self.fn.defs.get(src.name) if isinstance(src, il.Var) and src.is_temp else None
        return d if isinstance(d, il.Call) else None

    def callee_summaries(self, call):
        r = self.p.cg.calls.get(id(call)) if getattr(self.p, "cg", None) is not None else None
        if r is None or r.kind == "ctor":
            return []
        return [(self.p.summaries.get(id(r.callee.node)), 1 if r.kind != "function" or r.callee.is_method else 0)]

    # -- objects and calls to project functions ----------------------------------------------

    def copy_fields(self, src, dst: str):
        """``dst = src``: what is known about the fields of ``src`` now holds for ``dst`` too."""
        if not isinstance(src, il.Var) or not self.has_fields:
            return
        name = self.p.cg.path_of(self.fn, src) if self.p.cg is not None else src.name
        prefix = name + "."
        for k in [k for k in self.env if k.startswith(prefix)]:
            self.env[dst + k[len(name):]] = self.env[k]

    def deep(self, op) -> Optional[Taint]:
        """Taint of an argument: the value itself or, for an object, any tainted field of it."""
        t = self.val(op)
        if t is None and isinstance(op, il.Var) and self.has_fields and self.p.cg is not None:
            prefix = self.p.cg.path_of(self.fn, op) + "."
            for k, v in self.env.items():
                if v is not None and k.startswith(prefix):
                    return v.weaken()
        return t

    def summary_call(self, c, receiver, arg_t, kw_t):
        """Apply the callee's summary: sinks its inputs reach, what it returns, and which
        fields of the receiver (or of the object being constructed) it taints."""
        ins, cg = self.cur, self.p.cg
        q = resolve(ins.name, self.m.aliases) if ins is not None and ins.name else None
        if q and self.declared_sanitizer(q):
            return UNRESOLVED                          # a pack says what this function does: trust it
        r = cg.calls.get(id(ins)) if ins is not None and cg is not None else None
        summary = self.p.summaries.get(id(r.callee.node)) if r is not None else None
        if summary is None:
            return UNRESOLVED
        callee, ctor = r.callee, r.kind == "ctor"
        params = callee.params
        fname = (callee.cls or callee.node.name) if ctor else callee.node.name
        offset = 1 if r.kind != "function" or callee.is_method else 0
        target = ins.dst if ctor else r.recv           # whose fields the callee's `self` is

        inputs = []                                    # (summary key, taint, trace message)
        for i, a in enumerate(ins.args):
            idx = i + offset
            pname = params[idx] if idx < len(params) else f"arg{idx}"
            inputs.append((idx, self.deep(a), f"passed as '{pname}' to {fname}()"))
        for k, a in ins.kwargs:
            if k in params:
                inputs.append((params.index(k), self.deep(a), f"passed as '{k}' to {fname}()"))
        if r.kind == "method" and r.recv:
            for key in {k for k in list(summary.returns) + list(summary.sinks) + list(summary.stores)
                        if isinstance(k, str)}:
                t = self.env.get(f"{r.recv}.{key[5:]}")
                if t is None:
                    t = receiver                       # the object as a whole is tainted
                inputs.append((key, t, f"'{key[5:]}' of the object used by {fname}()"))

        result = None
        for key, t, why in inputs:
            if t is None:
                continue
            entered = t.step(self.ts(c, why))
            for hit in summary.sinks.get(key, []):
                if hit.category not in t.sanitized:
                    self.report(replace(entered, steps=entered.steps + hit.steps,
                                        confidence=min(t.confidence, hit.confidence)), hit)
                else:
                    self.sink_stopped(t, hit.category, hit.sink, hit=hit)
            if key in summary.returns and not ctor:
                result = merge(result, entered.sanitize(summary.returns[key], (f"{fname}()", self.m.path, getattr(c, "lineno", 0)))
                               .step(self.ts(c, f"returned from {fname}()")))
            stored = summary.stores.get(key, {})
            if target:
                for attr, cats in stored.items():
                    if attr != "*":
                        self.set_field(target, attr, entered.sanitize(cats)
                                       .step(self.ts(c, f"stored in '{attr}' by {fname}()")))
            if "*" in stored:                          # kept somewhere on the object as a whole
                whole = entered.sanitize(stored["*"]).weaken().step(self.ts(c, f"through {fname}()"))
                if ctor:
                    result = merge(result, whole)
                elif target:
                    self.env[target] = merge(self.env.get(target), whole)

        if summary.callbacks or summary.callback_sources:
            self.apply_callbacks(ins, c, summary, {k: t for k, t, _ in inputs if isinstance(k, int)}, params,
                                 offset, fname)
            self.cur = ins
        if not self.summary_mode:                      # untrusted data the callee reads by itself
            if summary.source_return is not None and not ctor:
                result = merge(result, summary.source_return.step(self.ts(c, f"returned from {fname}()")))
            if target:
                for attr, t in summary.source_stores.items():
                    self.set_field(target, attr, t.step(self.ts(c, f"stored in '{attr}' by {fname}()")))
        return result

    # -- callbacks: functions passed as arguments ----------------------------------------------------

    def note_param_call(self, ins: il.Call, arg_t):
        """``fn(v)`` where ``fn`` is a parameter: what it is called with is a summary fact."""
        name = ins.func.name if isinstance(ins.func, il.Var) else ins.name
        if not name or name not in self.params:
            return
        k = self.params.index(name)
        for i, t in enumerate(arg_t):
            if t is not None:
                self.param_calls[(k, i)] = merge(self.param_calls.get((k, i)),
                                                 t.step(self.ts(ins.node, f"'{name}' called with it")))

    def apply_callbacks(self, ins: il.Call, c, summary, taint_of, params, offset: int, fname: str):
        """The callee calls its parameter k with data the caller gave it (or its own untrusted
        data): that data reaches whatever the caller passed for k."""
        for (k, i), by_param in summary.callbacks.items():
            for j, rel in by_param.items():
                t = taint_of.get(j)
                if t is None:
                    continue
                pj = params[j] if j < len(params) else f"arg{j}"
                entered = t.step(self.ts(c, f"passed as '{pj}' to {fname}()"))
                self.callback_value(ins, c, k - offset, params[k] if k < len(params) else None, i,
                                    replace(entered, steps=entered.steps + rel.steps,
                                            sanitized=entered.sanitized | rel.sanitized,
                                            confidence=min(entered.confidence, rel.confidence)))
        if not self.summary_mode:
            for (k, i), src in summary.callback_sources.items():
                self.callback_value(ins, c, k - offset, params[k] if k < len(params) else None, i, src)

    def callback_value(self, ins: il.Call, c, pos: int, pname: Optional[str], i: int, t: Taint):
        node = op = None
        if 0 <= pos < len(ins.args) and isinstance(c, ast.Call) and pos < len(c.args) and \
                not any(isinstance(a, ast.Starred) for a in c.args[:pos + 1]):
            node, op = c.args[pos], ins.args[pos]
        elif pname is not None and isinstance(c, ast.Call):
            for (kw, v), knode in zip(ins.kwargs, c.keywords):
                if kw == pname:
                    node, op = knode.value, v
        if node is None:
            return
        if isinstance(op, il.Var) and op.name in self.params:      # passed on: a fact of this function too
            here = (self.params.index(op.name), i)
            self.param_calls[here] = merge(self.param_calls.get(here), t)
            return
        if isinstance(node, ast.Lambda):
            key = f"@cb:{ins.dst}:{i}:{pos}"
            self.env[key] = merge(self.env.get(key), t)
            return
        q = dotted(node)
        if not q:
            return
        fake = self.p.__dict__.setdefault("_callback_calls", {}).get((id(ins), pos, i))
        if fake is None:
            call = ast.Call(func=node, args=[ast.Constant(None) for _ in range(i)] + [ast.Name(id="_cb_", ctx=ast.Load())],
                            keywords=[])
            ast.copy_location(call, c)
            for a in call.args:
                ast.copy_location(a, c)
            fake = il.Call("%cb", q, tuple(il.Var("%cbv") if n == i else il.Const(None) for n in range(i + 1)),
                           method=node.attr if isinstance(node, ast.Attribute) else None)
            fake.node = call
            cg = self.p.cg
            callee = self.p.resolve_callee(self.m, call, self.cls)
            if callee is not None and cg is not None:
                from .python_callgraph import Resolved
                cg.calls[id(fake)] = Resolved(callee, "function")
            self.p._callback_calls[(id(ins), pos, i)] = fake
        self.env["%cbv"] = t
        self.cur = fake
        try:                                     # apply(os.system, v): os.system(v), here
            self.call_effect(fake.node, resolve(q, self.m.aliases) or q, None,
                             [None] * i + [t], {})
        finally:
            self.cur = ins
            self.env.pop("%cbv", None)

    def store_sinks(self, ins: il.StoreSub, name: str, t: Optional[Taint]):
        """``session[key] = value`` and other stores the packs declare as sinks."""
        last = name.rsplit(".", 1)[-1]
        key_t = self.val(ins.index)
        for s in self.p.model.STORE_SINKS:
            if last != s.target or (s.requires_import and not self.imports_any(s.requires_import)):
                continue
            for flag, taint, what in ((s.value, t, "value"), (s.key, key_t, "key")):
                # only the request data itself: a value that went through an unknown call (an ORM
                # lookup by user name, say) is derived from it, and storing that is the normal case
                if flag and taint is not None and s.category not in taint.sanitized and taint.confidence == Confidence.HIGH:
                    self.sink_reached(taint, s.category, f"{s.describe()} ({what})", ins.node)
                    return
                if flag and taint is not None and s.category in taint.sanitized:
                    self.sink_stopped(taint, s.category, f"{s.describe()} ({what})", ins.node)

    def stays_on_host(self, ins, start):
        """``"/items/" + x``, ``f"https://shop.example/{x}"``: wherever this text leads, the host is fixed."""
        t = self.env.get(ins.dst)
        if t is not None and isinstance(start, str) and _HOST_FIXED.match(start):
            self.env[ins.dst] = t.sanitize({"redirect"}, ("the address starts with a fixed host or path", self.m.path, ins.line))

    def answers_itself(self, ins: il.Call) -> bool:
        """A call of a project function that only returns response objects (``return redirect(target)``): its own reply,
        judged where it is built, and not a string the view returns."""
        r = self.p.cg.calls.get(id(ins)) if getattr(self.p, "cg", None) is not None else None
        kinds = list(self.p.__dict__.get("_returns", {}).get(id(r.callee.node.body), {}).values()) if r is not None else []
        return any(response for response, _ in kinds) and all(response or empty for response, empty in kinds)

    def response_body(self, op) -> Optional[il.Operand]:
        """What a view's return value sends as HTML: the value itself, or the first item of a
        (body, status, headers) tuple. None for a response object, or for a dict or list,
        which the framework sends as JSON."""
        if not isinstance(op, il.Var):
            return None
        d = self.fn.defs.get(op.name) if op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "tuple" and d.parts:
            return self.response_body(d.parts[0])
        if isinstance(d, il.Build) and d.kind in ("dict", "list"):
            return None
        if self.consts.get(op.name) is RESPONSE:
            return None
        if not op.is_temp and (self.slots(op.name) or self.consts.get(op.name + "#len") is not None):
            return None                              # a container built in the view: JSON
        return op

    def keeps_on_self(self, ins: il.Call, q: str, arg_t, kw_t):
        """Ways a method keeps a value on its object that field tracking cannot see: handing
        it to a base class outside the project (``super().__init__(msg)``), ``setattr(self,
        ...)`` and ``self.__dict__.update(...)``. The object as a whole then carries it."""
        if self.cls is None or id(ins) in self.p.cg.calls:
            return
        kept = None
        if isinstance(ins.receiver, il.Var):
            d = self.fn.defs.get(ins.receiver.name)
            if (isinstance(d, il.Call) and d.name == "super") or \
                    (isinstance(d, il.LoadAttr) and d.path == "self.__dict__"):
                kept = merge(*arg_t, *kw_t.values())
        elif q == "setattr" and len(ins.args) == 3 and ins.args[0] == il.Var("self"):
            kept = arg_t[2]
        if kept is not None:
            self.env["self"] = merge(self.env.get("self"), kept.step(self.ts(ins.node, "kept on the object")))

    def declared_sanitizer(self, q: str) -> bool:
        """A sanitiser named in full in a pack (``helpers.utils.escape_for_html``), so the
        pack overrides what the engine would infer from the function's own code."""
        m = self.p.model
        return any(q == n or q.endswith("." + n) for n in m.SANITIZERS if "." in n) or \
            any(q == n or q.endswith("." + n) for n in m.SANITIZE_ALL if "." in n)

    def set_field(self, obj: str, attr: str, t: Taint):
        path = f"{obj}.{attr}"
        self.env[path] = merge(self.env.get(path), t)
        self.has_fields = True
