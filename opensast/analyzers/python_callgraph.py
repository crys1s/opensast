"""Call graph and function summaries for Python engine v2.

The v1 engine resolves a call only when the callee is written as a plain name, a
``module.function`` or a ``self.method``, and it recomputes every summary a fixed three
times. This module replaces both for ``--engine python=v2``:

1. **Class table.** Every class in the project with its base classes, so a method is found
   through inheritance.
2. **Local type inference.** Inside each function, which variables hold an instance of a
   project class: ``x = Foo(...)``, a parameter annotated ``x: Foo``, ``self``, a field
   assigned in any method (``self.db = Database()``), and the result of a project function
   that returns one class (``x = make_foo()``, or ``def make_foo() -> Foo``). This is what
   resolves ``x.method()``.
3. **Call resolution.** Each call instruction in the IL is mapped to the project function
   it runs (a function, a method on a typed receiver, a constructor's ``__init__``, a
   ``super().method()``), giving an explicit graph: function -> functions it calls.
4. **Bottom-up summaries.** The graph is split into strongly connected components (groups
   of functions that call each other) and summarised callees-first, so a chain of helpers
   of any depth is followed in one pass. Only a recursive group is iterated, on a worklist:
   a member is redone when a member it calls changed.

A summary (``python_analyzer.Summary``) records, for each input of a function, whether it
reaches the return value, which sinks it reaches, and which fields of ``self`` it is stored
in. Inputs are the parameters and, for methods, the fields of ``self`` the method reads.
It also records untrusted data the function produces by itself (a helper that returns
``request.args[...]``). The taint solver applies summaries at call sites
(``FunctionAnalysisV2.summary_call``).
"""
from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Set, Tuple

from .. import progress
from ..ir import il
from ..ir.lower_python import lower_body
from ..models import Confidence
from .python_analyzer import FunctionInfo, ModuleInfo, Summary, Taint, dotted, resolve

ClassKey = Tuple[str, str]        # (module path, class name)
MAX_SCC_ROUNDS = 4                # summary runs per member of a group of mutually recursive functions (a budget)
MAX_FIELD_INPUTS = 12             # fields of self summarised per method


@dataclass(frozen=True)
class Resolved:
    callee: FunctionInfo
    kind: str                     # "function", "method" (called on an instance) or "ctor"
    recv: Optional[str] = None    # for a method: the name the receiver's fields are tracked under


class CallGraph:
    def __init__(self, project):
        self.p = project
        self.calls: Dict[int, Resolved] = {}                 # id(call instruction) -> callee
        self.edges: Dict[int, List[FunctionInfo]] = {}       # id(function node) -> callees
        self.class_nodes: Dict[ClassKey, ast.ClassDef] = {}
        self.field_types: Dict[Tuple[ClassKey, str], Optional[ClassKey]] = {}
        self._modules: Dict[str, Optional[ModuleInfo]] = {}
        self._by_path: Dict[str, ModuleInfo] = {m.path: m for m in project.modules}
        self._bases: Dict[ClassKey, List[ClassKey]] = {}
        self._field_reads: Dict[int, Set[str]] = {}
        self.returns_class: Dict[int, ClassKey] = {}         # id(function node) -> class of what it returns
        self.called: Set[int] = set()                        # id(function node) of every function with a caller
        self.build()

    # -- lookup ------------------------------------------------------------------------------

    def il_of(self, name: str, body) -> il.FunctionIL:
        cache = self.p._il_cache
        fn = cache.get(id(body))
        if fn is None:
            fn = cache[id(body)] = lower_body(name, body)
        return fn

    def module(self, name: str) -> Optional[ModuleInfo]:
        """The project module imported as ``name``: an exact match, or the only module whose
        full name ends with it (the scan root may sit above the import root)."""
        if name not in self._modules:
            exact = [m for m in self.p.modules if m.name == name]
            loose = [m for m in self.p.modules if m.name.endswith("." + name)]
            self._modules[name] = exact[0] if exact else (loose[0] if len(loose) == 1 else None)
        return self._modules[name]

    def lookup(self, m: ModuleInfo, q: Optional[str]):
        """What a resolved dotted name refers to: ("func", info), ("class", key),
        ("method", info) for ``Class.method``, or None if it is not project code."""
        if not q:
            return None
        parts = q.split(".")
        if len(parts) == 1:
            if q in m.funcs:
                return "func", m.funcs[q]
            return ("class", (m.path, q)) if (m.path, q) in self.class_nodes else None
        if len(parts) == 2 and (m.path, parts[0]) in self.class_nodes:
            info = self.find_method((m.path, parts[0]), parts[1])
            return ("method", info) if info else None
        for i in range(len(parts) - 1, 0, -1):
            other = self.module(".".join(parts[:i]))
            if other is None:
                continue
            rest = parts[i:]
            if len(rest) == 1:
                if rest[0] in other.funcs:
                    return "func", other.funcs[rest[0]]
                if (other.path, rest[0]) in self.class_nodes:
                    return "class", (other.path, rest[0])
            elif len(rest) == 2 and (other.path, rest[0]) in self.class_nodes:
                info = self.find_method((other.path, rest[0]), rest[1])
                if info:
                    return "method", info
            return None
        return None

    def class_named(self, m: ModuleInfo, name: Optional[str]) -> Optional[ClassKey]:
        found = self.lookup(m, resolve(name, m.aliases)) if name else None
        return found[1] if found and found[0] == "class" else None

    def bases_of(self, key: ClassKey) -> List[ClassKey]:
        if key not in self._bases:
            self._bases[key] = []      # set first: guards against a class that inherits from itself
            node, m = self.class_nodes.get(key), self._by_path.get(key[0])
            if node is not None and m is not None:
                self._bases[key] = [k for k in (self.class_named(m, dotted(b)) for b in node.bases) if k]
        return self._bases[key]

    def find_method(self, key: ClassKey, name: str) -> Optional[FunctionInfo]:
        """``name`` on the class or the nearest base class that defines it."""
        seen, todo = set(), [key]
        while todo:
            k = todo.pop(0)
            if k in seen:
                continue
            seen.add(k)
            m = self._by_path.get(k[0])
            info = m.classes.get(k[1], {}).get(name) if m else None
            if info is not None:
                return info
            todo.extend(self.bases_of(k))
        return None

    # -- construction ------------------------------------------------------------------------

    def units(self):
        """Every analysed body: (module, class name, function info or None, IL)."""
        for m in self.p.modules:
            yield m, None, None, self.il_of("<module>", m.tree.body)
        for info in self.p.functions:
            yield info.module, info.cls, info, self.il_of(info.node.name, info.node.body)

    def build(self):
        for m in self.p.modules:
            for node in ast.walk(m.tree):
                if isinstance(node, ast.ClassDef):
                    self.class_nodes.setdefault((m.path, node.name), node)
        units = list(self.units())
        for _ in range(2):                      # learn field types and return types, then use them
            for m, cls, info, fn in units:
                types = self.infer_types(m, cls, info, fn)
                if info is not None:
                    self.learn_return(info, fn, types)
        for m, cls, info, fn in units:
            types = self.infer_types(m, cls, info, fn)
            callees: List[FunctionInfo] = []
            for ins in fn.instructions():
                if isinstance(ins, il.Call):
                    r = self.resolve_call(m, cls, types, fn, ins)
                    if r is not None:
                        self.calls[id(ins)] = r
                        self.called.add(id(r.callee.node))
                        if r.callee not in callees:
                            callees.append(r.callee)
            if info is not None:
                self.edges[id(info.node)] = callees

    def learn_return(self, info: FunctionInfo, fn: il.FunctionIL, types: Dict[str, ClassKey]):
        """A function whose every ``return`` gives an instance of one project class (a
        factory such as ``def make_repo(): return Repo(...)``), or that is annotated
        ``-> Repo``."""
        ann = info.node.returns
        name = ann.value if isinstance(ann, ast.Constant) and isinstance(ann.value, str) else \
            (dotted(ann) if ann is not None else None)
        key = self.class_named(info.module, name)
        if key is None:
            found = {types.get(r.src.name) if isinstance(r.src, il.Var) else None
                     for r in fn.instructions() if isinstance(r, il.Return)}
            key = found.pop() if len(found) == 1 else None
        if key is not None:
            self.returns_class[id(info.node)] = key
        else:
            self.returns_class.pop(id(info.node), None)

    def call_result_class(self, m: ModuleInfo, cls: Optional[str], types: Dict[str, ClassKey],
                          ins: il.Call) -> Optional[ClassKey]:
        """The class of a call's result: a constructor, or a project function or method that
        returns one class."""
        key = self.class_named(m, ins.name)
        if key is not None:
            return key
        callee = None
        if isinstance(ins.receiver, il.Var) and isinstance(ins.node.func, ast.Attribute) and ins.receiver.name in types:
            callee = self.find_method(types[ins.receiver.name], ins.node.func.attr)
        if callee is None:
            callee = self.p.resolve_callee(m, ins.node, cls)
        if callee is None and ins.name:
            found = self.lookup(m, resolve(ins.name, m.aliases))
            callee = found[1] if found and found[0] in ("func", "method") else None
        return self.returns_class.get(id(callee.node)) if callee is not None else None

    def infer_types(self, m: ModuleInfo, cls: Optional[str], info: Optional[FunctionInfo],
                    fn: il.FunctionIL) -> Dict[str, ClassKey]:
        """Variables and temporaries of ``fn`` that hold an instance of a project class.
        Flow-insensitive: a variable given two different classes is left untyped."""
        types: Dict[str, ClassKey] = {}
        mixed: Set[str] = set()

        def put(name: str, key: Optional[ClassKey]):
            if key is None or name in mixed:
                return
            if types.setdefault(name, key) != key:
                del types[name]
                mixed.add(name)

        own = (m.path, cls) if cls and (m.path, cls) in self.class_nodes else None
        if own and info is not None and info.is_method and info.params and info.params[0] == "self":
            put("self", own)
        if info is not None:
            a = info.node.args
            for arg in a.posonlyargs + a.args + a.kwonlyargs:
                ann = arg.annotation
                name = ann.value if isinstance(ann, ast.Constant) and isinstance(ann.value, str) else \
                    (dotted(ann) if ann is not None else None)
                put(arg.arg, self.class_named(m, name))
        for _ in range(2):                      # twice, so uses before definitions in a loop are typed
            for ins in fn.instructions():
                if isinstance(ins, il.Call):
                    if ins.name == "cls" and own and "cls" not in types:
                        put(ins.dst, own)
                    else:
                        put(ins.dst, self.call_result_class(m, cls, types, ins))
                elif isinstance(ins, il.Assign):
                    if isinstance(ins.src, il.Var):
                        put(ins.dst, types.get(ins.src.name))
                elif isinstance(ins, il.LoadAttr):
                    if isinstance(ins.obj, il.Var) and ins.obj.name in types:
                        put(ins.dst, self.field_types.get((types[ins.obj.name], ins.attr)))
                elif isinstance(ins, il.StoreAttr):
                    if isinstance(ins.obj, il.Var) and ins.obj.name in types and isinstance(ins.src, il.Var):
                        t = types.get(ins.src.name)
                        if t is not None:
                            slot = (types[ins.obj.name], ins.attr)
                            if self.field_types.setdefault(slot, t) != t:
                                self.field_types[slot] = None      # two classes: unknown
        return types

    @staticmethod
    def path_of(fn: il.FunctionIL, v: il.Var) -> str:
        """The name an object's fields are tracked under: the variable, or the attribute
        chain (``self.db``) a temporary was loaded from."""
        if v.is_temp:
            d = fn.defs.get(v.name)
            if isinstance(d, il.LoadAttr) and d.env_path:
                return d.env_path
        return v.name

    def resolve_call(self, m: ModuleInfo, cls: Optional[str], types: Dict[str, ClassKey],
                     fn: il.FunctionIL, ins: il.Call) -> Optional[Resolved]:
        c = ins.node
        # 1. a method called on an object whose class is known
        if isinstance(ins.receiver, il.Var) and isinstance(c.func, ast.Attribute):
            recv, attr = ins.receiver, c.func.attr
            key = types.get(recv.name)
            if key is not None:
                info = self.find_method(key, attr)
                if info is not None:
                    return Resolved(info, "method", self.path_of(fn, recv)) if info.is_method else \
                        Resolved(info, "function")
            d = fn.defs.get(recv.name)
            if isinstance(d, il.Call) and d.name == "super" and cls and (m.path, cls) in self.class_nodes:
                for base in self.bases_of((m.path, cls)):
                    info = self.find_method(base, attr)
                    if info is not None:
                        return Resolved(info, "method", "self")
        # 2. everything v1 resolves: names, module.function, self.method, Class.method
        callee = self.p.resolve_callee(m, c, cls)
        if callee is not None:
            f = c.func
            on_self = isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "self"
            return Resolved(callee, "method", "self") if on_self and callee.is_method else Resolved(callee, "function")
        # 3. longer dotted paths (pkg.module.function) and constructors
        found = self.lookup(m, resolve(ins.name, m.aliases)) if ins.name else None
        if found is None:
            return None
        if found[0] == "class":
            init = self.find_method(found[1], "__init__")
            return Resolved(init, "ctor") if init is not None and init.is_method else None
        return Resolved(found[1], "function")

    # -- strongly connected components -------------------------------------------------------

    def sccs(self) -> List[List[FunctionInfo]]:
        """Tarjan's algorithm, iterative. Components come out callees-first."""
        index: Dict[int, int] = {}
        low: Dict[int, int] = {}
        on_stack: Set[int] = set()
        stack: List[FunctionInfo] = []
        out: List[List[FunctionInfo]] = []
        counter = 0
        for root in self.p.functions:
            if id(root.node) in index:
                continue
            work = [(root, 0)]
            while work:
                info, i = work.pop()
                k = id(info.node)
                if i == 0:
                    index[k] = low[k] = counter
                    counter += 1
                    stack.append(info)
                    on_stack.add(k)
                callees = self.edges.get(k, [])
                descended = False
                while i < len(callees):
                    ck = id(callees[i].node)
                    i += 1
                    if ck not in index:
                        work.append((info, i))
                        work.append((callees[i - 1], 0))
                        descended = True
                        break
                    if ck in on_stack:
                        low[k] = min(low[k], index[ck])
                if descended:
                    continue
                if low[k] == index[k]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on_stack.discard(id(w.node))
                        comp.append(w)
                        if w is info:
                            break
                    out.append(comp)
                if work:
                    parent = id(work[-1][0].node)
                    low[parent] = min(low[parent], low[k])
        return out

    # -- summaries ---------------------------------------------------------------------------

    def compute_summaries(self):
        p = self.p
        comps = self.sccs()
        prog = progress.current()
        tick = prog.ticker("python: call summaries", sum(len(c) for c in comps), "functions")
        self.summary_runs = 0
        for comp in comps:
            # A recursive group is summarised on a worklist: a member is redone only when a
            # member it calls changed, with a budget of MAX_SCC_ROUNDS runs per member.
            members = {id(i.node) for i in comp}
            callers: Dict[int, List[FunctionInfo]] = {k: [] for k in members}
            for info in comp:
                for c in self.edges.get(id(info.node), []):
                    if id(c.node) in members:
                        callers[id(c.node)].append(info)
            queue, queued = deque(comp), set(members)
            budget, seen = MAX_SCC_ROUNDS * len(comp), set()
            while queue and budget > 0:
                info = queue.popleft()
                k = id(info.node)
                queued.discard(k)
                budget -= 1
                self.summary_runs += 1
                if prog.active and k not in seen:
                    tick(f"{info.module.path}: {info.node.name}")
                seen.add(k)
                try:
                    new = self.summarise(info)
                except RecursionError:
                    raise
                except Exception as exc:  # isolate: one function must not stop the project
                    p._crash(info.module.path, f"summary of {info.node.name}()", exc)
                    p._main_runs.pop(k, None)
                    new = Summary()
                old = p.summaries.get(k)
                p.summaries[k] = new
                if old is None or old.signature() != new.signature():
                    for c in callers[k]:
                        if id(c.node) not in queued:
                            queued.add(id(c.node))
                            queue.append(c)

    def field_reads(self, info: FunctionInfo) -> List[str]:
        """Fields of ``self`` a method reads, directly or through the methods it calls on self."""
        fn = self.il_of(info.node.name, info.node.body)
        reads: Set[str] = set()
        for ins in fn.instructions():
            if isinstance(ins, il.LoadAttr) and ins.path and ins.path.startswith("self."):
                reads.add(ins.path.split(".")[1])
            elif isinstance(ins, il.Call):
                r = self.calls.get(id(ins))
                s = self.p.summaries.get(id(r.callee.node)) if r is not None and r.recv == "self" else None
                if s is not None:
                    reads.update(k[5:].split(".")[0] for k in list(s.returns) + list(s.sinks) + list(s.stores)
                                 if isinstance(k, str))
        return sorted(reads)[:MAX_FIELD_INPUTS]

    def summarise(self, info: FunctionInfo) -> Summary:
        p, s = self.p, Summary()

        def run(env, summary_mode: bool, prove=None):
            a = p.function_analysis(info.module, info.node.body, env, summary_mode=summary_mode,
                                    cls=info.cls, name=info.node.name)
            a.params = tuple(info.params)
            a.prove_for = prove
            return a.run()

        inputs: List[Tuple[object, str]] = []
        if id(info.node) in self.called:         # a summary is only ever applied at a call site
            fn = self.il_of(info.node.name, info.node.body)
            used = {o.name for ins in fn.instructions() for o in ins.uses() if isinstance(o, il.Var)}
            inputs = [(i, name) for i, name in enumerate(info.params)
                      if not (info.is_method and i == 0) and name in used]   # an unread parameter flows nowhere
            if info.is_method and info.params[0] == "self":
                inputs += [(f"self.{a}", f"self.{a}") for a in self.field_reads(info)]
        for key, var in inputs:
            origin = f"param:{key}"
            fa = run({var: Taint(origin, (), confidence=Confidence.HIGH)}, True, var if isinstance(key, int) else None)
            if isinstance(key, int) and hasattr(fa, "proved"):
                s.proves.update(fa.proved(key))
            if fa.return_taint is not None and fa.return_taint.origin == origin:
                s.returns[key] = fa.return_taint.sanitized
            hits, seen = [], set()
            for t, hit in fa.hits:
                if t.origin != origin or (hit.category, hit.file, hit.line) in seen:
                    continue
                seen.add((hit.category, hit.file, hit.line))
                hits.append(replace(hit, steps=t.steps, confidence=t.confidence))
            if hits:
                s.sinks[key] = hits
            if isinstance(key, int):
                for ki, t in getattr(fa, "param_calls", {}).items():
                    if t.origin == origin:
                        s.callbacks.setdefault(ki, {})[key] = t
            if info.is_method:
                for path, t in fa.exit_env.items():
                    if path.startswith("self.") and path != key and t is not None and t.origin == origin:
                        s.stores.setdefault(key, {})[path[5:]] = t.sanitized
                whole = fa.exit_env.get("self")
                if whole is not None and whole.origin == origin and isinstance(key, int):
                    s.stores.setdefault(key, {})["*"] = whole.sanitized   # kept on the object as a whole

        # One run with sources on: what the function produces by itself. It is also the
        # function's own analysis, so analyze() reuses it instead of running it again.
        fa = run({}, False)
        p._main_runs[id(info.node)] = fa
        rt = fa.return_taint
        if rt is not None and not rt.origin.startswith("param:"):
            s.source_return = rt
        for ki, t in getattr(fa, "param_calls", {}).items():
            if not t.origin.startswith("param:") and "coverage tier" not in t.origin:
                s.callback_sources[ki] = t
        if info.is_method:
            for path, t in fa.exit_env.items():
                if path.startswith("self.") and t is not None and not t.origin.startswith("param:"):
                    s.source_stores[path[5:]] = t
        return s

    def describe(self) -> List[str]:
        """``caller -> callee`` lines, for debugging and tests."""
        name = lambda i: f"{i.module.path}:{(i.cls + '.') if i.cls else ''}{i.node.name}"
        return sorted(f"{name(i)} -> {name(c)}" for i in self.p.functions for c in self.edges.get(id(i.node), []))
