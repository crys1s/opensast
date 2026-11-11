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
from typing import Dict, Optional

from ..ir import il
from ..ir.lower_python import lower_body
from .python_analyzer import Env, FunctionAnalysis, Taint, is_string_building, merge, resolve

MAX_VISITS_PER_BLOCK = 60     # safety net; the join is monotone, so real code converges far sooner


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
    changed = False
    new: Env = {}
    for k, a in old.items():
        if k in out:
            b = out[k]
            if a is b:                # unchanged on this path: the common case
                new[k] = a
                continue
            m = merge(a, b)
            if a is not None and b is not None and _sig(a) == _sig(b) and len(b.steps) > len(a.steps):
                m = b                 # equally tainted: keep the path that explains more
            new[k] = m
            if _sig(m) != _sig(a):
                changed = True
        elif a is not None:
            new[k] = a
        elif "." in k:
            changed = True            # the known-clean fact about an attribute is lost
    for k, v in out.items():
        if k not in old and v is not None:
            new[k] = v
            changed = True
    states[id(block)] = new
    return changed


class FunctionAnalysisV2(FunctionAnalysis):
    """Taint analysis of one function body over its CFG. Same interface as FunctionAnalysis:
    ``run()`` fills ``hits`` and ``return_taint``."""

    def __init__(self, project, module, body, env: Env, summary_mode: bool, is_route: bool = False,
                 cls: Optional[str] = None, name: str = "<module>"):
        super().__init__(project, module, body, env, summary_mode, is_route, cls)
        self.name = name
        self.reporting = False
        self.fn: Optional[il.FunctionIL] = None
        self.converged = True

    # -- driver ------------------------------------------------------------------------------

    def run(self):
        cache = self.p._il_cache
        fn = cache.get(id(self.body))
        if fn is None:
            fn = cache[id(self.body)] = lower_body(self.name, self.body)
        self.fn = fn

        states: Dict[int, Env] = {id(fn.entry): dict(self.env)}
        by_id = {b.id: b for b in fn.blocks}
        work, queued = [fn.entry.id], {fn.entry.id}
        visits: Dict[int, int] = {}
        while work:
            b = by_id[heapq.heappop(work)]       # lowest id first = reverse post-order
            queued.discard(b.id)
            visits[b.id] = visits.get(b.id, 0) + 1
            if visits[b.id] > MAX_VISITS_PER_BLOCK:
                self.converged = False
                continue
            self.env = dict(states[id(b)])
            for ins in b.instrs:
                self.transfer(ins)
            for s in b.succs:
                if join_into(states, s, self.env) and s.id not in queued:
                    queued.add(s.id)
                    heapq.heappush(work, s.id)

        self.reporting = True
        self.return_taint = None
        for b in fn.blocks:
            if id(b) in states:
                self.env = dict(states[id(b)])
                for ins in b.instrs:
                    self.transfer(ins)
        return self

    def report(self, t, hit):
        if self.reporting:
            super().report(t, hit)

    # -- values ------------------------------------------------------------------------------

    def val(self, op) -> Optional[Taint]:
        return self.env.get(op.name) if isinstance(op, il.Var) else None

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
        # Re-assigning `x` invalidates facts about `x.attr`.
        prefix = name + "."
        for k in [k for k in self.env if k.startswith(prefix)]:
            del self.env[k]

    # -- transfer function -------------------------------------------------------------------

    def transfer(self, ins: il.Instr):
        if isinstance(ins, il.Call):
            c = ins.node
            q = resolve(ins.name, self.m.aliases) or ""
            receiver = self.val(ins.receiver) if ins.receiver is not None else None
            arg_t = [self.val(a) for a in ins.args]
            kw_t = {k: self.val(v) for k, v in ins.kwargs}
            self.bind(ins.dst, self.call_effect(c, q, receiver, arg_t, kw_t))
        elif isinstance(ins, il.Assign):
            t = self.val(ins.src)
            if t is not None and not ins.quiet:
                t = t.step(self.ts(ins.node, f"assigned to '{ins.label or ins.dst}'"))
            self.bind(ins.dst, t)
        elif isinstance(ins, il.LoadAttr):
            self.bind(ins.dst, self.load_attr(ins))
        elif isinstance(ins, il.StoreAttr):
            if ins.path:
                t = self.val(ins.src)
                if t is not None:
                    t = t.step(self.ts(ins.node, f"assigned to '{ins.label or ins.path}'"))
                self.bind(ins.path, t)
        elif isinstance(ins, il.LoadSub):
            self.bind(ins.dst, self.val(ins.obj))
        elif isinstance(ins, il.StoreSub):
            t = self.val(ins.src)
            if ins.path and t is not None:
                name = ins.label or ins.path
                # d["k"] = tainted  ->  the container is now tainted too
                if (name == "headers" or name.endswith(".headers")) and "header" not in t.sanitized:
                    self.sink_reached(t, "header", f"{name}[...] (HTTP response header)", ins.node)
                self.env[ins.path] = merge(self.env.get(ins.path),
                                           t.step(self.ts(ins.node, f"stored into {name}[...]")))
        elif isinstance(ins, il.BinOp):
            self.bind(ins.dst, merge(self.val(ins.left), self.val(ins.right)))
        elif isinstance(ins, il.Build):
            self.bind(ins.dst, merge(*[self.val(p) for p in ins.parts]))
        elif isinstance(ins, il.UnaryOp):
            self.bind(ins.dst, None if ins.op == "not" else self.val(ins.operand))
        elif isinstance(ins, il.Compare):
            self.bind(ins.dst, None)             # a boolean is not attacker-controlled text
        elif isinstance(ins, il.Return):
            t = self.val(ins.src)
            self.return_taint = merge(self.return_taint, t)
            value = getattr(ins.node, "value", None)
            if self.is_route and t is not None and "xss" not in t.sanitized and \
                    isinstance(value, ast.expr) and is_string_building(value):
                self.sink_reached(t, "xss", "HTTP response body (route return value)", ins.node)
        # Branch and Raise carry no data flow

    def load_attr(self, ins: il.LoadAttr) -> Optional[Taint]:
        if ins.path:
            q = resolve(ins.path, self.m.aliases)
            label = self.source_for_name(q) if q else None
            if label:
                return Taint(label, (self.ts(ins.node, f"source: {label}"),))
            if ins.env_path in self.env:
                return self.env[ins.env_path]
        return self.val(ins.obj)
