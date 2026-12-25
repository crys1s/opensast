"""Python frontend: lower an ``ast`` function body to the IL and build its control-flow graph.

One ``FunctionIL`` is produced per function body (and one for the module body). Nested
function and class definitions are not lowered into their parent; each is analysed as its
own function.

Control flow
------------
* ``if``/``while``/``for``/``match`` get one block per arm and real back edges for loops.
* ``break``, ``continue``, ``return`` and ``raise`` end their block and jump; statements
  after them in the same suite are unreachable and are dropped from the graph.
* ``try``: every block inside the body has an edge to the handlers, and the body is split
  after each statement, so a handler sees the state before the ``try`` and after any
  statement in it. ``finally`` runs after the body and after every handler.
* Comprehension variables are renamed (``x`` -> ``x@1``) so they do not leak into, or
  clobber, the enclosing function's variables.
"""
from __future__ import annotations

import ast
from typing import Dict, List, Optional

from .il import (Assign, BasicBlock, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, Instr,
                 LoadAttr, LoadSub, Operand, Raise, Return, StoreAttr, StoreSub, UnaryOp, Var)

_BINOPS = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.Mod: "%", ast.Pow: "**",
           ast.FloorDiv: "//", ast.BitOr: "|", ast.BitAnd: "&", ast.BitXor: "^", ast.LShift: "<<",
           ast.RShift: ">>", ast.MatMult: "@"}
_UNARY = {ast.Not: "not", ast.USub: "-", ast.UAdd: "+", ast.Invert: "~"}
_CMP = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
        ast.Is: "is", ast.IsNot: "is not", ast.In: "in", ast.NotIn: "not in"}
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def dotted(node: ast.AST) -> Optional[str]:
    """``a.b.c`` for a plain name chain, ``f().x`` when it starts at a call, else None."""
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


def _is_truthy_constant(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and bool(node.value)


class _Lowerer:
    def __init__(self, name: str):
        self.fn = FunctionIL(name)
        self._blocks: List[BasicBlock] = []
        self._handler: Dict[int, BasicBlock] = {}   # id(block) -> dispatch block of the enclosing try
        self._ntemp = 0
        self._nscope = 0
        self.try_stack: List[BasicBlock] = []
        self.loop_stack: List[tuple] = []           # (continue target, break target)
        self.renames: List[Dict[str, str]] = []
        self.fn.exit = self.block("exit")
        self.fn.entry = self.cur = self.block()

    # -- graph building ----------------------------------------------------------------------

    def block(self, note: str = "") -> BasicBlock:
        b = BasicBlock(len(self._blocks), note=note)
        self._blocks.append(b)
        if self.try_stack:
            self._handler[id(b)] = self.try_stack[-1]
        return b

    @staticmethod
    def edge(a: BasicBlock, b: BasicBlock):
        if b not in a.succs:
            a.succs.append(b)
            b.preds.append(a)

    def emit(self, ins: Instr, node: ast.AST) -> Instr:
        ins.node = node
        self.cur.instrs.append(ins)
        dst = ins.defines()
        if dst and dst.startswith("%"):
            self.fn.defs[dst] = ins
        return ins

    def temp(self) -> str:
        self._ntemp += 1
        return f"%{self._ntemp}"

    def dead(self):
        """Start a block nothing jumps to, for statements after return/break/continue/raise."""
        self.cur = self.block("unreachable")

    def finish(self) -> FunctionIL:
        self.edge(self.cur, self.fn.exit)
        for b in self._blocks:
            h = self._handler.get(id(b))
            if h is not None:
                self.edge(b, h)
        self._simplify()
        # keep reachable blocks only, in reverse post-order
        order, seen, stack = [], {id(self.fn.entry)}, [(self.fn.entry, 0)]
        while stack:
            b, i = stack.pop()
            if i < len(b.succs):
                stack.append((b, i + 1))
                s = b.succs[len(b.succs) - 1 - i]   # last successor first, so `then` precedes `else`
                if id(s) not in seen:
                    seen.add(id(s))
                    stack.append((s, 0))
            else:
                order.append(b)
        order.reverse()
        if self.fn.exit in order:                 # exit last, for readable dumps
            order.remove(self.fn.exit)
            order.append(self.fn.exit)
        for n, b in enumerate(order):
            b.id = n
            b.succs = [s for s in b.succs if id(s) in seen]
            b.preds = [p for p in b.preds if id(p) in seen]
        self.fn.blocks = order
        return self.fn

    def _simplify(self):
        """Remove blocks that only exist because of how the graph was built: empty blocks
        with one way out are bypassed, and a block is merged into its only predecessor when
        that predecessor has no other way out. Neither changes any path's instructions."""
        entry, exit_ = self.fn.entry, self.fn.exit
        changed = True
        while changed:
            changed = False
            for b in self._blocks:
                if b is entry or b is exit_ or not b.preds:
                    continue
                if not b.instrs and len(b.succs) == 1 and b.succs[0] is not b:
                    s = b.succs[0]
                    s.preds.remove(b)
                    for p in b.preds:
                        last = p.instrs[-1] if p.instrs else None
                        if isinstance(last, Branch):
                            if last.on_true is b:
                                last.on_true = s
                            if last.on_false is b:
                                last.on_false = s
                        p.succs = [s if x is b else x for x in p.succs]
                        p.succs = [x for i, x in enumerate(p.succs) if x not in p.succs[:i]]
                        if p not in s.preds:
                            s.preds.append(p)
                    b.preds, b.succs = [], []
                    changed = True
                elif len(b.preds) == 1 and b.preds[0].succs == [b] and b.preds[0] is not b and \
                        not (b.preds[0].instrs and isinstance(b.preds[0].instrs[-1], Branch)):
                    p = b.preds[0]
                    p.instrs.extend(b.instrs)
                    p.succs = b.succs
                    for s in b.succs:
                        s.preds = [p if x is b else x for x in s.preds]
                    b.preds, b.succs, b.instrs = [], [], []
                    changed = True

    # -- names -------------------------------------------------------------------------------

    def rename(self, name: str) -> str:
        for scope in reversed(self.renames):
            if name in scope:
                return scope[name]
        return name

    def env_path(self, node: ast.AST) -> Optional[str]:
        p = dotted(node)
        if not p or not self.renames:
            return p
        head, sep, rest = p.partition(".")
        return self.rename(head) + sep + rest

    # -- statements --------------------------------------------------------------------------

    def suite(self, stmts: List[ast.stmt]):
        for s in stmts:
            self.stmt(s)
            if self.try_stack:
                # split so the handlers see the state after each statement of a try body
                nxt = self.block()
                self.edge(self.cur, nxt)
                self.cur = nxt

    def stmt(self, s: ast.stmt):
        if isinstance(s, _DEFS):
            return
        if isinstance(s, ast.Assign):
            v = self.expr(s.value)
            for target in s.targets:
                self.store(target, v, s)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.store(s.target, self.expr(s.value), s)
        elif isinstance(s, ast.AugAssign):
            v = self.expr(s.value)
            if isinstance(s.target, ast.Name):
                cur: Operand = Var(self.rename(s.target.id))
            else:
                cur = self.expr(s.target)
            t = self.temp()
            self.emit(BinOp(t, _BINOPS.get(type(s.op), "?"), cur, v), s)
            self.store(s.target, Var(t), s)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.for_(s)
        elif isinstance(s, ast.While):
            self.while_(s)
        elif isinstance(s, ast.If):
            self.if_(s)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self.expr(item.context_expr)
                if item.optional_vars is not None:
                    ce = item.context_expr
                    # A file opened from a tainted path is not itself attacker data.
                    if isinstance(ce, ast.Call) and (dotted(ce.func) or "").endswith("open"):
                        v = Const(None)
                    self.store(item.optional_vars, v, s)
            self.suite(s.body)
        elif isinstance(s, ast.Try) or (hasattr(ast, "TryStar") and isinstance(s, ast.TryStar)):
            self.try_(s)
        elif isinstance(s, ast.Return):
            v = self.expr(s.value) if s.value is not None else Const(None)
            self.emit(Return(v), s)
            self.edge(self.cur, self.fn.exit)
            self.dead()
        elif isinstance(s, ast.Raise):
            v = self.expr(s.exc) if s.exc is not None else None
            if s.cause is not None:
                self.expr(s.cause)
            self.emit(Raise(v), s)      # the edge to an enclosing handler is added in finish()
            self.dead()
        elif isinstance(s, ast.Break):
            if self.loop_stack:
                self.edge(self.cur, self.loop_stack[-1][1])
            self.dead()
        elif isinstance(s, ast.Continue):
            if self.loop_stack:
                self.edge(self.cur, self.loop_stack[-1][0])
            self.dead()
        elif isinstance(s, ast.Expr):
            self.expr(s.value)
        elif hasattr(ast, "Match") and isinstance(s, ast.Match):
            self.match_(s)
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.expr(child)

    def if_(self, s: ast.If):
        br = self.emit(Branch(self.expr(s.test)), s.test)
        then, els, after = self.block("then"), self.block("else"), self.block()
        br.on_true, br.on_false = then, els
        self.edge(self.cur, then)
        self.edge(self.cur, els)
        self.cur = then
        self.suite(s.body)
        self.edge(self.cur, after)
        self.cur = els
        self.suite(s.orelse)
        self.edge(self.cur, after)
        self.cur = after

    def while_(self, s: ast.While):
        header, body, els, after = self.block("loop header"), self.block("loop body"), self.block("loop else"), self.block()
        self.edge(self.cur, header)
        self.cur = header
        br = self.emit(Branch(self.expr(s.test)), s.test)
        self.edge(self.cur, body)
        br.on_true = body
        if not _is_truthy_constant(s.test):      # `while True` only leaves through break
            self.edge(self.cur, els)
            br.on_false = els
        self.loop_stack.append((header, after))
        self.cur = body
        self.suite(s.body)
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = els
        self.suite(s.orelse)
        self.edge(self.cur, after)
        self.cur = after

    def for_(self, s):
        it = self.expr(s.iter)
        header, body, els, after = self.block("loop header"), self.block("loop body"), self.block("loop else"), self.block()
        self.edge(self.cur, header)
        self.edge(header, body)
        self.edge(header, els)
        self.loop_stack.append((header, after))
        self.cur = body
        self.store(s.target, it, s)             # the loop variable takes each element in turn
        self.suite(s.body)
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = els
        self.suite(s.orelse)
        self.edge(self.cur, after)
        self.cur = after

    def try_(self, s):
        dispatch = self.block("exception dispatch")
        self.edge(self.cur, dispatch)            # an exception before the first statement completes
        self.try_stack.append(dispatch)
        body = self.block("try")
        self.edge(self.cur, body)
        self.cur = body
        self.suite(s.body)
        self.try_stack.pop()
        self.suite(s.orelse)
        after = self.block("finally" if s.finalbody else "")
        self.edge(self.cur, after)
        for h in s.handlers:
            hb = self.block("except")
            self.edge(dispatch, hb)
            self.cur = hb
            if h.type is not None:
                self.expr(h.type)
            self.suite(h.body)
            self.edge(self.cur, after)
        if not s.handlers:
            self.edge(dispatch, after)           # try/finally: the exception path runs finally too
        self.cur = after
        self.suite(s.finalbody)

    def match_(self, s):
        """Cases are tried in order: each gets a test block that either enters the case or
        falls through to the next test. A literal pattern (``case 'A'``, ``case 1 | 2``)
        becomes a comparison the solver can decide when the subject is a constant."""
        subject = self.expr(s.subject)
        after = self.block()
        for case in s.cases:
            test = self.pattern_test(subject, case.pattern)
            body, nxt = self.block("case"), self.block("next case")
            if test is None:                     # irrefutable: `case _` or `case x`
                self.edge(self.cur, body)
            else:
                br = self.emit(Branch(test), case.pattern)
                br.on_true, br.on_false = body, nxt
                self.edge(self.cur, body)
                self.edge(self.cur, nxt)
            self.cur = body
            for n in ast.walk(case.pattern):
                if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                    self.emit(Assign(self.rename(n.name), subject, label=n.name, quiet=True), case.pattern)
            if case.guard is not None:
                gb, skip = self.block("case body"), self.block("guard failed")
                br = self.emit(Branch(self.expr(case.guard)), case.guard)
                br.on_true, br.on_false = gb, skip
                self.edge(self.cur, gb)
                self.edge(self.cur, skip)
                self.cur = skip
                self.edge(self.cur, nxt)
                self.cur = gb
            self.suite(case.body)
            self.edge(self.cur, after)
            self.cur = nxt
            if test is None and case.guard is None:
                self.dead()                      # nothing after an irrefutable case is tried
        self.edge(self.cur, after)               # no case matched
        self.cur = after

    def pattern_test(self, subject: Operand, pat) -> Optional[Operand]:
        """An operand that is true when ``pat`` matches, or None if it always matches."""
        if isinstance(pat, ast.MatchAs) and pat.pattern is None:
            return None
        values = self.literal_values(pat)
        t = self.temp()
        if values is not None:
            if len(values) == 1:
                self.emit(Compare(t, ("==",), (subject, Const(values[0]))), pat)
            else:
                self.emit(Compare(t, ("in",), (subject, Const(tuple(values)))), pat)
        else:                                    # class, sequence, mapping patterns: unknown
            self.emit(Build(t, "pattern", (subject,)), pat)
        return Var(t)

    @staticmethod
    def literal_values(pat) -> Optional[list]:
        if isinstance(pat, ast.MatchValue) and isinstance(pat.value, ast.Constant):
            return [pat.value.value]
        if isinstance(pat, ast.MatchSingleton):
            return [pat.value]
        if isinstance(pat, ast.MatchOr):
            out = []
            for p in pat.patterns:
                v = _Lowerer.literal_values(p)
                if v is None:
                    return None
                out += v
            return out
        if isinstance(pat, ast.MatchAs) and pat.pattern is not None and pat.name:
            return _Lowerer.literal_values(pat.pattern)
        return None

    def store(self, target: ast.expr, src: Operand, at: ast.AST):
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.store(elt, src, at)
        elif isinstance(target, ast.Starred):
            self.store(target.value, src, at)
        elif isinstance(target, ast.Name):
            self.emit(Assign(self.rename(target.id), src, label=target.id), at)
        elif isinstance(target, ast.Attribute):
            obj = self.expr(target.value)
            self.emit(StoreAttr(obj, target.attr, src, path=self.env_path(target),
                                label=dotted(target) or ""), at)
        elif isinstance(target, ast.Subscript):
            obj = self.expr(target.value)
            index = self.expr(target.slice)
            self.emit(StoreSub(obj, index, src, path=self.env_path(target.value),
                               label=dotted(target.value) or ""), at)

    # -- expressions -------------------------------------------------------------------------

    def expr(self, e: Optional[ast.expr]) -> Operand:
        if e is None:
            return Const(None)
        op = self._expr(e)
        self.fn.operand_of[id(e)] = op
        return op

    def _expr(self, e: ast.expr) -> Operand:
        if isinstance(e, ast.Constant):
            return Const(e.value)
        if isinstance(e, ast.Name):
            return Var(self.rename(e.id))
        if isinstance(e, ast.Attribute):
            obj = self.expr(e.value)
            t = self.temp()
            self.emit(LoadAttr(t, obj, e.attr, path=dotted(e), env_path=self.env_path(e)), e)
            return Var(t)
        if isinstance(e, ast.Subscript):
            obj = self.expr(e.value)
            index = self.expr(e.slice)
            t = self.temp()
            self.emit(LoadSub(t, obj, index), e)
            return Var(t)
        if isinstance(e, ast.Call):
            return self.call(e)
        if isinstance(e, ast.JoinedStr):
            return self.build("fstring", [self.expr(v) for v in e.values], e)
        if isinstance(e, ast.FormattedValue):
            if e.format_spec is not None:
                self.expr(e.format_spec)
            return self.expr(e.value)
        if isinstance(e, ast.BinOp):
            left, right = self.expr(e.left), self.expr(e.right)
            t = self.temp()
            self.emit(BinOp(t, _BINOPS.get(type(e.op), "?"), left, right), e)
            return Var(t)
        if isinstance(e, ast.BoolOp):            # the value is one of the operands
            return self.build("or" if isinstance(e.op, ast.Or) else "and", [self.expr(v) for v in e.values], e)
        if isinstance(e, ast.Compare):
            operands = [self.expr(e.left)] + [self.expr(c) for c in e.comparators]
            t = self.temp()
            self.emit(Compare(t, tuple(_CMP.get(type(o), "?") for o in e.ops), tuple(operands)), e)
            return Var(t)
        if isinstance(e, ast.UnaryOp):
            v = self.expr(e.operand)
            t = self.temp()
            self.emit(UnaryOp(t, _UNARY.get(type(e.op), "?"), v), e)
            return Var(t)
        if isinstance(e, ast.IfExp):
            cond = self.expr(e.test)
            body, orelse = self.expr(e.body), self.expr(e.orelse)
            t = self.temp()
            self.emit(Build(t, "select", (body, orelse), cond=cond), e)
            return Var(t)
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            kind = {ast.List: "list", ast.Tuple: "tuple", ast.Set: "set"}[type(e)]
            return self.build(kind, [self.expr(x) for x in e.elts], e)
        if isinstance(e, ast.Dict):
            return self.build("dict", [self.expr(x) for x in list(e.keys) + list(e.values) if x is not None], e)
        if isinstance(e, _COMPREHENSIONS):
            return self.comprehension(e)
        if isinstance(e, ast.NamedExpr):
            v = self.expr(e.value)
            self.store(e.target, v, e)
            return v
        if isinstance(e, (ast.Await, ast.Starred, ast.YieldFrom)):
            return self.expr(e.value)
        if isinstance(e, ast.Yield):
            return self.expr(e.value) if e.value is not None else Const(None)
        if isinstance(e, ast.Lambda):
            return Const(None)                   # the lambda body is not analysed
        for child in ast.iter_child_nodes(e):    # slices and anything new: evaluate the parts
            if isinstance(child, ast.expr):
                self.expr(child)
        return Const(None)

    def build(self, kind: str, parts: List[Operand], node: ast.AST) -> Operand:
        t = self.temp()
        self.emit(Build(t, kind, tuple(parts)), node)
        return Var(t)

    def call(self, e: ast.Call) -> Operand:
        f = e.func
        receiver = func = None
        if isinstance(f, ast.Attribute):
            receiver = self.expr(f.value)
        elif not isinstance(f, ast.Name):
            func = self.expr(f)
        args = tuple(Const(None) if isinstance(a, ast.Lambda) else self.expr(a) for a in e.args)
        kwargs = tuple((kw.arg, self.expr(kw.value)) for kw in e.keywords)
        t = self.temp()
        self.emit(Call(t, dotted(f), args, kwargs, receiver=receiver, func=func,
                       method=f.attr if isinstance(f, ast.Attribute) else None), e)
        for k, a in enumerate(e.args):
            if isinstance(a, ast.Lambda):
                self.lambda_after(a, t, k)
        return Var(t)

    def lambda_after(self, lam: ast.Lambda, dst: str, k: int):
        """A lambda passed as argument ``k``, lowered after the call as code that may run, its
        parameters renamed apart and bound to ``@cbarg(dst, i, k)``: what the callee calls it
        with, when a summary says so."""
        self._nscope += 1
        names = [a.arg for a in lam.args.posonlyargs + lam.args.args]
        scope = {n: f"{n}@{self._nscope}" for n in names}
        body, after = self.block("lambda"), self.block("after lambda")
        self.edge(self.cur, body)
        self.edge(self.cur, after)                   # it may not run at all
        self.cur = body
        self.renames.append(scope)
        at = ast.copy_location(ast.Call(func=ast.Name(id="@cbarg", ctx=ast.Load()), args=[], keywords=[]), lam)
        try:
            for i, n in enumerate(names):
                tmp = self.temp()
                self.emit(Call(tmp, "@cbarg", (Var(dst), Const(i), Const(k)), method="@cbarg"), at)
                self.emit(Assign(scope[n], Var(tmp), label=n, quiet=True), lam)
            self.expr(lam.body)
        finally:
            self.renames.pop()
        self.edge(self.cur, after)
        self.cur = after

    def comprehension(self, e) -> Operand:
        self._nscope += 1
        scope: Dict[str, str] = {}
        self.renames.append(scope)
        for g in e.generators:
            it = self.expr(g.iter)
            for n in ast.walk(g.target):
                if isinstance(n, ast.Name):
                    scope[n.id] = f"{n.id}@{self._nscope}"
            self.store(g.target, it, e)
            for cond in g.ifs:
                self.expr(cond)
        if isinstance(e, ast.DictComp):
            parts = [self.expr(e.key), self.expr(e.value)]
        else:
            parts = [self.expr(e.elt)]
        self.renames.pop()
        kind = {ast.ListComp: "list", ast.SetComp: "set", ast.GeneratorExp: "generator", ast.DictComp: "dict"}[type(e)]
        return self.build(kind, parts, e)


def lower_body(name: str, body: List[ast.stmt]) -> FunctionIL:
    """Lower one function body (or a module body) to IL."""
    lo = _Lowerer(name)
    lo.suite(body)
    return lo.finish()


def lower_module(tree: ast.Module) -> List[FunctionIL]:
    """Every function in a module, plus the module body itself as ``<module>``."""
    out = [lower_body("<module>", tree.body)]

    def visit(body, prefix):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(lower_body(prefix + node.name, node.body))
                visit(node.body, prefix + node.name + ".")
            elif isinstance(node, ast.ClassDef):
                visit(node.body, prefix + node.name + ".")
            elif not isinstance(node, ast.expr):   # if/try/with/for/while suites, except handlers, cases
                visit(list(ast.iter_child_nodes(node)), prefix)

    visit(tree.body, "")
    return out
