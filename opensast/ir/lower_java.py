"""Java frontend: lower a tree-sitter Java syntax tree to the IL, one FunctionIL per method.

This produces the same instructions and control-flow graph as the Python frontend, so the
taint solver and its constant propagation, branch pruning and container tracking work
unchanged. What is Java-specific is recorded beside the IL for the Java analysis
(``opensast.analyzers.java_taint``):

* ``FunctionIL.decl_types``: the declared type of every local variable and parameter, as
  written (``java.sql.Statement``, ``List<String>``).
* ``FunctionIL.temp_types``: the type of a temporary where the syntax gives it: ``new T()``
  and ``(T) x``.
* ``Call.new`` marks ``new T(...)``; its ``name`` is then the type as written.

Control flow covers ``if``, ``while``, ``do``, ``for``, enhanced ``for``, ``switch`` (both
``case X:`` with fall-through and ``case X ->``, as a statement and as an expression),
``try``/``catch``/``finally`` (with resources), ``break``/``continue``, ``return`` and
``throw``. Lambda bodies and anonymous classes are not lowered into the enclosing method.

tree-sitter and its grammars are required dependencies; the parser is still loaded lazily, so
a broken install fails with a reinstall hint (``TreeSitterMissing``) only when a file needs it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub,
                 Operand, Raise, Return, StoreAttr, StoreSub, UnaryOp, Var)
from .lower_python import _Lowerer
from ..models import source_lines

_PARSER = None


class TreeSitterMissing(ImportError, ValueError):
    """tree-sitter (a required dependency) did not import: a broken install. A ValueError so the
    CLI reports it as a usage error with the reinstall hint."""


def parser():
    """A tree-sitter parser for Java; raises TreeSitterMissing with an install hint."""
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_java
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise TreeSitterMissing("OpenSAST's Java engine needs tree-sitter and tree-sitter-java, which install with "
                                    "OpenSAST; reinstall it: pip install --force-reinstall opensast") from exc
        _PARSER = Parser(Language(tree_sitter_java.language()))
    return _PARSER


@dataclass(eq=False)
class JNode:
    """Position of an IL instruction in the Java source, shaped like a Python ast node so the
    shared reporting code (``lineno``, ``col_offset``) works on both languages."""
    lineno: int
    col_offset: int
    end_lineno: int
    ts: object = field(default=None, repr=False)     # the tree-sitter node


def jnode(n) -> JNode:
    return JNode(n.start_point[0] + 1, n.start_point[1], n.end_point[0] + 1, n)


def text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


_GENERIC = re.compile(r"<.*>", re.S)


def type_name(n) -> Optional[str]:
    """``java.util.List<String>`` -> ``java.util.List``; arrays keep their ``[]``."""
    if n is None:
        return None
    if n.type == "array_type":
        inner = type_name(n.child_by_field_name("element"))
        dims = text(n.child_by_field_name("dimensions")).count("[")
        return (inner or "Object") + "[]" * max(dims, 1)
    t = _GENERIC.sub("", text(n))
    return re.sub(r"\s+", "", t).replace("@", "") or None


_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0", "s": " ", "\\": "\\", "'": "'", '"': '"'}


def unescape(body: str) -> str:
    def rep(m):
        e = m.group(1)
        if e.startswith("u"):
            return chr(int(e.lstrip("u"), 16))
        if e[0] in "01234567" and len(e) > 1:
            return chr(int(e, 8))
        return _ESC.get(e, e)
    return re.sub(r"\\(u+[0-9a-fA-F]{4}|[0-7]{1,3}|.)", rep, body)


def literal(n):
    t = n.type
    s = text(n)
    if t == "string_literal":
        if s.startswith('"""'):
            lines = s[3:-3].split("\n")
            body = "\n".join(l.strip() for l in lines[1:]) if lines and not lines[0].strip() else s[3:-3]
            return unescape(body)
        return unescape(s[1:-1])
    if t == "character_literal":
        return unescape(s[1:-1])
    if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal"):
        v = s.replace("_", "").rstrip("lL")
        try:
            if t == "hex_integer_literal":
                return int(v, 16)
            if t == "binary_integer_literal":
                return int(v, 2)
            if t == "octal_integer_literal":
                return int(v, 8)
            return int(v)
        except ValueError:
            return None
    if t == "decimal_floating_point_literal":
        try:
            return float(s.replace("_", "").rstrip("fFdD"))
        except ValueError:
            return None
    if t == "true":
        return True
    if t == "false":
        return False
    return None


_LITERALS = {"string_literal", "character_literal", "decimal_integer_literal", "hex_integer_literal",
             "octal_integer_literal", "binary_integer_literal", "decimal_floating_point_literal", "true", "false",
             "null_literal"}
_CMP_OPS = {"==", "!=", "<", "<=", ">", ">="}
_SKIP_STMTS = {"local_class_declaration", "class_declaration", "interface_declaration", "enum_declaration",
               "record_declaration", "line_comment", "block_comment", ";", "empty_statement"}


def dotted_name(n) -> Optional[str]:
    """``a.b.c`` for identifiers and field accesses only."""
    if n is None:
        return None
    if n.type in ("identifier", "this", "super"):
        return text(n)
    if n.type == "field_access":
        obj = dotted_name(n.child_by_field_name("object"))
        f = n.child_by_field_name("field")
        return f"{obj}.{text(f)}" if obj and f is not None else None
    if n.type == "scoped_identifier":
        return text(n).replace(" ", "")
    return None


class JavaLowerer(_Lowerer):
    """Builds one method's CFG; the graph helpers (blocks, edges, temporaries, finish) are
    the Python frontend's."""

    def __init__(self, name: str):
        super().__init__(name)
        self.fn.decl_types: Dict[str, str] = {}
        self.fn.temp_types: Dict[str, str] = {}
        self._nswitch = 0
        self.ret_stack: List[Tuple[object, str]] = []        # (block after an inlined lambda, its result)
        self._nlambda = 0

    # -- statements --------------------------------------------------------------------------

    def suite(self, stmts):
        for s in stmts:
            self.stmt(s)
            if self.try_stack:
                nxt = self.block()
                self.edge(self.cur, nxt)
                self.cur = nxt

    def block_of(self, n) -> list:
        if n is None:
            return []
        if n.type in ("block", "constructor_body", "switch_block_statement_group"):
            return [c for c in n.named_children if c.type != "switch_label"]
        return [n]

    def stmt(self, s):
        t = s.type
        if t in _SKIP_STMTS or not s.is_named:
            return
        if t in ("block", "constructor_body"):
            self.suite(self.block_of(s))
        elif t == "local_variable_declaration":
            ty = type_name(s.child_by_field_name("type"))
            for d in s.children_by_field_name("declarator"):
                name = text(d.child_by_field_name("name"))
                dims = d.child_by_field_name("dimensions")
                self.fn.decl_types[name] = (ty or "var") + ("[]" * text(dims).count("[") if dims is not None else "")
                value = d.child_by_field_name("value")
                if value is not None:
                    self.emit(Assign(name, self.expr(value), label=name), jnode(d))
        elif t == "expression_statement":
            for c in s.named_children:
                self.expr(c)
        elif t == "if_statement":
            br = self.emit(Branch(self.expr(s.child_by_field_name("condition"))), jnode(s))
            then, els, after = self.block("then"), self.block("else"), self.block()
            br.on_true, br.on_false = then, els
            self.edge(self.cur, then)
            self.edge(self.cur, els)
            self.cur = then
            self.suite(self.block_of(s.child_by_field_name("consequence")))
            self.edge(self.cur, after)
            self.cur = els
            self.suite(self.block_of(s.child_by_field_name("alternative")))
            self.edge(self.cur, after)
            self.cur = after
        elif t == "while_statement":
            self.loop(s.child_by_field_name("condition"), s.child_by_field_name("body"), s)
        elif t == "do_statement":
            body, header, after = self.block("loop body"), self.block("loop condition"), self.block()
            self.edge(self.cur, body)
            self.loop_stack.append((header, after))
            self.cur = body
            self.suite(self.block_of(s.child_by_field_name("body")))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = header
            cond = s.child_by_field_name("condition")
            br = self.emit(Branch(self.expr(cond)), jnode(cond))
            br.on_true, br.on_false = body, after
            self.edge(self.cur, body)
            self.edge(self.cur, after)
            self.cur = after
        elif t == "for_statement":
            for init in s.children_by_field_name("init"):
                self.stmt(init) if init.type == "local_variable_declaration" else self.expr(init)
            self.loop(s.child_by_field_name("condition"), s.child_by_field_name("body"), s,
                      updates=s.children_by_field_name("update"))
        elif t == "enhanced_for_statement":
            name = text(s.child_by_field_name("name"))
            self.fn.decl_types[name] = type_name(s.child_by_field_name("type")) or "var"
            it = self.expr(s.child_by_field_name("value"))
            header, body, after = self.block("loop header"), self.block("loop body"), self.block()
            self.edge(self.cur, header)
            self.edge(header, body)
            self.edge(header, after)
            self.loop_stack.append((header, after))
            self.cur = body
            t2 = self.temp()                         # each element of the collection
            self.emit(LoadSub(t2, it, Var("@each")), jnode(s))
            self.emit(Assign(name, Var(t2), label=name), jnode(s))
            self.suite(self.block_of(s.child_by_field_name("body")))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = after
        elif t in ("switch_expression", "switch_statement"):
            self.switch(s, as_value=False)
        elif t in ("try_statement", "try_with_resources_statement"):
            self.try_(s)
        elif t == "return_statement":
            value = s.named_children[0] if s.named_children else None
            v = self.expr(value) if value is not None else Const(None)
            if self.ret_stack:                               # a return inside an inlined lambda
                target, result = self.ret_stack[-1]
                self.emit(Assign(result, v, label="lambda result", quiet=True), jnode(s))
                self.edge(self.cur, target)
            else:
                self.emit(Return(v), jnode(s))
                self.edge(self.cur, self.fn.exit)
            self.dead()
        elif t == "throw_statement":
            self.emit(Raise(self.expr(s.named_children[0]) if s.named_children else None), jnode(s))
            self.dead()
        elif t == "break_statement":
            if self.loop_stack:
                self.edge(self.cur, self.loop_stack[-1][1])
            self.dead()
        elif t == "continue_statement":
            for cont, _brk in reversed(self.loop_stack):
                if cont is not None:                 # the innermost loop, not a switch
                    self.edge(self.cur, cont)
                    break
            self.dead()
        elif t == "yield_statement":
            if s.named_children and self.yield_stack:
                var, target = self.yield_stack[-1]
                self.emit(Assign(var, self.expr(s.named_children[0]), label="switch value", quiet=True), jnode(s))
                self.edge(self.cur, target)
                self.dead()
        elif t in ("labeled_statement", "synchronized_statement"):
            for c in s.named_children:
                if c.type in ("block",) or c.type.endswith("_statement"):
                    self.stmt(c)
                elif c.type == "parenthesized_expression":
                    self.expr(c)
        elif t == "explicit_constructor_invocation":
            args = s.child_by_field_name("arguments")
            ops = tuple(self.expr(a) for a in (args.named_children if args is not None else []))
            ctor = text(s.child_by_field_name("constructor"))
            self.emit(Call(self.temp(), ctor, ops, method="<init>"), jnode(s))
        elif t == "assert_statement":
            for c in s.named_children:
                self.expr(c)
        else:
            for c in s.named_children:               # anything new: evaluate the parts
                if c.type.endswith("expression") or c.type == "method_invocation":
                    self.expr(c)

    def loop(self, cond, body, s, updates=()):
        header, bblock, after = self.block("loop header"), self.block("loop body"), self.block()
        upd = self.block("loop update") if updates else header
        self.edge(self.cur, header)
        self.cur = header
        if cond is not None:
            br = self.emit(Branch(self.expr(cond)), jnode(cond))
            br.on_true = bblock
            self.edge(self.cur, bblock)
            if not (cond.type == "true" or (cond.type == "parenthesized_expression" and
                                            text(cond).strip("() \t\n") == "true")):
                self.edge(self.cur, after)
                br.on_false = after
        else:
            self.edge(self.cur, bblock)               # for (;;)
        self.loop_stack.append((upd, after))
        self.cur = bblock
        self.suite(self.block_of(body))
        self.edge(self.cur, upd)
        self.loop_stack.pop()
        if updates:
            self.cur = upd
            for u in updates:
                self.expr(u)
            self.edge(self.cur, header)
        self.cur = after

    def switch(self, s, as_value: bool) -> Operand:
        """Each label gets a test; a group's body falls through to the next group's unless it
        breaks. ``case X ->`` rules never fall through. As an expression, each arm assigns
        the switch's value to a fresh local."""
        subject = self.expr(s.child_by_field_name("condition"))
        body = s.child_by_field_name("body")
        arms = [c for c in (body.named_children if body is not None else [])
                if c.type in ("switch_block_statement_group", "switch_rule")]
        after = self.block()
        self._nswitch += 1
        result = f"switch@{self._nswitch}"
        self.loop_stack.append((None, after))        # break leaves the switch, continue does not
        self.yield_stack = getattr(self, "yield_stack", [])
        self.yield_stack.append((result, after))
        bodies = [self.block("case") for _ in arms]
        default = None
        for i, arm in enumerate(arms):
            labels = [c for c in arm.named_children if c.type == "switch_label"]
            values, is_default = [], False
            for lab in labels:
                kids = lab.named_children
                if not kids or text(lab).strip().startswith("default"):
                    is_default = True
                values += kids
            if is_default:
                default = bodies[i]
            if values:
                tests = []
                for v in values:
                    t = self.temp()
                    self.emit(Compare(t, ("==",), (subject, self.expr(v))), jnode(v))
                    tests.append(Var(t))
                cond = tests[0] if len(tests) == 1 else self.build("or", tests, jnode(arm))
                nxt = self.block("next case")
                br = self.emit(Branch(cond), jnode(arm))
                br.on_true, br.on_false = bodies[i], nxt
                self.edge(self.cur, bodies[i])
                self.edge(self.cur, nxt)
                self.cur = nxt
        self.edge(self.cur, default or after)       # no label matched
        for i, arm in enumerate(arms):
            self.cur = bodies[i]
            if arm.type == "switch_rule":
                parts = [c for c in arm.named_children if c.type != "switch_label"]
                for p in parts:
                    if p.type == "expression_statement" and as_value:
                        inner = p.named_children[0] if p.named_children else None
                        if inner is not None:
                            self.emit(Assign(result, self.expr(inner), label="switch value", quiet=True), jnode(p))
                    else:
                        self.stmt(p)
                self.edge(self.cur, after)
            else:
                self.suite(self.block_of(arm))
                self.edge(self.cur, bodies[i + 1] if i + 1 < len(arms) else after)   # fall through
        self.loop_stack.pop()
        self.yield_stack.pop()
        self.cur = after
        return Var(result)

    def try_(self, s):
        dispatch = self.block("exception dispatch")
        self.edge(self.cur, dispatch)
        res = s.child_by_field_name("resources")
        if res is not None:
            for r in res.named_children:
                if r.type == "resource":
                    name = text(r.child_by_field_name("name"))
                    if name:
                        self.fn.decl_types[name] = type_name(r.child_by_field_name("type")) or "var"
                    value = r.child_by_field_name("value")
                    if value is not None and name:
                        self.emit(Assign(name, self.expr(value), label=name), jnode(r))
                    elif r.named_children:
                        self.expr(r.named_children[-1])
        self.try_stack.append(dispatch)
        body = self.block("try")
        self.edge(self.cur, body)
        self.cur = body
        self.suite(self.block_of(s.child_by_field_name("body")))
        self.try_stack.pop()
        fin = next((c for c in s.named_children if c.type == "finally_clause"), None)
        after = self.block("finally" if fin is not None else "")
        self.edge(self.cur, after)
        catches = [c for c in s.named_children if c.type == "catch_clause"]
        for c in catches:
            hb = self.block("catch")
            self.edge(dispatch, hb)
            self.cur = hb
            self.suite(self.block_of(c.child_by_field_name("body")))
            self.edge(self.cur, after)
        if not catches:
            self.edge(dispatch, after)
        self.cur = after
        if fin is not None:
            for b in fin.named_children:
                self.suite(self.block_of(b))

    # -- expressions -------------------------------------------------------------------------

    def expr(self, e) -> Operand:
        if e is None:
            return Const(None)
        op = self._jexpr(e)
        self.fn.operand_of[id(e)] = op
        return op

    def _jexpr(self, e) -> Operand:
        t = e.type
        if t in _LITERALS:
            return Const(literal(e))
        if t in ("identifier", "this", "super"):
            return Var(text(e))
        if t == "parenthesized_expression":
            return self.expr(e.named_children[0]) if e.named_children else Const(None)
        if t == "field_access":
            obj = self.expr(e.child_by_field_name("object"))
            path = dotted_name(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, text(e.child_by_field_name("field")), path=path, env_path=path), jnode(e))
            return Var(tmp)
        if t == "array_access":
            arr = self.expr(e.child_by_field_name("array"))
            idx = self.expr(e.child_by_field_name("index"))
            tmp = self.temp()
            self.emit(LoadSub(tmp, arr, idx), jnode(e))
            return Var(tmp)
        if t == "method_invocation":
            return self.call(e)
        if t == "object_creation_expression":
            ty = type_name(e.child_by_field_name("type")) or "Object"
            args = e.child_by_field_name("arguments")
            ops = tuple(self.expr(a) for a in (args.named_children if args is not None else []))
            tmp = self.temp()
            self.emit(Call(tmp, ty, ops, method="<init>", new=True), jnode(e))
            self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t in ("array_creation_expression", "array_initializer"):
            if t == "array_creation_expression":
                init = e.child_by_field_name("value")
                for d in e.named_children:
                    if d.type == "dimensions_expr":
                        self.expr(d.named_children[0] if d.named_children else None)
                parts = [self.expr(x) for x in (init.named_children if init is not None else [])]
                elem = type_name(e.child_by_field_name("type"))
            else:
                parts = [self.expr(x) for x in e.named_children]
                elem = None
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), jnode(e))
            if elem:
                self.fn.temp_types[tmp] = elem + "[]"
            return Var(tmp)
        if t == "binary_expression":
            op = text(e.child_by_field_name("operator"))
            left = self.expr(e.child_by_field_name("left"))
            right = self.expr(e.child_by_field_name("right"))
            tmp = self.temp()
            if op in _CMP_OPS:
                self.emit(Compare(tmp, (op,), (left, right)), jnode(e))
            elif op in ("&&", "||"):
                self.emit(Build(tmp, "and" if op == "&&" else "or", (left, right)), jnode(e))
            else:
                self.emit(BinOp(tmp, op, left, right), jnode(e))
            return Var(tmp)
        if t == "unary_expression":
            op = text(e.child_by_field_name("operator"))
            v = self.expr(e.child_by_field_name("operand"))
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not" if op == "!" else op, v), jnode(e))
            return Var(tmp)
        if t == "update_expression":
            target = e.named_children[0] if e.named_children else None
            v = self.expr(target)
            if target is not None and target.type == "identifier":
                tmp = self.temp()
                self.emit(BinOp(tmp, "+" if "++" in text(e) else "-", v, Const(1)), jnode(e))
                self.emit(Assign(text(target), Var(tmp), label=text(target), quiet=True), jnode(e))
            return v
        if t == "ternary_expression":
            cond = self.expr(e.child_by_field_name("condition"))
            a = self.expr(e.child_by_field_name("consequence"))
            b = self.expr(e.child_by_field_name("alternative"))
            tmp = self.temp()
            self.emit(Build(tmp, "select", (a, b), cond=cond), jnode(e))
            return Var(tmp)
        if t == "cast_expression":
            v = self.expr(e.child_by_field_name("value"))
            tmp = self.temp()
            self.emit(Build(tmp, "cast", (v,)), jnode(e))
            ty = type_name(e.child_by_field_name("type"))
            if ty:
                self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t == "instanceof_expression":
            self.expr(e.child_by_field_name("left"))
            tmp = self.temp()
            self.emit(Build(tmp, "pattern", ()), jnode(e))
            return Var(tmp)
        if t == "assignment_expression":
            return self.assign(e)
        if t in ("switch_expression",):
            return self.switch(e, as_value=True)
        if t in ("lambda_expression", "method_reference", "class_literal"):
            return Const(None)
        for c in e.named_children:                   # anything new: evaluate the parts
            self.expr(c)
        return Const(None)

    def call(self, e) -> Operand:
        obj = e.child_by_field_name("object")
        name = text(e.child_by_field_name("name"))
        receiver = self.expr(obj) if obj is not None else None
        args = e.child_by_field_name("arguments")
        nodes = [a for a in (args.named_children if args is not None else []) if a.type != "comment"]
        ops = tuple(Const(None) if a.type == "lambda_expression" else self.expr(a) for a in nodes)
        base = dotted_name(obj) if obj is not None else None
        tmp = self.temp()
        self.emit(Call(tmp, f"{base}.{name}" if base else name, ops, receiver=receiver, method=name), jnode(e))
        for k, a in enumerate(nodes):
            if a.type == "lambda_expression":
                self.java_lambda(a, tmp, k)
        return Var(tmp)

    def java_lambda(self, e, dst: str, k: int) -> Operand:
        """A lambda passed as argument ``k``: its body lowered after the call, as code that may
        run, each parameter bound to ``@cbarg(dst, i, k)`` (what the callee calls it with, when a
        summary says so), ``return`` leaving the lambda."""
        self._nlambda += 1
        result = f"lambda@{self._nlambda}"
        after = self.block("after lambda")
        body = self.block("lambda")
        self.edge(self.cur, body)
        self.edge(self.cur, after)                           # it may not run at all
        self.cur = body
        saved_loops, self.loop_stack = self.loop_stack, []
        self.ret_stack.append((after, result))
        try:
            ps = e.child_by_field_name("parameters")
            plist = [ps] if ps is not None and ps.type == "identifier" else                 [c for c in (ps.named_children if ps is not None else []) if c.type != "comment"]
            for i, p in enumerate(plist):
                nm = p if p.type == "identifier" else p.child_by_field_name("name")
                if nm is None:
                    continue
                pname = text(nm)
                ty = type_name(p.child_by_field_name("type")) if p.type != "identifier" else None
                self.fn.decl_types[pname] = ty or "var"
                tmp = self.temp()
                self.emit(Call(tmp, "@cbarg", (Var(dst), Const(i), Const(k)), method="@cbarg"), jnode(p))
                self.emit(Assign(pname, Var(tmp), label=pname, quiet=True), jnode(p))
            b = e.child_by_field_name("body")
            if b is not None and b.type == "block":
                self.suite(self.block_of(b))
            elif b is not None:                              # x -> expr
                self.emit(Assign(result, self.expr(b), label="lambda result", quiet=True), jnode(b))
            self.edge(self.cur, after)
        finally:
            self.ret_stack.pop()
            self.loop_stack = saved_loops
        self.cur = after
        return Var(result)

    def assign(self, e) -> Operand:
        left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
        op = text(e.child_by_field_name("operator"))
        v = self.expr(right)
        if op != "=":                                # x += y
            cur = self.expr(left)
            tmp = self.temp()
            self.emit(BinOp(tmp, op[:-1], cur, v), jnode(e))
            v = Var(tmp)
        at = jnode(e)
        if left.type == "identifier":
            self.emit(Assign(text(left), v, label=text(left)), at)
        elif left.type == "field_access":
            obj = self.expr(left.child_by_field_name("object"))
            self.emit(StoreAttr(obj, text(left.child_by_field_name("field")), v, path=dotted_name(left),
                                label=dotted_name(left) or ""), at)
        elif left.type == "array_access":
            arr_node = left.child_by_field_name("array")
            arr = self.expr(arr_node)
            idx = self.expr(left.child_by_field_name("index"))
            self.emit(StoreSub(arr, idx, v, path=dotted_name(arr_node), label=dotted_name(arr_node) or ""), at)
        return v


# -- compilation units -------------------------------------------------------------------------

@dataclass
class JavaMethod:
    name: str
    cls: "JavaClass"
    params: List[Tuple[str, str]]          # (name, declared type)
    returns: Optional[str]                 # declared return type; None for constructors and void
    is_static: bool
    node: object = field(repr=False, default=None)
    _fn: Optional[FunctionIL] = field(repr=False, default=None)
    lowerer: object = field(repr=False, default=None)        # the language's lower function (C#: lower_csharp)

    @property
    def is_ctor(self) -> bool:
        return self.name == "<init>"

    @property
    def fn(self) -> FunctionIL:
        if self._fn is None:
            self._fn = (self.lowerer or lower_method)(self)
        return self._fn

    @property
    def qualname(self) -> str:
        return f"{self.cls.fqn}.{self.name}"


@dataclass
class JavaClass:
    name: str
    fqn: str
    kind: str                              # class, interface, enum, record
    superclass: Optional[str]
    interfaces: List[str]
    fields: Dict[str, str] = field(default_factory=dict)         # name -> declared type
    constants: Dict[str, object] = field(default_factory=dict)   # static final literal fields
    statics: Set[str] = field(default_factory=set)               # static fields (shared by every instance)
    methods: List[JavaMethod] = field(default_factory=list)
    outer: Optional["JavaClass"] = None
    namespace: str = ""                    # C#: the enclosing namespace (Java: the unit's package)


@dataclass
class JavaUnit:
    path: str
    package: str
    imports: Dict[str, str]                # simple name -> fully qualified name
    wildcards: List[str]                   # packages imported with .*
    classes: List[JavaClass]
    lines: List[str]
    errors: int = 0                        # syntax error nodes tree-sitter recovered from
    aliases: Dict[str, str] = field(default_factory=dict)   # C#: using X = A.B;


def parse_unit(path: str, source: str) -> JavaUnit:
    tree = parser().parse(source.encode("utf-8"))
    root = tree.root_node
    package, imports, wildcards = "", {}, []
    classes: List[JavaClass] = []
    for c in root.named_children:
        if c.type == "package_declaration":
            n = next((x for x in c.named_children if x.type in ("scoped_identifier", "identifier")), None)
            package = text(n).replace(" ", "")
        elif c.type == "import_declaration":
            is_static = any(not x.is_named and text(x) == "static" for x in c.children)
            n = next((x for x in c.named_children if x.type in ("scoped_identifier", "identifier")), None)
            name = text(n).replace(" ", "")
            if any(x.type == "asterisk" for x in c.named_children):
                if not is_static:
                    wildcards.append(name)
            elif name and not is_static:
                imports[name.rsplit(".", 1)[-1]] = name
    for c in root.named_children:
        _collect_classes(c, package, None, classes)
    errors = _count_errors(root)
    return JavaUnit(path, package, imports, wildcards, classes, source_lines(source), errors)


def _count_errors(n, limit=50) -> int:
    count, stack = 0, [n]
    while stack and count < limit:
        x = stack.pop()
        if x.type == "ERROR" or x.is_missing:
            count += 1
        stack.extend(x.children)
    return count


_CLASS_KINDS = {"class_declaration": "class", "interface_declaration": "interface", "enum_declaration": "enum",
                "record_declaration": "record"}


def _collect_classes(n, package: str, outer: Optional[JavaClass], out: List[JavaClass]):
    kind = _CLASS_KINDS.get(n.type)
    if kind is None:
        return
    name = text(n.child_by_field_name("name"))
    fqn = f"{outer.fqn}.{name}" if outer else (f"{package}.{name}" if package else name)
    sup = n.child_by_field_name("superclass")
    supername = type_name(sup.named_children[0]) if sup is not None and sup.named_children else None
    ifaces = []
    for fld in ("interfaces", "extends_interfaces"):
        i = n.child_by_field_name(fld)
        if i is not None:
            for tl in i.named_children:
                ifaces += [type_name(x) for x in (tl.named_children if tl.type == "type_list" else [tl]) if type_name(x)]
    cls = JavaClass(name, fqn, kind, supername, ifaces, outer=outer)
    out.append(cls)
    body = n.child_by_field_name("body")
    for m in (body.named_children if body is not None else []):
        if m.type == "field_declaration":
            ty = type_name(m.child_by_field_name("type")) or "Object"
            mods = text(next((x for x in m.named_children if x.type == "modifiers"), None))
            for d in m.children_by_field_name("declarator"):
                fname = text(d.child_by_field_name("name"))
                cls.fields[fname] = ty
                if "static" in mods.split():
                    cls.statics.add(fname)
                value = d.child_by_field_name("value")
                if value is not None and value.type in _LITERALS and "static" in mods and "final" in mods:
                    cls.constants[fname] = literal(value)
        elif m.type in ("method_declaration", "constructor_declaration", "compact_constructor_declaration"):
            mods = text(next((x for x in m.named_children if x.type == "modifiers"), None))
            params = []
            ps = m.child_by_field_name("parameters")
            for p in (ps.named_children if ps is not None else []):
                if p.type in ("formal_parameter", "spread_parameter"):
                    pname = p.child_by_field_name("name")
                    if pname is None:            # spread_parameter: the declarator holds the name
                        decl = next((x for x in p.named_children if x.type == "variable_declarator"), None)
                        pname = decl.child_by_field_name("name") if decl is not None else None
                    ptype = type_name(p.child_by_field_name("type")) or \
                        type_name(next((x for x in p.named_children if x.type.endswith("type")), None)) or "Object"
                    if p.type == "spread_parameter":
                        ptype += "[]"
                    params.append((text(pname), ptype))
            is_ctor = m.type != "method_declaration"
            rtype = None if is_ctor else type_name(m.child_by_field_name("type"))
            cls.methods.append(JavaMethod("<init>" if is_ctor else text(m.child_by_field_name("name")), cls, params,
                                          None if rtype == "void" else rtype, "static" in mods, m))
        elif m.type in _CLASS_KINDS:
            _collect_classes(m, package, cls, out)


def lower_method(m: JavaMethod) -> FunctionIL:
    lo = JavaLowerer(f"{m.cls.name}.{m.name}")
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
    body = m.node.child_by_field_name("body") if m.node is not None else None
    if body is not None:
        lo.suite(lo.block_of(body))
    return lo.finish()
