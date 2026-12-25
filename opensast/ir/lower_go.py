"""Go frontend: lower a tree-sitter Go syntax tree to the IL, one FunctionIL per function.

Go reuses the Java project model (``opensast.analyzers.java_taint``), with these mappings
(``opensast.analyzers.go_taint`` resolves the names):

* **Files and packages.** Every file gets one class for its package-level functions
  (``<dir>@<file>``) and one per receiver type for its methods (``<dir>.T@<file>``), so each
  function knows its own file. Their ``outer`` class is the package (``<dir>``), which holds
  the package-level ``var``s as fields and ``const``s as constants; a struct type ``T`` is a
  class ``<dir>.T`` with the struct's fields. The project joins the per-file parts.
* **Receivers.** A method's receiver (``func (p *Profile) M()``) is ``this``: the lowering
  starts with ``p = this`` and the receiver's type is ``p``'s declared type.
* **Types** are written with the import alias (``sql.DB``, ``*http.Request``); ``*T`` is ``T``,
  ``[]T`` is ``T[]``, maps are ``map``. Packages are types too: ``exec.Command(x)`` is the
  method ``Command`` on the type ``os/exec``, as in the packs.
* **Several results.** ``a, b := f()`` binds ``a`` to the call's value (so ``a`` gets its type)
  and ``b`` to its element 1; a function returning several values returns them as a list.
* **Function literals** (``func(w http.ResponseWriter, r *http.Request) {...}``) are lowered as
  functions of their own, named ``func@<line>``: an HTTP handler written inline is analysed like
  a named one. Captured variables are not followed into them.
* A struct literal ``T{A: x}`` is ``new T`` followed by a store to each named field; a map or
  slice literal is a container.

The grammar (``tree-sitter-go``) is an optional install (``pip install --force-reinstall opensast``);
without it a scan stops and says how to reinstall.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Return,
                 StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, jnode, text, _count_errors
from ..models import source_lines

_PARSER = None


def available() -> bool:
    """True when the optional Go grammar is installed."""
    try:
        import tree_sitter_go  # noqa: F401
        import tree_sitter  # noqa: F401
        return True
    except ImportError:
        return False


def parser():
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_go
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise TreeSitterMissing('OpenSAST\'s Go engine needs tree-sitter-go: pip install --force-reinstall opensast') from exc
        _PARSER = Parser(Language(tree_sitter_go.language()))
    return _PARSER


_ESC = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"'}


def _unescape(body: str) -> str:
    def rep(m):
        e = m.group(1)
        if e[0] in "xuU":
            try:
                return chr(int(e[1:], 16))
            except ValueError:
                return e
        if e[0] in "01234567":
            return chr(int(e, 8))
        return _ESC.get(e, e)
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{3}|.)", rep, body)


def literal(n):
    t, s = n.type, text(n)
    if t == "interpreted_string_literal":
        return _unescape(s[1:-1])
    if t == "raw_string_literal":
        return s[1:-1].replace("\r", "")
    if t == "rune_literal":
        v = _unescape(s[1:-1])
        return ord(v) if len(v) == 1 else None
    if t == "int_literal":
        v = s.replace("_", "").lower()
        try:
            if v.startswith("0x"):
                return int(v, 16)
            if v.startswith("0b"):
                return int(v, 2)
            if v.startswith("0o") or (len(v) > 1 and v.startswith("0")):
                return int(v.replace("0o", ""), 8)
            return int(v)
        except ValueError:
            return None
    if t == "float_literal":
        try:
            return float(s.replace("_", ""))
        except ValueError:
            return None
    if t == "true":
        return True
    if t == "false":
        return False
    return None


_LITERALS = {"interpreted_string_literal", "raw_string_literal", "rune_literal", "int_literal", "float_literal",
             "imaginary_literal", "true", "false", "nil", "iota"}
_CMP_OPS = {"==", "!=", "<", "<=", ">", ">="}
_BUILTIN_PASS = {"string", "append", "copy", "min", "max"}      # results carry their arguments' data


def type_name(n) -> Optional[str]:
    """A Go type as the packs and the project name it: ``*sql.DB`` -> ``sql.DB`` (the alias is
    resolved later), ``[]string`` -> ``string[]``, ``map[string]int`` -> ``map``."""
    if n is None:
        return None
    t = n.type
    if t in ("pointer_type", "parenthesized_type"):
        inner = next((c for c in n.named_children), None)
        return type_name(inner)
    if t in ("slice_type", "array_type"):
        inner = type_name(n.child_by_field_name("element"))
        return (inner or "interface{}") + "[]"
    if t == "map_type":
        return "map"
    if t == "qualified_type":
        return f"{text(n.child_by_field_name('package'))}.{text(n.child_by_field_name('name'))}"
    if t == "generic_type":
        return type_name(n.child_by_field_name("type"))
    if t in ("interface_type", "struct_type", "function_type", "channel_type"):
        return {"interface_type": "interface{}", "struct_type": "struct{}", "function_type": "func",
                "channel_type": "chan"}[t]
    if t in ("type_identifier", "identifier", "field_identifier", "package_identifier"):
        return text(n)
    return re.sub(r"\s+", "", text(n)) or None


def dotted_name(n) -> Optional[str]:
    """``a.b.c`` for identifiers and selectors only."""
    if n is None:
        return None
    if n.type in ("identifier", "package_identifier", "field_identifier", "type_identifier"):
        return text(n)
    if n.type == "selector_expression":
        obj = dotted_name(n.child_by_field_name("operand"))
        f = n.child_by_field_name("field")
        return f"{obj}.{text(f)}" if obj and f is not None else None
    if n.type == "parenthesized_expression" and n.named_children:
        return dotted_name(n.named_children[0])
    return None


def _operator(n) -> str:
    """The operator of a binary or unary expression (an unnamed child in tree-sitter-go)."""
    for c in n.children:
        if not c.is_named:
            return text(c)
    return ""


def _unwrap(n):
    """``literal_element`` wraps the expression or nested literal it holds."""
    while n is not None and n.type == "literal_element" and n.named_children:
        n = n.named_children[0]
    return n


class GoLowerer(JavaLowerer):
    def __init__(self, name: str):
        super().__init__(name)
        self._nfunc = 0

    # -- statements --------------------------------------------------------------------------

    def block_of(self, n) -> list:
        if n is None:
            return []
        if n.type == "block":
            n = next((c for c in n.named_children if c.type == "statement_list"), None)
            if n is None:
                return []
        if n.type == "statement_list":
            return list(n.named_children)
        return [n]

    def stmt(self, s):
        t = s.type
        if not s.is_named or t in ("comment", "empty_statement", "type_declaration", "label_name"):
            return
        if t in ("block", "statement_list"):
            self.suite(self.block_of(s))
        elif t in ("short_var_declaration", "assignment_statement"):
            left, right = s.child_by_field_name("left"), s.child_by_field_name("right")
            op = _operator(s) if t == "assignment_statement" else ":="
            self.assign_lists(left.named_children if left is not None else [],
                              right.named_children if right is not None else [], op, s)
        elif t in ("var_declaration", "const_declaration"):
            self.declare(s)
        elif t == "expression_statement":
            for c in s.named_children:
                self.expr(c)
        elif t in ("inc_statement", "dec_statement"):
            target = s.named_children[0] if s.named_children else None
            v = self.expr(target)
            if target is not None and target.type == "identifier":
                tmp = self.temp()
                self.emit(BinOp(tmp, "+" if t == "inc_statement" else "-", v, Const(1)), jnode(s))
                self.emit(Assign(text(target), Var(tmp), label=text(target), quiet=True), jnode(s))
        elif t == "if_statement":
            init = s.child_by_field_name("initializer")
            if init is not None:
                self.stmt(init)
            br = self.emit(Branch(self.expr(s.child_by_field_name("condition"))), jnode(s))
            then, els, after = self.block("then"), self.block("else"), self.block()
            br.on_true, br.on_false = then, els
            self.edge(self.cur, then)
            self.edge(self.cur, els)
            self.cur = then
            self.suite(self.block_of(s.child_by_field_name("consequence")))
            self.edge(self.cur, after)
            self.cur = els
            alt = s.child_by_field_name("alternative")
            if alt is not None:
                self.stmt(alt) if alt.type == "if_statement" else self.suite(self.block_of(alt))
            self.edge(self.cur, after)
            self.cur = after
        elif t == "for_statement":
            self.for_(s)
        elif t in ("expression_switch_statement", "type_switch_statement", "select_statement"):
            self.switch_go(s)
        elif t == "return_statement":
            vals = next((c for c in s.named_children if c.type == "expression_list"), None)
            parts = [self.expr(v) for v in (vals.named_children if vals is not None else [])]
            if not parts:
                value: Operand = Const(None)
            elif len(parts) == 1:
                value = parts[0]
            else:
                tmp = self.temp()
                self.emit(Build(tmp, "list", tuple(parts)), jnode(s))
                value = Var(tmp)
            self.emit(Return(value), jnode(s))
            self.edge(self.cur, self.fn.exit)
            self.dead()
        elif t in ("go_statement", "defer_statement", "send_statement"):
            for c in s.named_children:
                self.expr(c)
        elif t == "break_statement":
            if self.loop_stack:
                self.edge(self.cur, self.loop_stack[-1][1])
            self.dead()
        elif t == "continue_statement":
            for cont, _brk in reversed(self.loop_stack):
                if cont is not None:
                    self.edge(self.cur, cont)
                    break
            self.dead()
        elif t in ("goto_statement", "fallthrough_statement"):
            pass                                     # fallthrough is handled by switch_go
        elif t == "labeled_statement":
            for c in s.named_children:
                if c.type != "label_name":
                    self.stmt(c)
        else:
            for c in s.named_children:               # anything new: evaluate the parts
                if c.type.endswith(("_expression", "_statement")):
                    self.expr(c) if c.type.endswith("_expression") else self.stmt(c)

    def declare(self, s):
        """``var a, b T = x, y`` and ``const``: declared types, values, and constants."""
        specs = [c for c in s.named_children if c.type in ("var_spec", "const_spec")]
        for lst in (c for c in s.named_children if c.type in ("var_spec_list", "const_spec_list")):
            specs += [c for c in lst.named_children if c.type in ("var_spec", "const_spec")]
        for spec in specs:
            names = [text(n) for n in spec.children_by_field_name("name")]
            ty = type_name(spec.child_by_field_name("type"))
            for nm in names:
                if ty:
                    self.fn.decl_types[nm] = ty
            vals = spec.child_by_field_name("value")
            if vals is not None:
                self.assign_lists([n for n in spec.children_by_field_name("name")], vals.named_children, "=", spec)

    def assign_lists(self, lefts, rights, op, s):
        at = jnode(s)
        if op not in ("=", ":="):                    # a += b
            if lefts and rights:
                cur = self.expr(lefts[0])
                tmp = self.temp()
                self.emit(BinOp(tmp, op[:-1], cur, self.expr(rights[0])), at)
                self.store(lefts[0], Var(tmp), at)
            return
        if len(rights) == 1 and len(lefts) > 1:      # a, b := f()
            v = self.expr(rights[0])
            for i, left in enumerate(lefts):
                if i == 0:
                    self.store(left, v, at)
                else:
                    tmp = self.temp()
                    self.emit(LoadSub(tmp, v, Const(i)), at)
                    self.store(left, Var(tmp), at)
            return
        values = [self.expr(r) for r in rights]      # all right-hand sides before any store
        for left, v in zip(lefts, values):
            self.store(left, v, at)

    def store(self, left, v: Operand, at):
        if left is None:
            return
        t = left.type
        while t in ("parenthesized_expression",) or (t == "unary_expression" and _operator(left) == "*"):
            left = left.named_children[0] if t == "parenthesized_expression" else left.child_by_field_name("operand")
            t = left.type
        if t == "identifier":
            if text(left) != "_":
                self.emit(Assign(text(left), v, label=text(left)), at)
        elif t == "selector_expression":
            obj = self.expr(left.child_by_field_name("operand"))
            self.emit(StoreAttr(obj, text(left.child_by_field_name("field")), v, path=dotted_name(left),
                                label=dotted_name(left) or ""), at)
        elif t == "index_expression":
            arr_node = left.child_by_field_name("operand")
            arr = self.expr(arr_node)
            idx = self.expr(left.child_by_field_name("index"))
            self.emit(StoreSub(arr, idx, v, path=dotted_name(arr_node), label=dotted_name(arr_node) or ""), at)
        else:
            self.expr(left)

    def for_(self, s):
        body = s.child_by_field_name("body")
        clause = next((c for c in s.named_children if c.type in ("for_clause", "range_clause")), None)
        if clause is not None and clause.type == "range_clause":
            left = clause.child_by_field_name("left")
            names = left.named_children if left is not None else []
            it = self.expr(clause.child_by_field_name("right"))
            header, bblock, after = self.block("loop header"), self.block("loop body"), self.block()
            self.edge(self.cur, header)
            self.edge(header, bblock)
            self.edge(header, after)
            self.loop_stack.append((header, after))
            self.cur = bblock
            at = jnode(clause)
            if len(names) >= 1:                      # the key (an index for slices)
                k = self.temp()
                self.emit(LoadSub(k, it, Var("@key")), at)
                self.store(names[0], Var(k), at)
            if len(names) >= 2:                      # the element
                e = self.temp()
                self.emit(LoadSub(e, it, Var("@each")), at)
                self.store(names[1], Var(e), at)
            self.suite(self.block_of(body))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = after
            return
        if clause is not None:                       # for init; cond; update
            init = clause.child_by_field_name("initializer")
            if init is not None:
                self.stmt(init)
            upd = clause.child_by_field_name("update")
            self.loop(clause.child_by_field_name("condition"), body, s, updates=[upd] if upd is not None else [])
            return
        cond = next((c for c in s.named_children if c is not body and c.type != "comment"), None)
        self.loop(cond, body, s)                     # for cond {} and for {}

    def switch_go(self, s):
        """Expression, type and select switches: each case gets a test (unknown for type and
        communication cases); a case ending in ``fallthrough`` runs on into the next."""
        init = s.child_by_field_name("initializer")
        if init is not None:
            self.stmt(init)
        value = s.child_by_field_name("value")
        subject = self.expr(value) if value is not None else None
        alias = s.child_by_field_name("alias")
        if alias is not None and subject is not None:          # switch t := x.(type)
            for a in alias.named_children:
                tmp = self.temp()
                self.emit(Build(tmp, "cast", (subject,)), jnode(a))
                self.store(a, Var(tmp), jnode(a))
        arms = [c for c in s.named_children if c.type in ("expression_case", "default_case", "type_case",
                                                          "communication_case")]
        after = self.block()
        self.loop_stack.append((None, after))        # break leaves the switch
        bodies = [self.block("case") for _ in arms]
        default = None
        for i, arm in enumerate(arms):
            if arm.type == "default_case":
                default = bodies[i]
                continue
            if arm.type == "expression_case":
                vals = arm.child_by_field_name("value")
                tests = []
                for v in (vals.named_children if vals is not None else []):
                    if subject is None:
                        tests.append(self.expr(v))  # switch { case cond: }
                    else:
                        t = self.temp()
                        self.emit(Compare(t, ("==",), (subject, self.expr(v))), jnode(v))
                        tests.append(Var(t))
                cond = tests[0] if len(tests) == 1 else (self.build("or", tests, jnode(arm)) if tests else Const(None))
            else:                                    # a type or channel case: either way
                if arm.type == "communication_case":
                    comm = arm.child_by_field_name("communication")
                    if comm is not None:
                        self.stmt(comm)
                tmp = self.temp()
                self.emit(Build(tmp, "pattern", ()), jnode(arm))
                cond = Var(tmp)
            nxt = self.block("next case")
            br = self.emit(Branch(cond), jnode(arm))
            br.on_true, br.on_false = bodies[i], nxt
            self.edge(self.cur, bodies[i])
            self.edge(self.cur, nxt)
            self.cur = nxt
        self.edge(self.cur, default or after)
        for i, arm in enumerate(arms):
            self.cur = bodies[i]
            stmts = [c for c in arm.named_children if c.type == "statement_list"]
            body = stmts[0].named_children if stmts else []
            self.suite(body)
            falls = bool(body) and body[-1].type == "fallthrough_statement"
            self.edge(self.cur, bodies[i + 1] if falls and i + 1 < len(arms) else after)
        self.loop_stack.pop()
        self.cur = after

    # -- expressions -------------------------------------------------------------------------

    def _jexpr(self, e) -> Operand:
        t = e.type
        if t in _LITERALS:
            return Const(literal(e))
        if t == "identifier":
            return Var(text(e))
        if t == "parenthesized_expression":
            return self.expr(e.named_children[0]) if e.named_children else Const(None)
        if t == "selector_expression":
            obj = self.expr(e.child_by_field_name("operand"))
            path = dotted_name(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, text(e.child_by_field_name("field")), path=path, env_path=path), jnode(e))
            return Var(tmp)
        if t == "index_expression":
            obj = self.expr(e.child_by_field_name("operand"))
            idx = self.expr(e.child_by_field_name("index"))
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), jnode(e))
            return Var(tmp)
        if t == "slice_expression":
            obj = self.expr(e.child_by_field_name("operand"))
            for f in ("start", "end", "capacity"):
                self.expr(e.child_by_field_name(f)) if e.child_by_field_name(f) is not None else None
            tmp = self.temp()
            self.emit(Build(tmp, "cast", (obj,)), jnode(e))
            return Var(tmp)
        if t == "call_expression":
            return self.call(e)
        if t in ("type_conversion_expression", "type_assertion_expression"):
            v = self.expr(e.child_by_field_name("operand"))
            tmp = self.temp()
            self.emit(Build(tmp, "cast", (v,)), jnode(e))
            ty = type_name(e.child_by_field_name("type"))
            if ty:
                self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t == "unary_expression":
            op = _operator(e)
            v = self.expr(e.child_by_field_name("operand"))
            if op in ("&", "*", "<-"):               # address, dereference, receive: the same data
                return v
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not" if op == "!" else op, v), jnode(e))
            return Var(tmp)
        if t == "binary_expression":
            op = _operator(e)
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
        if t == "composite_literal":
            return self.composite(e)
        if t == "literal_value":
            parts = [self.expr(_unwrap(x.child_by_field_name("value")) if x.type == "keyed_element" else _unwrap(x))
                     for x in e.named_children if x.type in ("keyed_element", "literal_element")]
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), jnode(e))
            return Var(tmp)
        if t == "func_literal":
            return Const(None)                       # lowered as a function of its own
        if t.endswith("_statement"):                 # a for loop's update clause
            self.stmt(e)
            return Const(None)
        for c in e.named_children:                   # anything new: evaluate the parts
            self.expr(c)
        return Const(None)

    def composite(self, e) -> Operand:
        tnode = e.child_by_field_name("type")
        ty = type_name(tnode)
        body = e.child_by_field_name("body")
        elems = [x for x in (body.named_children if body is not None else []) if x.type in ("keyed_element",
                                                                                              "literal_element")]
        at = jnode(e)
        if tnode is not None and tnode.type in ("map_type", "slice_type", "array_type", "implicit_length_array_type"):
            parts = []
            for x in elems:
                if x.type == "keyed_element":
                    if tnode.type == "map_type":
                        parts.append(self.expr(_unwrap(x.child_by_field_name("key"))))
                    parts.append(self.expr(_unwrap(x.child_by_field_name("value"))))
                else:
                    parts.append(self.expr(_unwrap(x)))
            tmp = self.temp()
            self.emit(Build(tmp, "dict" if tnode.type == "map_type" else "list", tuple(parts)), at)
            if ty:
                self.fn.temp_types[tmp] = ty
            return Var(tmp)
        tmp = self.temp()                            # a struct: new T, then its fields
        self.emit(Call(tmp, ty or "struct{}", (), method="<init>", new=True), at)
        if ty:
            self.fn.temp_types[tmp] = ty
        for x in elems:
            if x.type == "keyed_element":
                key = _unwrap(x.child_by_field_name("key"))
                v = self.expr(_unwrap(x.child_by_field_name("value")))
                if key is not None and key.type in ("identifier", "field_identifier"):
                    self.emit(StoreAttr(Var(tmp), text(key), v, path=None, label=text(key)), jnode(x))
            else:
                self.expr(_unwrap(x))
        return Var(tmp)

    def call(self, e) -> Operand:
        fn = e.child_by_field_name("function")
        args_node = e.child_by_field_name("arguments")
        arg_nodes = list(args_node.named_children) if args_node is not None else []
        at = jnode(e)
        tmp = self.temp()
        if fn is not None and fn.type == "identifier":
            name = text(fn)
            if name in ("make", "new") and arg_nodes:            # make(map[string]int), new(T)
                ty = type_name(arg_nodes[0])
                for a in arg_nodes[1:]:
                    self.expr(a)
                if name == "new" or (ty and ty.endswith("[]")) or ty == "map":
                    kind = "dict" if ty == "map" else "list"
                    if name == "new":
                        self.emit(Call(tmp, ty or "struct{}", (), method="<init>", new=True), at)
                    else:
                        self.emit(Build(tmp, kind, ()), at)
                    if ty:
                        self.fn.temp_types[tmp] = ty
                    return Var(tmp)
            if name in _BUILTIN_PASS:                # string(b), append(s, x...): the data goes on
                parts = tuple(self.expr(_unwrap(a)) for a in arg_nodes if not a.type.endswith("_type"))
                self.emit(Build(tmp, "list" if name == "append" else "cast", parts), at)
                if name == "string":
                    self.fn.temp_types[tmp] = "string"
                return Var(tmp)
            ops = tuple(self.expr(a) for a in arg_nodes)
            self.emit(Call(tmp, name, ops, method=name), at)
            return Var(tmp)
        if fn is not None and fn.type == "selector_expression":
            obj = fn.child_by_field_name("operand")
            method = text(fn.child_by_field_name("field"))
            receiver = self.expr(obj)
            ops = tuple(self.expr(a) for a in arg_nodes)
            base = dotted_name(obj)
            self.emit(Call(tmp, f"{base}.{method}" if base else method, ops, receiver=receiver, method=method), at)
            return Var(tmp)
        if fn is not None and fn.type in ("slice_type", "array_type", "map_type", "pointer_type", "qualified_type",
                                          "parenthesized_type", "type_identifier"):
            v = self.expr(arg_nodes[0]) if arg_nodes else Const(None)   # a conversion: []byte(s)
            self.emit(Build(tmp, "cast", (v,)), at)
            ty = type_name(fn)
            if ty:
                self.fn.temp_types[tmp] = ty
            return Var(tmp)
        func = self.expr(fn) if fn is not None else None      # f()(), m[k](x)
        ops = tuple(self.expr(a) for a in arg_nodes)
        self.emit(Call(tmp, None, ops, func=func), at)
        return Var(tmp)


# -- files -----------------------------------------------------------------------------------


def _params(plist) -> List[Tuple[str, str]]:
    out = []
    for p in (plist.named_children if plist is not None else []):
        if p.type not in ("parameter_declaration", "variadic_parameter_declaration"):
            continue
        ty = type_name(p.child_by_field_name("type")) or "interface{}"
        if p.type == "variadic_parameter_declaration":
            ty += "[]"
        names = [text(n) for n in p.children_by_field_name("name")]
        for n in names or ["_"]:
            out.append((n, ty))
    return out


def _result(n) -> Optional[str]:
    """The first result type: ``(string, error)`` -> ``string``."""
    if n is None:
        return None
    if n.type == "parameter_list":
        ps = _params(n)
        return ps[0][1] if ps else None
    return type_name(n)


def pkg_key(path: str) -> str:
    """The project's name for a file's package: its directory (``vulnerability/sqli``; ``.`` for the root)."""
    d = os.path.dirname(path.replace("\\", "/"))
    return d or "."


def parse_unit(path: str, source: str) -> JavaUnit:
    root = parser().parse(source.encode("utf-8")).root_node
    key = pkg_key(path)
    base = os.path.basename(path)
    imports: Dict[str, str] = {}
    wildcards: List[str] = []
    pkg_name = ""
    pkg = JavaClass(key, key, "package", None, [])
    funcs = JavaClass(f"{key}@{base}", f"{key}@{base}", "file", None, [], outer=pkg, namespace=key)
    funcs.fields, funcs.constants = pkg.fields, pkg.constants
    types: Dict[str, JavaClass] = {}
    shadows: Dict[str, JavaClass] = {}

    def shadow(tname: str) -> JavaClass:
        if tname not in shadows:
            fqn = f"{key}.{tname}@{base}"
            c = JavaClass(tname, fqn, "file", f"{key}.{tname}", [], outer=pkg, namespace=key)
            c.fields, c.constants = pkg.fields, pkg.constants
            shadows[tname] = c
        return shadows[tname]

    def add_func(cls: JavaClass, name: str, node, params, result, static: bool, recv=None):
        m = JavaMethod(name, cls, params, result, static, node, lowerer=lower_function)
        m.receiver = recv
        cls.methods.append(m)
        for lit in _func_literals(node.child_by_field_name("body")):
            fm = JavaMethod(f"func@{lit.start_point[0] + 1}", funcs, _params(lit.child_by_field_name("parameters")),
                            _result(lit.child_by_field_name("result")), True, lit, lowerer=lower_function)
            fm.receiver = None
            funcs.methods.append(fm)

    for c in root.named_children:
        t = c.type
        if t == "package_clause":
            pkg_name = text(next((x for x in c.named_children), None))
        elif t == "import_declaration":
            specs = [x for x in c.named_children if x.type == "import_spec"]
            for lst in (x for x in c.named_children if x.type == "import_spec_list"):
                specs += [x for x in lst.named_children if x.type == "import_spec"]
            for sp in specs:
                ipath = literal(sp.child_by_field_name("path")) or ""
                alias = sp.child_by_field_name("name")
                a = text(alias) if alias is not None else ipath.rstrip("/").rsplit("/", 1)[-1]
                if a == ".":
                    wildcards.append(ipath)
                elif a != "_":
                    if alias is None and re.fullmatch(r"v\d+", a) and "/" in ipath:   # gopkg.in/x.v2, .../v5
                        a = ipath.rsplit("/", 2)[-2].split(".")[0]
                    imports[a] = ipath
        elif t == "type_declaration":
            for spec in (x for x in c.named_children if x.type in ("type_spec", "type_alias")):
                tname = text(spec.child_by_field_name("name"))
                body = spec.child_by_field_name("type")
                k = JavaClass(tname, f"{key}.{tname}", "struct", None, [], outer=pkg, namespace=key)
                if body is not None and body.type == "struct_type":
                    fl = next((x for x in body.named_children if x.type == "field_declaration_list"), None)
                    for fd in (fl.named_children if fl is not None else []):
                        if fd.type != "field_declaration":
                            continue
                        fty = type_name(fd.child_by_field_name("type")) or "interface{}"
                        names = [text(n) for n in fd.children_by_field_name("name")]
                        for n in names or [fty.rsplit(".", 1)[-1].rstrip("[]")]:   # embedded field
                            k.fields[n] = fty
                        if not names:
                            k.interfaces.append(fty)                  # embedding: promoted methods
                elif body is not None and body.type not in ("interface_type",):
                    k.superclass = type_name(body)                    # type MyReq http.Request
                elif body is not None:
                    k.kind = "interface"
                types[tname] = k
        elif t in ("var_declaration", "const_declaration"):
            specs = [x for x in c.named_children if x.type in ("var_spec", "const_spec")]
            for lst in (x for x in c.named_children if x.type in ("var_spec_list", "const_spec_list")):
                specs += [x for x in lst.named_children if x.type in ("var_spec", "const_spec")]
            for spec in specs:
                ty = type_name(spec.child_by_field_name("type"))
                vals = spec.child_by_field_name("value")
                vs = vals.named_children if vals is not None else []
                for i, n in enumerate(spec.children_by_field_name("name")):
                    nm = text(n)
                    if spec.type == "const_spec" and i < len(vs) and vs[i].type in _LITERALS - {"nil", "iota"}:
                        pkg.constants[nm] = literal(vs[i])
                    elif ty:
                        pkg.fields[nm] = ty
                    elif i < len(vs) and vs[i].type == "call_expression":
                        pkg.fields.setdefault(nm, "?")                   # typed when the project resolves it
        elif t == "function_declaration":
            name = text(c.child_by_field_name("name"))
            add_func(funcs, name, c, _params(c.child_by_field_name("parameters")),
                     _result(c.child_by_field_name("result")), True)
        elif t == "method_declaration":
            recv = _params(c.child_by_field_name("receiver"))
            rname, rtype = recv[0] if recv else ("_", "interface{}")
            add_func(shadow(rtype.rstrip("[]")), text(c.child_by_field_name("name")), c,
                     _params(c.child_by_field_name("parameters")), _result(c.child_by_field_name("result")), False,
                     (rname, rtype))
    classes = [funcs, *types.values(), *shadows.values()]
    unit = JavaUnit(path, key, imports, wildcards, classes, source_lines(source), _count_errors(root))
    unit.pkg = pkg
    unit.pkg_name = pkg_name
    return unit


def _func_literals(n):
    """Function literals inside ``n``, outermost first (each nested one is found from its parent's)."""
    out, stack = [], [n] if n is not None else []
    while stack:
        x = stack.pop()
        for c in x.named_children:
            if c.type == "func_literal":
                out.append(c)
                stack.append(c)
            else:
                stack.append(c)
    return sorted(out, key=lambda c: c.start_byte)


def has_body(m: JavaMethod) -> bool:
    return m.node is not None and m.node.child_by_field_name("body") is not None


def lower_function(m: JavaMethod) -> FunctionIL:
    lo = GoLowerer(f"{m.cls.name}.{m.name}")
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
    recv = getattr(m, "receiver", None)
    if recv and recv[0] not in ("_", ""):
        lo.fn.decl_types[recv[0]] = recv[1]
        lo.emit(Assign(recv[0], Var("this"), label=recv[0], quiet=True), jnode(m.node))
    body = m.node.child_by_field_name("body") if m.node is not None else None
    if body is not None:
        lo.suite(lo.block_of(body))
    return lo.finish()
