"""Kotlin frontend: lower a tree-sitter Kotlin syntax tree to the IL, in the Java frontend's
structures, so the Java engine and the Java packs apply (Kotlin calls the same libraries).

* **Files.** A file's package and imports (``import a.b.C``, ``a.b.*``, ``a.b.C as D``) are
  the unit's; its top-level functions and properties are static members of the file class
  ``<package>.<File>Kt``, as the compiler makes them.
* **Classes.** ``class``, ``interface``, ``object`` (static members) and ``companion object``
  (static members of the class). The primary constructor's ``val``/``var`` parameters are
  fields, and the constructor ``<init>`` stores them, runs the property initialisers and the
  ``init`` blocks. The first supertype written with a constructor call is the superclass.
* **Types.** Kotlin's names are mapped to Java's (``Int`` -> ``int``, ``String`` ->
  ``java.lang.String``, ``MutableList`` -> ``java.util.List``, ``Array<T>`` -> ``T[]``); ``T?``
  is ``T``.
* **Expressions.** ``a.b`` is a field load (``kotlin_taint`` turns it into the Java getter
  ``getB()`` on a library type, as Kotlin does); ``Foo(x)`` with a capitalised callee is
  ``new Foo(x)``; ``a ?: b`` and ``a ?: return`` are ``or``; ``x!!`` and ``x as T`` are ``x``;
  ``"$a ${b}"`` is a ``+`` chain; ``if``, ``when`` and ``try`` have values.
* **Lambdas** passed to a call (in the parentheses or trailing) are lowered after it, as code
  that may run, like the Java lambdas: ``forEach``/``map``/... give their parameter the
  receiver's elements, ``let``/``also`` the receiver, and otherwise each parameter (``it``
  when none is named) is bound to ``@cbarg(call, i, k)``.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Raise,
                 Return, StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, jnode, text, _count_errors
from ..models import source_lines

_PARSER = None
KOTLIN_EXTS = (".kt", ".kts")
KT_TYPES = {"String": "java.lang.String", "Int": "int", "Long": "long", "Short": "short", "Byte": "byte",
            "Boolean": "boolean", "Double": "double", "Float": "float", "Char": "char", "Any": "java.lang.Object",
            "Unit": "void", "Nothing": "void", "List": "java.util.List", "MutableList": "java.util.List",
            "ArrayList": "java.util.ArrayList", "Map": "java.util.Map", "MutableMap": "java.util.Map",
            "HashMap": "java.util.HashMap", "Set": "java.util.Set", "MutableSet": "java.util.Set",
            "Collection": "java.util.Collection", "Iterable": "java.lang.Iterable",
            "CharSequence": "java.lang.CharSequence", "StringBuilder": "java.lang.StringBuilder",
            "ByteArray": "byte[]", "CharArray": "char[]", "IntArray": "int[]", "LongArray": "long[]",
            "Exception": "java.lang.Exception", "Throwable": "java.lang.Throwable"}
ELEMENT_LAMBDAS = {"forEach", "map", "filter", "mapNotNull", "flatMap", "any", "all", "none", "find", "first",
                   "firstOrNull", "last", "lastOrNull", "count", "sumOf", "associate", "associateBy", "groupBy",
                   "sortedBy", "sortedByDescending", "filterNot", "partition", "onEach", "forEachIndexed",
                   "mapIndexed", "takeWhile", "dropWhile", "maxByOrNull", "minByOrNull", "fold", "reduce"}
RECEIVER_LAMBDAS = {"let", "also", "takeIf", "takeUnless", "use"}
_CMP = {"==", "!=", "===", "!==", "<", "<=", ">", ">=", "in", "!in"}
_SKIP = {"comment", "line_comment", "block_comment", "multiline_comment", "import", "import_list", "package_header",
         "type_alias", "class_declaration", "object_declaration", "function_declaration", "label",
         "shebang_line", "file_annotation"}
_TEMPLATE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def available() -> bool:
    try:
        import tree_sitter_kotlin  # noqa: F401
        import tree_sitter  # noqa: F401
        return True
    except ImportError:
        return False


def parser():
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_kotlin
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise TreeSitterMissing('OpenSAST\'s Kotlin engine needs tree-sitter-kotlin: pip install --force-reinstall opensast') \
                from exc
        _PARSER = Parser(Language(tree_sitter_kotlin.language()))
    return _PARSER


def kids(n) -> list:
    return [c for c in (n.named_children if n is not None else []) if "comment" not in c.type]


def first(n, *types):
    return next((c for c in kids(n) if c.type in types), None)


def _op(n) -> str:
    for c in n.children:
        if not c.is_named and text(c).strip():
            return text(c).strip()
    return ""


def type_name(n) -> Optional[str]:
    """A Kotlin type as Java names it."""
    if n is None:
        return None
    t = n.type
    if t in ("nullable_type", "parenthesized_type", "type_reference", "non_nullable_type"):
        return type_name(first(n, "user_type", "nullable_type", "function_type", "parenthesized_type", "type_reference"))
    if t == "function_type":
        return "kotlin.Function"
    if t == "user_type":
        parts = [text(c) for c in kids(n) if c.type in ("identifier", "simple_identifier", "type_identifier")]
        name = ".".join(parts) or text(n)
        args = first(n, "type_arguments")
        if name == "Array" and args is not None:
            inner = type_name(first(first(args, "type_projection") or args, "user_type", "nullable_type"))
            return (inner or "java.lang.Object") + "[]"
        return KT_TYPES.get(name, name)
    if t in ("identifier", "simple_identifier", "type_identifier"):
        return KT_TYPES.get(text(n), text(n))
    return None


def dotted(n) -> Optional[str]:
    if n is None:
        return None
    if n.type in ("identifier", "simple_identifier"):
        return text(n)
    if n.type == "this_expression":
        return "this"
    if n.type == "navigation_expression":
        ks = kids(n)
        head = dotted(ks[0]) if ks else None
        name = ks[-1] if len(ks) > 1 else None
        if head and name is not None and name.type in ("identifier", "simple_identifier", "navigation_suffix"):
            return f"{head}.{text(name).lstrip('.?')}"
    return None


class KotlinLowerer(JavaLowerer):
    def __init__(self, name: str):
        super().__init__(name)

    # -- statements --------------------------------------------------------------------------

    def stmts(self, n) -> list:
        if n is None:
            return []
        if n.type in ("block", "statements", "control_structure_body", "function_body", "class_body",
                      "anonymous_initializer", "finally_block"):
            out = []
            for c in kids(n):
                out += self.stmts(c) if c.type in ("statements", "block", "control_structure_body") else [c]
            return out
        return [n]

    def run_stmts(self, n) -> Operand:
        value: Operand = Const(None)
        for s in self.stmts(n):
            value = self.stmt(s)
        return value

    def stmt(self, s) -> Operand:
        t = s.type
        if t in _SKIP or not s.is_named:
            return Const(None)
        if t == "property_declaration":
            self.property(s)
            return Const(None)
        if t == "assignment":
            return self.assignment(s)
        if t == "for_statement":
            self.for_(s)
            return Const(None)
        if t in ("while_statement", "do_while_statement"):
            self.while_(s)
            return Const(None)
        return self.expr(s)

    def property(self, s, store_on=None):
        decl = first(s, "variable_declaration", "multi_variable_declaration")
        value = None
        for c in kids(s):
            if c.type in ("variable_declaration", "multi_variable_declaration", "modifiers", "type_constraints",
                          "getter", "setter", "property_delegate", "type_parameters"):
                continue
            if c.type in ("user_type", "nullable_type"):
                continue
            value = c
        v = self.expr(value) if value is not None else Const(None)
        if decl is None:
            return
        if decl.type == "variable_declaration":
            nm = first(decl, "identifier", "simple_identifier")
            if nm is None:
                return
            ty = type_name(first(decl, "user_type", "nullable_type", "function_type"))
            if store_on is not None:
                self.emit(StoreAttr(Var("this"), text(nm), v, path=f"this.{text(nm)}", label=text(nm)), jnode(s))
                return
            self.fn.decl_types[text(nm)] = ty or "var"
            self.emit(Assign(text(nm), v, label=text(nm)), jnode(s))
        else:                                        # val (a, b) = pair
            for i, d in enumerate(c for c in kids(decl) if c.type == "variable_declaration"):
                nm = first(d, "identifier", "simple_identifier")
                if nm is None:
                    continue
                tmp = self.temp()
                self.emit(LoadSub(tmp, v, Const(i)), jnode(s))
                self.fn.decl_types[text(nm)] = "var"
                self.emit(Assign(text(nm), Var(tmp), label=text(nm)), jnode(s))

    def store(self, target, v: Operand, at):
        if target is None:
            return
        if target.type == "directly_assignable_expression":
            ks = kids(target)
            if len(ks) == 1:
                return self.store(ks[0], v, at)
            obj = self.expr(ks[0])
            suffix = ks[-1]
            if suffix.type == "indexing_suffix":
                idx = self.expr(kids(suffix)[0]) if kids(suffix) else Const(None)
                self.emit(StoreSub(obj, idx, v, path=dotted(ks[0]), label=dotted(ks[0]) or ""), jnode(at))
            else:
                self.emit(StoreAttr(obj, text(suffix).lstrip(".?"), v, label=text(target)), jnode(at))
            return
        t = target.type
        if t in ("identifier", "simple_identifier"):
            self.emit(Assign(text(target), v, label=text(target)), jnode(at))
        elif t == "navigation_expression":
            ks = kids(target)
            obj = self.expr(ks[0])
            self.emit(StoreAttr(obj, text(ks[-1]).lstrip(".?"), v, path=dotted(target), label=dotted(target) or ""),
                      jnode(at))
        elif t == "index_expression":
            ks = kids(target)
            obj = self.expr(ks[0])
            idx = self.expr(ks[1]) if len(ks) > 1 else Const(None)
            self.emit(StoreSub(obj, idx, v, path=dotted(ks[0]), label=dotted(ks[0]) or ""), jnode(at))
        else:
            self.expr(target)

    def assignment(self, s) -> Operand:
        ks = kids(s)
        if len(ks) < 2:
            return Const(None)
        target, value = ks[0], ks[-1]
        op = _op(s)
        v = self.expr(value)
        if op and op != "=":
            cur = self.expr(target)
            tmp = self.temp()
            self.emit(BinOp(tmp, op.rstrip("="), cur, v), jnode(s))
            v = Var(tmp)
        self.store(target, v, s)
        return v

    def for_(self, s):
        ks = kids(s)
        decl = next((c for c in ks if c.type in ("variable_declaration", "multi_variable_declaration")), None)
        rest = [c for c in ks if c is not decl and c.type not in ("annotation",)]
        coll = rest[0] if rest else None
        body = rest[1] if len(rest) > 1 else None
        it = self.expr(coll)
        header, loop, after = self.block("loop header"), self.block("loop body"), self.block()
        self.edge(self.cur, header)
        self.edge(header, loop)
        self.edge(header, after)
        self.loop_stack.append((header, after))
        self.cur = loop
        tmp = self.temp()
        self.emit(LoadSub(tmp, it, Var("@each")), jnode(s))
        if decl is not None:
            for d in ([decl] if decl.type == "variable_declaration" else
                      [c for c in kids(decl) if c.type == "variable_declaration"]):
                nm = first(d, "identifier", "simple_identifier")
                if nm is not None:
                    self.fn.decl_types[text(nm)] = type_name(first(d, "user_type", "nullable_type")) or "var"
                    self.emit(Assign(text(nm), Var(tmp), label=text(nm)), jnode(d))
        self.run_stmts(body)
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = after

    def while_(self, s):
        ks = kids(s)
        if s.type == "do_while_statement":
            body, cond = (ks[0] if ks else None), (ks[-1] if len(ks) > 1 else None)
        else:
            cond, body = (ks[0] if ks else None), (ks[1] if len(ks) > 1 else None)
        header, loop, after = self.block("loop header"), self.block("loop body"), self.block()
        self.edge(self.cur, header)
        self.cur = header
        br = self.emit(Branch(self.expr(cond)), jnode(s))
        br.on_true, br.on_false = loop, after
        self.edge(self.cur, loop)
        self.edge(self.cur, after)
        self.loop_stack.append((header, after))
        self.cur = loop
        self.run_stmts(body)
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = after

    # -- control flow with a value -----------------------------------------------------------

    def arms(self, cond: Optional[Operand], arms, node) -> Operand:
        result = self.temp()
        br = self.emit(Branch(cond), jnode(node)) if cond is not None and len(arms) == 2 else None
        start, after = self.cur, self.block()
        blocks = []
        for arm in arms:
            b = self.block("arm")
            blocks.append(b)
            self.edge(start, b)
            self.cur = b
            v = self.run_stmts(arm) if arm is not None else Const(None)
            self.emit(Assign(result, v, label="value", quiet=True), jnode(node))
            self.edge(self.cur, after)
        if br is not None:
            br.on_true, br.on_false = blocks[0], blocks[1]
        self.cur = after
        return Var(result)

    def if_(self, e) -> Operand:
        ks = kids(e)
        cond = self.expr(ks[0]) if ks else Const(True)
        then = ks[1] if len(ks) > 1 else None
        els = ks[2] if len(ks) > 2 else None
        return self.arms(cond, [then, els], e)

    def when(self, e) -> Operand:
        subj = first(e, "when_subject")
        if subj is not None:
            for c in kids(subj):
                if c.type == "variable_declaration":
                    continue
                self.expr(c)
        arms = []
        has_else = False
        for entry in (c for c in kids(e) if c.type == "when_entry"):
            ks = kids(entry)
            conds = [c for c in ks[:-1]]
            for c in conds:
                for x in ([c] if c.type != "when_condition" else kids(c)):
                    self.expr(x)
            if not conds or any(not c.is_named and text(c) == "else" for c in entry.children):
                has_else = True
            arms.append(ks[-1] if ks else None)
        if not has_else:
            arms.append(None)
        return self.arms(None, arms, e)

    def try_(self, e) -> Operand:
        result = self.temp()
        start = self.cur
        body = next((c for c in kids(e) if c.type == "block"), None)
        v = self.run_stmts(body)
        self.emit(Assign(result, v, label="value", quiet=True), jnode(e))
        joins = [self.cur]
        for cb in (c for c in kids(e) if c.type == "catch_block"):
            b = self.block("catch")
            self.edge(start, b)
            self.edge(joins[0], b)
            self.cur = b
            nm = first(cb, "identifier", "simple_identifier")
            if nm is not None:
                self.emit(Assign(text(nm), Const(None), label=text(nm), quiet=True), jnode(cb))
            v = self.run_stmts(first(cb, "block"))
            self.emit(Assign(result, v, label="value", quiet=True), jnode(cb))
            joins.append(self.cur)
        after = self.block()
        for j in joins:
            self.edge(j, after)
        self.cur = after
        fin = first(e, "finally_block")
        if fin is not None:
            self.run_stmts(first(fin, "block") or fin)
        return Var(result)

    # -- expressions -------------------------------------------------------------------------

    def string(self, e) -> Operand:
        parts: List[Operand] = []
        buf = ""

        def flush():
            nonlocal buf
            if not buf:
                return
            pos = 0
            for m in _TEMPLATE.finditer(buf):
                if m.start() > pos:
                    parts.append(Const(buf[pos:m.start()].replace("\0", "$")))
                parts.append(Var(m.group(1)))
                pos = m.end()
            if pos < len(buf):
                parts.append(Const(buf[pos:].replace("\0", "$")))
            buf = ""

        for c in e.named_children:
            if c.type in ("interpolation", "line_string_expression", "multi_line_string_expression"):
                flush()
                inner = kids(c)
                parts.append(self.expr(inner[0]) if inner else Const(""))
            elif c.type in ("escape_sequence", "character_escape_seq"):
                s = text(c)
                buf += "\0" if s == "\\$" else {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\"": "\"", "\\\\": "\\",
                                                "\\'": "'"}.get(s, s)
            else:
                buf += text(c)
        flush()
        if not parts:
            return Const("")
        if len(parts) == 1 and isinstance(parts[0], Const):
            return parts[0]
        out = parts[0]
        for p in parts[1:]:
            tmp = self.temp()
            self.emit(BinOp(tmp, "+", out, p), jnode(e))
            out = Var(tmp)
        if len(parts) == 1:
            tmp = self.temp()
            self.emit(BinOp(tmp, "+", Const(""), out), jnode(e))
            out = Var(tmp)
        return out

    def arguments(self, va) -> Tuple[List[Operand], list]:
        ops: List[Operand] = []
        lambdas = []
        for a in kids(va):
            if a.type != "value_argument":
                continue
            ks = [c for c in kids(a) if c.type not in ("identifier", "simple_identifier") or len(kids(a)) == 1]
            node = ks[-1] if ks else None
            if node is not None and node.type in ("lambda_literal", "annotated_lambda"):
                lambdas.append((len(ops), node if node.type == "lambda_literal" else first(node, "lambda_literal")))
                ops.append(Const(None))
            else:
                ops.append(self.expr(node))
        return ops, lambdas

    def call(self, e) -> Operand:
        ks = kids(e)
        callee = ks[0] if ks else None
        va = next((c for c in ks if c.type == "value_arguments"), None)
        suffix = next((c for c in ks if c.type == "call_suffix"), None)
        if va is None and suffix is not None:
            va = first(suffix, "value_arguments")
        trailing = [c for c in ks + (kids(suffix) if suffix is not None else []) if c.type == "annotated_lambda"]
        receiver, method, base = None, None, None
        if callee is not None and callee.type == "navigation_expression":
            cks = kids(callee)
            receiver = self.expr(cks[0]) if cks else None
            method = text(cks[-1]).lstrip(".?") if len(cks) > 1 else None
            base = dotted(cks[0]) if cks else None
        elif callee is not None and callee.type in ("identifier", "simple_identifier"):
            method = text(callee)
        else:
            fv = self.expr(callee)
            ops, lambdas = self.arguments(va)
            tmp = self.temp()
            self.emit(Call(tmp, None, tuple(ops), func=fv, method="invoke"), jnode(e))
            return Var(tmp)
        ops, lambdas = self.arguments(va)
        for t in trailing:
            lam = first(t, "lambda_literal")
            if lam is not None:
                lambdas.append((len(ops), lam))
                ops.append(Const(None))
        tmp = self.temp()
        qualified = base is not None and all(p[:1].islower() for p in base.split("."))   # java.io.File(x)
        if method and method[:1].isupper() and (receiver is None or qualified):        # Foo(x): a constructor
            name = f"{base}.{method}" if receiver is not None else KT_TYPES.get(method, method)
            self.emit(Call(tmp, name, tuple(ops), method="<init>", new=True), jnode(e))
            self.fn.temp_types[tmp] = name
        else:
            self.emit(Call(tmp, f"{base}.{method}" if base else method, tuple(ops), receiver=receiver, method=method),
                      jnode(e))
        for k, lam in lambdas:
            self.lambda_after(lam, tmp, k, receiver, method or "")
        return Var(tmp)

    def lambda_after(self, lam, dst: str, k: int, receiver: Optional[Operand], method: str):
        self._nlambda += 1
        result = f"lambda@{self._nlambda}"
        after, body = self.block("after lambda"), self.block("lambda")
        self.edge(self.cur, body)
        self.edge(self.cur, after)
        self.cur = body
        saved_loops, self.loop_stack = self.loop_stack, []
        self.ret_stack.append((after, result))
        try:
            ps = first(lam, "lambda_parameters")
            names = []
            for d in (kids(ps) if ps is not None else []):
                nm = first(d, "identifier", "simple_identifier") if d.type == "variable_declaration" else \
                    (d if d.type in ("identifier", "simple_identifier") else None)
                names.append(text(nm) if nm is not None else "_")
            if not names:
                names = ["it"]
            for i, nm in enumerate(names):
                tmp = self.temp()
                if method in ELEMENT_LAMBDAS and receiver is not None and \
                        i == (1 if method in ("forEachIndexed", "mapIndexed", "fold") else 0):
                    self.emit(LoadSub(tmp, receiver, Var("@each")), jnode(lam))
                elif method in RECEIVER_LAMBDAS and receiver is not None and i == 0:
                    self.emit(Assign(tmp, receiver, quiet=True), jnode(lam))
                elif method in ELEMENT_LAMBDAS | RECEIVER_LAMBDAS:
                    self.emit(Assign(tmp, Const(None), quiet=True), jnode(lam))
                else:
                    self.emit(Call(tmp, "@cbarg", (Var(dst), Const(i), Const(k)), method="@cbarg"), jnode(lam))
                self.fn.decl_types.setdefault(nm, "var")
                self.emit(Assign(nm, Var(tmp), label=nm, quiet=True), jnode(lam))
            body_nodes = [c for c in kids(lam) if c.type != "lambda_parameters"]
            value: Operand = Const(None)
            for c in body_nodes:
                for s in self.stmts(c):
                    value = self.stmt(s)
            self.emit(Assign(result, value, label="lambda result", quiet=True), jnode(lam))
            self.edge(self.cur, after)
        finally:
            self.ret_stack.pop()
            self.loop_stack = saved_loops
        self.cur = after
        return Var(result)

    def expr(self, e) -> Operand:
        if e is None:
            return Const(None)
        t = e.type
        node = jnode(e)
        if t in _SKIP:
            return Const(None)
        if t in ("identifier", "simple_identifier"):
            return Var(text(e))
        if t == "this_expression":
            return Var("this")
        if t == "super_expression":
            return Var("this")
        if t in ("string_literal", "line_string_literal", "multi_line_string_literal", "multiline_string_literal"):
            return self.string(e)
        if t in ("number_literal", "integer_literal", "long_literal", "hex_literal", "bin_literal",
                 "unsigned_literal"):
            s = text(e).replace("_", "").rstrip("lLuU")
            try:
                return Const(int(s, 0))
            except ValueError:
                return Const(0)
        if t in ("float_literal", "real_literal", "double_literal"):
            try:
                return Const(float(text(e).rstrip("fFdD").replace("_", "")))
            except ValueError:
                return Const(0.0)
        if t in ("boolean_literal", "true", "false"):
            return Const(text(e) == "true")
        if t in ("null_literal", "null"):
            return Const(None)
        if t == "character_literal":
            return Const(text(e).strip("'"))
        if t == "navigation_expression":
            ks = kids(e)
            obj = self.expr(ks[0]) if ks else Const(None)
            name = text(ks[-1]).lstrip(".?") if len(ks) > 1 else "?"
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, name, path=dotted(e)), node)
            return Var(tmp)
        if t == "call_expression":
            return self.call(e)
        if t == "index_expression":
            ks = kids(e)
            obj = self.expr(ks[0]) if ks else Const(None)
            idx = self.expr(ks[1]) if len(ks) > 1 else Const(None)
            for x in ks[2:]:
                self.expr(x)
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), node)
            return Var(tmp)
        if t in ("binary_expression", "elvis_expression", "conjunction_expression", "disjunction_expression",
                 "comparison_expression", "equality_expression", "additive_expression", "multiplicative_expression",
                 "range_expression"):
            ks = kids(e)
            op = _op(e)
            a = self.expr(ks[0]) if ks else Const(None)
            b = self.expr(ks[-1]) if len(ks) > 1 else Const(None)
            tmp = self.temp()
            if op in ("&&", "||", "?:"):
                self.emit(Build(tmp, "or", (a, b)), node)
            elif op in _CMP:
                self.emit(Compare(tmp, (op if op not in ("===", "!==") else op[:2],), (a, b)), node)
            elif op in ("..", "until", "..<"):
                self.emit(Build(tmp, "list", (a, b)), node)
            else:
                self.emit(BinOp(tmp, op or "+", a, b), node)
            return Var(tmp)
        if t == "infix_expression":
            ks = kids(e)
            if len(ks) == 3:
                a, name, b = self.expr(ks[0]), text(ks[1]), self.expr(ks[2])
                tmp = self.temp()
                if name == "to":
                    self.emit(Build(tmp, "list", (a, b)), node)
                else:
                    self.emit(Call(tmp, name, (b,), receiver=a, method=name), node)
                return Var(tmp)
        if t in ("unary_expression", "prefix_expression", "postfix_expression"):
            ks = kids(e)
            op = _op(e)
            v = self.expr(ks[0]) if ks else Const(None)
            if op in ("!!", "++", "--", "+"):
                return v
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not" if op == "!" else op, v), node)
            return Var(tmp)
        if t in ("parenthesized_expression", "annotated_expression", "labeled_expression"):
            ks = kids(e)
            return self.expr(ks[-1]) if ks else Const(None)
        if t in ("as_expression", "cast_expression"):
            ks = kids(e)
            return self.expr(ks[0]) if ks else Const(None)
        if t in ("is_expression", "check_expression", "type_test"):
            ks = kids(e)
            if ks:
                self.expr(ks[0])
            tmp = self.temp()
            self.emit(Build(tmp, "pattern", ()), node)
            return Var(tmp)
        if t == "if_expression":
            return self.if_(e)
        if t == "when_expression":
            return self.when(e)
        if t == "try_expression":
            return self.try_(e)
        if t == "assignment":
            return self.assignment(e)
        if t == "property_declaration":
            self.property(e)
            return Const(None)
        if t in ("for_statement",):
            self.for_(e)
            return Const(None)
        if t in ("while_statement", "do_while_statement"):
            self.while_(e)
            return Const(None)
        if t in ("block", "statements", "control_structure_body"):
            return self.run_stmts(e)
        if t == "return_expression" or (t == "jump_expression" and text(e).startswith("return")):
            ks = kids(e)
            v = self.expr(ks[-1]) if ks and ks[-1].type != "label" else Const(None)
            if self.ret_stack:
                target, result = self.ret_stack[-1]
                self.emit(Assign(result, v, label="lambda result", quiet=True), node)
                self.edge(self.cur, target)
            else:
                self.emit(Return(v), node)
                self.edge(self.cur, self.fn.exit)
            self.dead()
            return Const(None)
        if t == "throw_expression" or (t == "jump_expression" and text(e).startswith("throw")):
            ks = kids(e)
            self.emit(Raise(self.expr(ks[0]) if ks else None), node)
            self.dead()
            return Const(None)
        if t in ("jump_expression", "break_expression", "continue_expression"):
            word = text(e).split("@")[0].strip()
            if self.loop_stack:
                header, after = self.loop_stack[-1]
                self.edge(self.cur, after if word.startswith("break") else header)
            self.dead()
            return Const(None)
        if t == "collection_literal":
            parts = [self.expr(c) for c in kids(e)]
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), node)
            return Var(tmp)
        if t in ("lambda_literal", "anonymous_function", "object_literal", "callable_reference", "annotated_lambda"):
            return Const(None)
        for c in kids(e):                            # anything new: evaluate the parts
            self.expr(c)
        return Const(None)


# -- compilation units -------------------------------------------------------------------------

def _params(fvp) -> Tuple[List[Tuple[str, str]], List[Tuple[object, List[str]]]]:
    """(name, type) per parameter, and (parameter node, its annotation names) for param_env."""
    out: List[Tuple[str, str]] = []
    annotated: List[Tuple[object, List[str]]] = []
    pending: List[str] = []
    for c in kids(fvp):
        if c.type == "parameter_modifiers":
            for a in kids(c):
                if a.type == "annotation":
                    pending.append(_annotation_name(a))
        elif c.type in ("parameter", "class_parameter", "function_value_parameter"):
            p = c if c.type != "function_value_parameter" else (first(c, "parameter") or c)
            mods = first(p, "modifiers", "parameter_modifiers")
            names = list(pending)
            for a in kids(mods):
                if a.type == "annotation":
                    names.append(_annotation_name(a))
            pending = []
            nm = first(p, "identifier", "simple_identifier")
            if nm is None:
                continue
            ty = type_name(first(p, "user_type", "nullable_type", "function_type"))
            out.append((text(nm), ty or "java.lang.Object"))
            annotated.append((p, names))
    return out, annotated


def _annotation_name(a) -> str:
    ut = None
    stack = [a]
    while stack and ut is None:
        x = stack.pop(0)
        for c in kids(x):
            if c.type == "user_type":
                ut = c
                break
            stack.append(c)
    return (type_name(ut) or text(a).lstrip("@")).rsplit(".", 1)[-1].split("(")[0]


def _function(n, cls: JavaClass, static: bool) -> JavaMethod:
    ks = kids(n)
    fvp = first(n, "function_value_parameters")
    name = None
    for i, c in enumerate(ks):
        if c is fvp:
            break
        if c.type in ("identifier", "simple_identifier"):
            name = text(c)
    params, annotated = _params(fvp)
    ret = None
    after = False
    for c in ks:
        if c is fvp:
            after = True
            continue
        if after and c.type in ("user_type", "nullable_type", "function_type"):
            ret = type_name(c)
            break
    m = JavaMethod(name or "?", cls, params, None if ret == "void" else ret, static, n, lowerer=lower_function)
    m.annotated_params = annotated
    return m


def _class(n, pkg: str, outer: Optional[JavaClass], out: List[JavaClass], static_members: bool = False):
    ks = kids(n)
    nm = first(n, "identifier", "simple_identifier", "type_identifier")
    name = text(nm) if nm is not None else ("Companion" if n.type == "companion_object" else "?")
    fqn = f"{outer.fqn}.{name}" if outer is not None else (f"{pkg}.{name}" if pkg else name)
    kind = "interface" if any(not c.is_named and text(c) == "interface" for c in n.children) else \
        ("object" if n.type in ("object_declaration", "companion_object") else "class")
    if n.type == "class_declaration" and re.search(r"\benum\b", text(first(n, "modifiers")) if first(n, "modifiers")
                                                   is not None else text(n)[:200].split("class", 1)[0]):
        kind = "enum"
    superclass, interfaces = None, []
    deleg = first(n, "delegation_specifiers")
    specs = [c for c in kids(deleg)] if deleg is not None else [c for c in ks if c.type == "delegation_specifier"]
    for d in specs:
        inner = first(d, "constructor_invocation", "user_type", "explicit_delegation") if d.type == "delegation_specifier" \
            else d
        if inner is None:
            continue
        if inner.type == "constructor_invocation":
            superclass = type_name(first(inner, "user_type"))
        else:
            t = type_name(first(inner, "user_type") if inner.type != "user_type" else inner)
            if t:
                interfaces.append(t)
    c = JavaClass(name, fqn, kind, superclass, interfaces, outer=outer, namespace=pkg)
    out.append(c)
    static = static_members or kind == "object"
    ctor_params: List[Tuple[str, str]] = []
    annotated = []
    pc = first(n, "primary_constructor")
    if pc is not None:
        cps = first(pc, "class_parameters")
        ctor_params, annotated = _params(cps)
        for cp in kids(cps):
            if cp.type == "class_parameter" and any(not x.is_named and text(x) in ("val", "var") for x in cp.children):
                pn = first(cp, "identifier", "simple_identifier")
                if pn is not None:
                    c.fields[text(pn)] = type_name(first(cp, "user_type", "nullable_type")) or "java.lang.Object"
    body = first(n, "class_body", "enum_class_body")
    inits = []
    for m in kids(body):
        if m.type == "function_declaration":
            c.methods.append(_function(m, c, static))
        elif m.type == "property_declaration":
            d = first(m, "variable_declaration")
            pn = first(d, "identifier", "simple_identifier") if d is not None else None
            if pn is not None:
                c.fields[text(pn)] = type_name(first(d, "user_type", "nullable_type")) or "java.lang.Object"
                if static:
                    c.statics.add(text(pn))
            inits.append(m)
        elif m.type == "anonymous_initializer":
            inits.append(m)
        elif m.type == "secondary_constructor":
            params, ann = _params(first(m, "function_value_parameters"))
            sm = JavaMethod("<init>", c, params, None, False, m, lowerer=lower_function)
            sm.annotated_params = ann
            c.methods.append(sm)
        elif m.type == "companion_object":
            comp: List[JavaClass] = []
            _class(m, pkg, c, comp, static_members=True)
            if comp:                                 # its members are the class's static members
                companion = comp[0]
                for mm in companion.methods:
                    if mm.name != "<init>":
                        mm.cls = c
                        c.methods.append(mm)
                c.fields.update(companion.fields)
                c.statics.update(companion.fields)
                out.extend(comp[1:])                 # classes nested in it
        elif m.type in ("class_declaration", "object_declaration"):
            _class(m, pkg, c, out)
    if kind != "interface":
        ctor = JavaMethod("<init>", c, ctor_params, None, False, n, lowerer=lower_ctor)
        ctor.inits = inits
        ctor.annotated_params = annotated
        c.methods.append(ctor)


def parse_unit(path: str, source: str) -> JavaUnit:
    tree = parser().parse(source.encode("utf-8"))
    root = tree.root_node
    pkg, imports, wildcards = "", {}, []
    classes: List[JavaClass] = []
    base = os.path.splitext(os.path.basename(path))[0]
    file_cls = JavaClass(f"{base}Kt", "", "class", None, [])
    top_inits = []
    for c in kids(root):
        t = c.type
        if t == "package_header":
            pkg = re.sub(r"\s+", "", text(c))[len("package"):].strip(";")
        elif t in ("import", "import_header", "import_list"):
            for imp in ([c] if t != "import_list" else kids(c)):
                m = re.match(r"import\s*([\w.`]+?)(\.\*)?(?:\s*as\s*(\w+))?\s*;?\s*$",
                             re.sub(r"\s+", " ", text(imp)).replace("import ", "import ", 1))
                if not m:
                    continue
                name = m.group(1).replace("`", "")
                if m.group(2):
                    wildcards.append(name)
                else:
                    imports[m.group(3) or name.rsplit(".", 1)[-1]] = name
        elif t in ("class_declaration", "object_declaration"):
            _class(c, pkg, None, classes)
        elif t == "function_declaration":
            file_cls.methods.append(_function(c, file_cls, True))
        elif t == "property_declaration":
            d = first(c, "variable_declaration")
            pn = first(d, "identifier", "simple_identifier") if d is not None else None
            if pn is not None:
                file_cls.fields[text(pn)] = type_name(first(d, "user_type", "nullable_type")) or "java.lang.Object"
                file_cls.statics.add(text(pn))
            top_inits.append(c)
    file_cls.fqn = f"{pkg}.{base}Kt" if pkg else f"{base}Kt"
    file_cls.namespace = pkg
    if top_inits:
        init = JavaMethod("<clinit>", file_cls, [], None, True, root, lowerer=lower_ctor)
        init.inits = top_inits
        file_cls.methods.append(init)
    return JavaUnit(path, pkg, imports, wildcards, [file_cls] + classes, source_lines(source), _count_errors(root))


def has_body(m: JavaMethod) -> bool:
    if m.name in ("<init>", "<clinit>"):
        return True
    return m.node is not None and first(m.node, "function_body", "block") is not None


def lower_function(m: JavaMethod) -> FunctionIL:
    lo = KotlinLowerer(f"{m.cls.name}.{m.name}")
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
    body = first(m.node, "function_body", "block") if m.node is not None else None
    if body is not None:
        inner = kids(body)
        if body.type == "function_body" and len(inner) == 1 and inner[0].type != "block":   # fun f() = expr
            v = lo.expr(inner[0])
            lo.emit(Return(v), jnode(inner[0]))
            lo.edge(lo.cur, lo.fn.exit)
            lo.dead()
        else:
            lo.run_stmts(body)
    return lo.finish()


def lower_ctor(m: JavaMethod) -> FunctionIL:
    """The primary constructor: store the val/var parameters, run property initialisers and init blocks."""
    lo = KotlinLowerer(f"{m.cls.name}.{m.name}")
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
        if pname in m.cls.fields:
            lo.emit(StoreAttr(Var("this"), pname, Var(pname), path=f"this.{pname}", label=pname), jnode(m.node))
    for init in getattr(m, "inits", []):
        if init.type == "property_declaration":
            lo.property(init, store_on=None if m.name == "<clinit>" else "this")
        else:
            lo.run_stmts(first(init, "block") or init)
    return lo.finish()
