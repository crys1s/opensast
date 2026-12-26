"""PHP frontend: lower a tree-sitter PHP syntax tree to the IL.

Each function, each method and each file's top-level code (``{main}``) becomes one
FunctionIL, in the Java frontend's structures (``JavaUnit``, ``JavaClass``, ``JavaMethod``)
so the typed engine's call resolution and summaries apply. PHP specifics:

* ``$x`` is the variable ``x``; superglobals (``$_GET``) are ordinary variables that the
  PHP analysis binds at every function's entry.
* Language constructs are calls the packs can name: ``echo``, ``print``, ``exit``/``die``,
  ``include``/``require`` (all four, with ``_once``), backticks (``shell_exec``) and
  ``eval``; ``<?= $x ?>`` is ``echo``; HTML outside ``<?php ... ?>`` is ``echo`` of a
  constant.
* Strings: ``.`` concatenation, double-quoted and heredoc interpolation (``"id=$x"``,
  ``{$a['k']}``), single-quoted and nowdoc literals.
* Arrays: ``['k' => $v]`` and ``array(...)`` with constant keys are tracked per key, lists
  per index; ``$a[] = $x`` appends.
* Names are case-insensitive in PHP, so function, class and method names are lowercased;
  namespaces and ``use`` aliases are resolved by the analysis.
* ``(int)`` and friends are casts to a numeric type; ``in_array``, ``preg_match`` and
  ``sprintf`` are interpreted by the analysis.

Closures and arrow functions are not lowered into the enclosing function.
tree-sitter-php is a required dependency, loaded lazily.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Raise,
                 Return, StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, _count_errors, jnode, text
from ..models import source_lines

_PARSER = None
CONSTRUCTS = {"include_expression": "include", "include_once_expression": "include_once",
              "require_expression": "require", "require_once_expression": "require_once"}
CASTS = {"int": "int", "integer": "int", "bool": "bool", "boolean": "bool", "float": "float", "double": "float",
         "real": "float", "string": "string", "array": "array", "object": "object", "unset": "null",
         "binary": "string"}
_CMP = {"==", "!=", "<>", "===", "!==", "<", "<=", ">", ">=", "<=>"}


def parser():
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_php
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise TreeSitterMissing("OpenSAST's PHP engine needs tree-sitter and tree-sitter-php, which install with "
                                    "OpenSAST; reinstall it: pip install --force-reinstall opensast") from exc
        _PARSER = Parser(Language(tree_sitter_php.language_php()))
    return _PARSER


_DQ_ESC = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f", "\\": "\\", "$": "$", '"': '"',
           "0": "\0"}


def dq_unescape(s: str) -> str:
    def rep(m):
        e = m.group(1)
        if e[0] == "x":
            return chr(int(e[1:], 16))
        if e[0] == "u":
            return chr(int(e[2:-1], 16))
        if e[0] in "01234567" and len(e) > 1:
            return chr(int(e, 8) & 0xFF)
        return _DQ_ESC.get(e, "\\" + e)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u\{[0-9a-fA-F]+\}|[0-7]{1,3}|.)", rep, s)


def sq_unescape(s: str) -> str:
    return re.sub(r"\\([\\'])", r"\1", s)


def name_of(n) -> Optional[str]:
    """``\\Foo\\Bar`` -> ``foo\\bar`` (lowercased: PHP names are case-insensitive)."""
    if n is None:
        return None
    t = text(n).strip()
    return t.lower() if t else None


def php_type(n) -> Optional[str]:
    if n is None:
        return None
    t = n.type
    if t in ("named_type", "optional_type"):
        inner = n.named_children[0] if n.named_children else None
        return php_type(inner) if inner is not None else None
    if t in ("qualified_name", "name"):
        return name_of(n)
    if t == "primitive_type":
        p = text(n).lower()
        return {"integer": "int", "boolean": "bool", "double": "float"}.get(p, p)
    if t == "union_type":
        types = [php_type(c) for c in n.named_children]
        types = [x for x in types if x not in (None, "null")]
        return types[0] if len(types) == 1 else None
    return None


class PHPLowerer(JavaLowerer):
    def __init__(self, name: str):
        super().__init__(name)
        self.fn.dict_sizes: Dict[str, int] = {}

    def block_of(self, n) -> list:
        if n is None:
            return []
        if n.type in ("compound_statement", "colon_block", "switch_block", "declaration_list"):
            return list(n.named_children)
        return [n]

    def suite(self, stmts):
        """Statements in order; ``<?= expr ?>`` (a statement after a ``<?=`` tag) is echo."""
        short_echo = False
        for s in stmts:
            if s.type == "text_interpolation":
                for c in s.named_children:
                    if c.type == "text" and text(c).strip():
                        self.emit(Call(self.temp(), "echo", (Const(text(c)),), method="echo"), jnode(c))
                short_echo = bool(s.children) and text(s.children[-1]) == "<?="
                continue
            if short_echo and s.type == "expression_statement":
                ops = tuple(self.expr(c) for c in s.named_children)
                self.emit(Call(self.temp(), "echo", ops, method="echo"), jnode(s))
            else:
                self.stmt(s)
            short_echo = False
            if self.try_stack:
                nxt = self.block()
                self.edge(self.cur, nxt)
                self.cur = nxt

    # -- statements --------------------------------------------------------------------------

    def stmt(self, s):
        t = s.type
        if not s.is_named or t in ("comment", "function_definition", "class_declaration", "interface_declaration",
                                   "trait_declaration", "enum_declaration", "namespace_use_declaration",
                                   "php_tag", "empty_statement", "named_label_statement", "declare_statement"):
            return
        if t in ("compound_statement", "colon_block"):
            self.suite(self.block_of(s))
        elif t == "namespace_definition":
            body = s.child_by_field_name("body")
            if body is not None:
                self.suite(self.block_of(body))
        elif t == "expression_statement" and s.named_children and s.named_children[0].type == "function_call_expression" and \
                text(s.named_children[0].child_by_field_name("function")).lower() in ("die", "exit"):
            args = s.named_children[0].child_by_field_name("arguments")          # die('no'): written as a call
            ops = tuple(self.expr(c.named_children[-1]) for c in args.named_children if c.type == "argument" and c.named_children)
            self.emit(Call(self.temp(), "exit", ops, method="exit"), jnode(s))
            self.edge(self.cur, self.fn.exit)
            self.dead()
        elif t == "expression_statement":
            for c in s.named_children:
                self.expr(c)
        elif t == "echo_statement":
            parts = []
            for c in s.named_children:
                if c.type == "sequence_expression":
                    parts += [self.expr(x) for x in _seq(c)]
                else:
                    parts.append(self.expr(c))
            self.emit(Call(self.temp(), "echo", tuple(parts), method="echo"), jnode(s))
        elif t == "exit_statement":
            ops = tuple(self.expr(c) for c in s.named_children)
            self.emit(Call(self.temp(), "exit", ops, method="exit"), jnode(s))
            self.edge(self.cur, self.fn.exit)
            self.dead()
        elif t == "unset_statement":
            for c in s.named_children:
                if c.type == "variable_name":
                    self.emit(Assign(_var(c), Const(None), label=_var(c), quiet=True), jnode(s))
        elif t in ("global_declaration", "static_variable_declaration"):
            for c in s.named_children:
                if c.type == "static_variable_declaration" or c.type == "static_variable":
                    nm = c.child_by_field_name("name")
                    val = c.child_by_field_name("value")
                    if nm is not None and val is not None:
                        self.emit(Assign(_var(nm), self.expr(val), label=_var(nm)), jnode(c))
        elif t == "const_declaration":
            for c in s.named_children:
                if c.type == "const_element" and len(c.named_children) >= 2:
                    nm = name_of(c.named_children[0])
                    self.emit(Assign(f"#const:{nm}", self.expr(c.named_children[-1]), label=nm, quiet=True), jnode(c))
        elif t == "if_statement":
            self.php_if(s.child_by_field_name("condition"), s.child_by_field_name("body"),
                        s.children_by_field_name("alternative"), s)
        elif t == "while_statement":
            self.loop(_unparen(s.child_by_field_name("condition")), s.child_by_field_name("body"), s)
        elif t == "do_statement":
            body, header, after = self.block("loop body"), self.block("loop condition"), self.block()
            self.edge(self.cur, body)
            self.loop_stack.append((header, after))
            self.cur = body
            self.suite(self.block_of(s.child_by_field_name("body")))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = header
            cond = _unparen(s.child_by_field_name("condition"))
            br = self.emit(Branch(self.expr(cond)), jnode(s))
            br.on_true, br.on_false = body, after
            self.edge(self.cur, body)
            self.edge(self.cur, after)
            self.cur = after
        elif t == "for_statement":
            for c in s.children_by_field_name("initialize"):
                for x in _seq(c):
                    self.expr(x)
            conds = s.children_by_field_name("condition")
            cond = _seq(conds[-1])[-1] if conds else None
            for c in conds:
                for x in _seq(c)[:-1]:
                    self.expr(x)
            ups = [x for c in s.children_by_field_name("update") for x in _seq(c)]
            self.loop(cond, s.child_by_field_name("body"), s, updates=ups)
        elif t == "foreach_statement":
            self.php_foreach(s)
        elif t == "switch_statement":
            self.php_switch(s)
        elif t == "try_statement":
            self.php_try(s)
        elif t == "return_statement":
            value = s.named_children[0] if s.named_children else None
            v = self.expr(value) if value is not None else Const(None)
            if self.ret_stack:                               # a return inside a closure lowered after its call
                target, result = self.ret_stack[-1]
                self.emit(Assign(result, v, label="closure result", quiet=True), jnode(s))
                self.edge(self.cur, target)
            else:
                self.emit(Return(v), jnode(s))
                self.edge(self.cur, self.fn.exit)
            self.dead()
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
        elif t == "goto_statement":
            self.dead()
        else:
            for c in s.named_children:
                if c.type.endswith("expression") or c.type in ("variable_name",):
                    self.expr(c)

    def php_if(self, cond, body, alternatives, s):
        br = self.emit(Branch(self.expr(_unparen(cond))), jnode(s))
        then, els, after = self.block("then"), self.block("else"), self.block()
        br.on_true, br.on_false = then, els
        self.edge(self.cur, then)
        self.edge(self.cur, els)
        self.cur = then
        self.suite(self.block_of(body))
        self.edge(self.cur, after)
        self.cur = els
        if alternatives:
            first, rest = alternatives[0], alternatives[1:]
            if first.type == "else_if_clause":
                self.php_if(first.child_by_field_name("condition"), first.child_by_field_name("body"), rest, first)
            else:
                self.suite(self.block_of(first.child_by_field_name("body")))
        self.edge(self.cur, after)
        self.cur = after

    def php_foreach(self, s):
        kids = [c for c in s.named_children if c.id != (s.child_by_field_name("body").id
                                                         if s.child_by_field_name("body") is not None else -1)]
        subject = self.expr(kids[0]) if kids else Const(None)
        target = kids[1] if len(kids) > 1 else None
        key_node, val_node = None, target
        if target is not None and target.type == "pair":
            key_node, val_node = target.named_children[0], target.named_children[-1]
        if val_node is not None and val_node.type == "by_ref":
            val_node = val_node.named_children[0] if val_node.named_children else None
        header, body, after = self.block("loop header"), self.block("loop body"), self.block()
        self.edge(self.cur, header)
        self.edge(header, body)
        self.edge(header, after)
        self.loop_stack.append((header, after))
        self.cur = body
        elem = self.temp()
        self.emit(LoadSub(elem, subject, Var("@each")), jnode(s))
        if key_node is not None:
            self.store(key_node, Var("@key"), s)
        if val_node is not None:
            self.store(val_node, Var(elem), s)
        self.suite(self.block_of(s.child_by_field_name("body")))
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = after

    def php_switch(self, s):
        subject = self.expr(_unparen(s.child_by_field_name("condition")))
        body = s.child_by_field_name("body")
        cases = [c for c in (body.named_children if body is not None else [])
                 if c.type in ("case_statement", "default_statement")]
        after = self.block()
        self.loop_stack.append((None, after))
        bodies = [self.block("case") for _ in cases]
        default = None
        for i, c in enumerate(cases):
            if c.type == "default_statement":
                default = bodies[i]
                continue
            t = self.temp()
            self.emit(Compare(t, ("==",), (subject, self.expr(c.child_by_field_name("value")))), jnode(c))
            nxt = self.block("next case")
            br = self.emit(Branch(Var(t)), jnode(c))
            br.on_true, br.on_false = bodies[i], nxt
            self.edge(self.cur, bodies[i])
            self.edge(self.cur, nxt)
            self.cur = nxt
        self.edge(self.cur, default or after)
        for i, c in enumerate(cases):
            self.cur = bodies[i]
            value = c.child_by_field_name("value")
            self.suite([x for x in c.named_children if value is None or x.id != value.id])
            self.edge(self.cur, bodies[i + 1] if i + 1 < len(cases) else after)   # fall through
        self.loop_stack.pop()
        self.cur = after

    def php_try(self, s):
        dispatch = self.block("exception dispatch")
        self.edge(self.cur, dispatch)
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
            self.suite(self.block_of(fin.child_by_field_name("body")))

    # -- expressions -------------------------------------------------------------------------

    def _jexpr(self, e) -> Operand:
        t = e.type
        if t == "variable_name":
            return Var(_var(e))
        if t in ("integer", "float"):
            return Const(_number(text(e)))
        if t == "boolean":
            return Const(text(e).lower() == "true")
        if t == "null":
            return Const(None)
        if t == "string":
            return Const(_string_value(e))
        if t in ("encapsed_string", "heredoc", "nowdoc", "shell_command_expression"):
            v = self.interpolated(e)
            if t == "shell_command_expression":
                tmp = self.temp()
                self.emit(Call(tmp, "shell_exec", (v,), method="shell_exec"), jnode(e))
                return Var(tmp)
            return v
        if t == "name":                                   # a constant: PHP_EOL, K
            return Var(f"#const:{name_of(e)}")
        if t == "qualified_name":
            return Var(f"#const:{name_of(e)}")
        if t in ("parenthesized_expression", "error_suppression_expression", "clone_expression",
                 "reference_modifier", "by_ref"):
            return self.expr(e.named_children[0]) if e.named_children else Const(None)
        if t == "sequence_expression":
            out = Const(None)
            for x in _seq(e):
                out = self.expr(x)
            return out
        if t == "subscript_expression":
            kids = e.named_children
            obj = self.expr(kids[0]) if kids else Const(None)
            idx = self.expr(kids[1]) if len(kids) > 1 else Var("@each")
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), jnode(e))
            return Var(tmp)
        if t in ("member_access_expression", "nullsafe_member_access_expression"):
            obj = self.expr(e.child_by_field_name("object"))
            nm = e.child_by_field_name("name")
            attr = text(nm) if nm is not None and nm.type == "name" else "?"
            path = _path(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, attr, path=path, env_path=path), jnode(e))
            return Var(tmp)
        if t in ("scoped_property_access_expression", "class_constant_access_expression"):
            kids = e.named_children
            scope = name_of(kids[0]) if kids else "?"
            member = text(kids[-1]).lstrip("$") if len(kids) > 1 else "?"
            tmp = self.temp()
            self.emit(LoadAttr(tmp, Var(f"::{scope}"), member.lower() if t.startswith("class_constant") else member,
                               path=f"::{scope}.{member}"), jnode(e))
            return Var(tmp)
        if t == "function_call_expression":
            return self.php_call(e)
        if t in ("member_call_expression", "nullsafe_member_call_expression"):
            obj = self.expr(e.child_by_field_name("object"))
            nm = e.child_by_field_name("name")
            method = name_of(nm) if nm is not None and nm.type == "name" else "?"
            ops, later = self.arguments(e.child_by_field_name("arguments")), self._later
            tmp = self.temp()
            self.emit(Call(tmp, method, ops, receiver=obj, method=method), jnode(e))
            self.closures_after(later, tmp)
            return Var(tmp)
        if t == "scoped_call_expression":
            scope = name_of(e.child_by_field_name("scope"))
            nm = e.child_by_field_name("name")
            method = name_of(nm) if nm is not None else "?"
            ops, later = self.arguments(e.child_by_field_name("arguments")), self._later
            tmp = self.temp()
            self.emit(Call(tmp, f"{scope}::{method}", ops, receiver=Var(f"::{scope}"), method=method), jnode(e))
            self.closures_after(later, tmp)
            return Var(tmp)
        if t == "object_creation_expression":
            cls_node = next((c for c in e.named_children if c.type in ("name", "qualified_name")), None)
            ty = name_of(cls_node) or "?"
            args = next((c for c in e.named_children if c.type == "arguments"), None)
            ops, later = self.arguments(args), self._later
            tmp = self.temp()
            self.emit(Call(tmp, ty, ops, method="<init>", new=True), jnode(e))
            self.closures_after(later, tmp)
            self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t in CONSTRUCTS:
            arg = e.named_children[0] if e.named_children else None
            tmp = self.temp()
            self.emit(Call(tmp, CONSTRUCTS[t], (self.expr(arg),), method=CONSTRUCTS[t]), jnode(e))
            return Var(tmp)
        if t == "print_intrinsic":
            arg = e.named_children[0] if e.named_children else None
            tmp = self.temp()
            self.emit(Call(tmp, "print", (self.expr(arg),), method="print"), jnode(e))
            return Var(tmp)
        if t == "array_creation_expression":
            return self.array(e)
        if t == "binary_expression":
            op = text(e.child_by_field_name("operator")).lower()
            left = self.expr(e.child_by_field_name("left"))
            right = self.expr(e.child_by_field_name("right"))
            tmp = self.temp()
            if op in _CMP:
                self.emit(Compare(tmp, ({"===": "==", "!==": "!=", "<>": "!="}.get(op, op),), (left, right)), jnode(e))
            elif op in ("&&", "||", "and", "or", "xor"):
                self.emit(Build(tmp, "and" if op in ("&&", "and") else "or", (left, right)), jnode(e))
            elif op == "??":
                self.emit(Build(tmp, "or", (left, right)), jnode(e))
            elif op == "instanceof":
                self.emit(Build(tmp, "pattern", ()), jnode(e))
            else:
                self.emit(BinOp(tmp, op, left, right), jnode(e))
            return Var(tmp)
        if t == "unary_op_expression":
            target = e.named_children[0] if e.named_children else None
            op = text(e)[: len(text(e)) - len(text(target))].strip() if target is not None else ""
            v = self.expr(target)
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not" if op == "!" else op, v), jnode(e))
            return Var(tmp)
        if t == "update_expression":
            target = e.child_by_field_name("argument") or (e.named_children[0] if e.named_children else None)
            v = self.expr(target)
            if target is not None and target.type == "variable_name":
                tmp = self.temp()
                self.emit(BinOp(tmp, "-" if "--" in text(e) else "+", v, Const(1)), jnode(e))
                self.emit(Assign(_var(target), Var(tmp), label=_var(target), quiet=True), jnode(e))
            elif target is not None and target.type in ("subscript_expression", "member_access_expression"):
                tmp = self.temp()                        # $_SESSION['n']++, $this->count++
                self.emit(BinOp(tmp, "-" if "--" in text(e) else "+", v, Const(1)), jnode(e))
                self.store(target, Var(tmp), e)
            return v
        if t == "cast_expression":
            ty = text(e.child_by_field_name("type")).strip("() \t").lower()
            v = self.expr(e.child_by_field_name("value"))
            tmp = self.temp()
            self.emit(Build(tmp, "cast", (v,)), jnode(e))
            self.fn.temp_types[tmp] = CASTS.get(ty, ty)
            return Var(tmp)
        if t == "conditional_expression":
            cond = self.expr(e.child_by_field_name("condition"))
            body = e.child_by_field_name("body")
            a = self.expr(body) if body is not None else cond            # $a ?: $b
            b = self.expr(e.child_by_field_name("alternative"))
            tmp = self.temp()
            self.emit(Build(tmp, "select", (a, b), cond=cond), jnode(e))
            return Var(tmp)
        if t == "assignment_expression":
            right = e.child_by_field_name("right")
            v = self.expr(right)
            self.store(e.child_by_field_name("left"), v, e, right)
            return v
        if t == "reference_assignment_expression":
            v = self.expr(e.child_by_field_name("right"))
            self.store(e.child_by_field_name("left"), v, e)
            return v
        if t == "augmented_assignment_expression":
            left = e.child_by_field_name("left")
            op = text(e.child_by_field_name("operator"))[:-1]
            cur = self.expr(left)
            v = self.expr(e.child_by_field_name("right"))
            tmp = self.temp()
            if op == "??":
                self.emit(Build(tmp, "or", (cur, v)), jnode(e))
            else:
                self.emit(BinOp(tmp, op, cur, v), jnode(e))
            self.store(left, Var(tmp), e)
            return Var(tmp)
        if t == "match_expression":
            cond = self.expr(_unparen(e.child_by_field_name("condition")))
            parts = []
            body = e.child_by_field_name("body")
            for arm in (body.named_children if body is not None else []):
                rv = arm.child_by_field_name("return_expression")
                if rv is not None:
                    parts.append(self.expr(rv))
            tmp = self.temp()
            self.emit(Build(tmp, "or", tuple(parts) or (cond,)), jnode(e))
            return Var(tmp)
        if t in ("anonymous_function", "arrow_function", "anonymous_function_creation_expression"):
            return Const(None)
        if t == "throw_expression":
            self.emit(Raise(self.expr(e.named_children[0]) if e.named_children else None), jnode(e))
            self.dead()
            return Const(None)
        if t in ("exit_statement",):
            self.stmt(e)
            return Const(None)
        for c in e.named_children:
            self.expr(c)
        return Const(None)

    def interpolated(self, e) -> Operand:
        """Double-quoted, heredoc and backtick strings: literal parts and the values inside."""
        node = e
        if e.type == "heredoc":
            node = e.child_by_field_name("value") or next((c for c in e.named_children if c.type == "heredoc_body"), e)
        if e.type == "nowdoc":
            body = next((c for c in e.named_children if c.type == "nowdoc_body"), None)
            return Const("".join(text(c) for c in (body.named_children if body is not None else [])))
        parts = []
        for c in node.named_children:
            if c.type in ("string_content", "string_value", "nowdoc_string"):
                parts.append(Const(dq_unescape(text(c)) if e.type != "nowdoc" else text(c)))
            elif c.type == "escape_sequence":
                parts.append(Const(dq_unescape(text(c))))
            elif c.type in ("heredoc_start", "heredoc_end"):
                continue
            else:
                parts.append(self.expr(c))
        if not parts:
            return Const("")
        if all(isinstance(p, Const) for p in parts):
            return Const("".join(str(p.value) for p in parts))
        tmp = self.temp()
        self.emit(Build(tmp, "fstring", tuple(parts)), jnode(e))
        return Var(tmp)

    def array(self, e) -> Operand:
        keys, values, keyed, plain = [], [], 0, 0
        for el in e.named_children:
            if el.type != "array_element_initializer":
                continue
            kids = el.named_children
            if any(text(c) == "=>" for c in el.children if not c.is_named) and len(kids) >= 2:
                keys.append(self.expr(kids[0]))
                values.append(self.expr(kids[-1]))
                keyed += 1
            elif kids:
                values.append(self.expr(kids[-1]))
                plain += 1
        tmp = self.temp()
        if keyed and not plain:
            self.emit(Build(tmp, "dict", tuple(keys + values)), jnode(e))
            self.fn.dict_sizes[tmp] = len(keys)
        else:
            self.emit(Build(tmp, "list", tuple(values)), jnode(e))
        return Var(tmp)

    _later: list = []

    def arguments(self, args) -> tuple:
        """Argument operands. A closure among them is a placeholder; ``self._later`` has them,
        (position, node), for ``closures_after``."""
        out, later = [], []
        for a in (args.named_children if args is not None else []):
            if a.type == "argument":
                kids = [c for c in a.named_children if c.type != "name" or len(a.named_children) == 1]
                if kids and kids[-1].type in CLOSURES:
                    later.append((len(out), kids[-1]))
                    out.append(Const(None))
                else:
                    out.append(self.expr(kids[-1]) if kids else Const(None))
            elif a.type == "variadic_placeholder":
                continue
            else:
                out.append(self.expr(a))
        self._later = later
        return tuple(out)

    def closures_after(self, later, dst: str):
        """Closures passed to a call, lowered after it as code that may run: each parameter is
        bound to ``@cbarg(dst, i, k)``, what the callee calls it with; ``return`` leaves the
        closure. ``use ($x)`` names the caller's variables, which are this function's."""
        for k, node in later:
            self._nclosure = getattr(self, "_nclosure", 0) + 1
            result = f"closure@{self._nclosure}"
            after = self.block("after closure")
            body = self.block("closure")
            self.edge(self.cur, body)
            self.edge(self.cur, after)                       # it may not run at all
            self.cur = body
            saved_loops, self.loop_stack = self.loop_stack, []
            self.ret_stack.append((after, result))
            try:
                for i, (pname, _ty) in enumerate(_params(node)):
                    tmp = self.temp()
                    self.emit(Call(tmp, "@cbarg", (Var(dst), Const(i), Const(k)), method="@cbarg"), jnode(node))
                    self.emit(Assign(pname, Var(tmp), label="$" + pname, quiet=True), jnode(node))
                b = node.child_by_field_name("body")
                if b is not None and b.type == "compound_statement":
                    self.suite(self.block_of(b))
                elif b is not None:                          # fn($x) => expr
                    self.emit(Assign(result, self.expr(b), label="closure result", quiet=True), jnode(b))
                self.edge(self.cur, after)
            finally:
                self.ret_stack.pop()
                self.loop_stack = saved_loops
            self.cur = after

    def php_call(self, e) -> Operand:
        f = e.child_by_field_name("function")
        ops, later = self.arguments(e.child_by_field_name("arguments")), self._later
        tmp = self.temp()
        if f is not None and f.type in ("name", "qualified_name"):
            nm = name_of(f).lstrip("\\")
            self.emit(Call(tmp, nm, ops, method=nm.rsplit("\\", 1)[-1]), jnode(e))
            # list($a, $b) = ... and compact()/extract() are not modelled
        else:                                             # $f(...), call_user_func-like
            self.emit(Call(tmp, "?", (self.expr(f),) + ops, method="?"), jnode(e))
        self.closures_after(later, tmp)
        return Var(tmp)

    def store(self, left, v: Operand, at, right=None):
        if left is None:
            return
        t = left.type
        node = jnode(at)
        if t == "variable_name":
            self.emit(Assign(_var(left), v, label="$" + _var(left)), node)
        elif t == "subscript_expression":
            kids = left.named_children
            base = kids[0] if kids else None
            obj = self.expr(base)
            idx = self.expr(kids[1]) if len(kids) > 1 else Var("@each")      # $a[] = x appends
            path = _var(base) if base is not None and base.type == "variable_name" else None
            self.emit(StoreSub(obj, idx, v, path=path, label="$" + (path or "")), node)
        elif t in ("member_access_expression", "nullsafe_member_access_expression"):
            obj = self.expr(left.child_by_field_name("object"))
            nm = left.child_by_field_name("name")
            attr = text(nm) if nm is not None and nm.type == "name" else "?"
            self.emit(StoreAttr(obj, attr, v, path=_path(left), label=_path(left) or attr), node)
        elif t == "scoped_property_access_expression":
            kids = left.named_children
            scope = name_of(kids[0]) if kids else "?"
            member = text(kids[-1]).lstrip("$") if len(kids) > 1 else "?"
            self.emit(StoreAttr(Var(f"::{scope}"), member, v, path=f"::{scope}.{member}"), node)
        elif t in ("list_literal", "array_creation_expression"):
            i = 0
            for el in left.named_children:
                target = el.named_children[-1] if el.type == "array_element_initializer" and el.named_children else el
                if target.type in ("variable_name", "subscript_expression", "member_access_expression", "list_literal"):
                    tmp = self.temp()
                    self.emit(LoadSub(tmp, v, Const(i)), node)
                    self.store(target, Var(tmp), at)
                    i += 1


def _seq(n) -> list:
    if n is None:
        return []
    if n.type == "sequence_expression":
        out = []
        for c in n.named_children:
            out += _seq(c)
        return out
    return [n]


def _unparen(n):
    while n is not None and n.type == "parenthesized_expression" and n.named_children:
        n = n.named_children[0]
    return n


CLOSURES = ("anonymous_function", "arrow_function", "anonymous_function_creation_expression")


def _var(n) -> str:
    """``$x`` -> ``x``; ``$this`` -> ``this``; dynamic names (``$$x``) -> ``$dynamic``."""
    if n is None:
        return "$dynamic"
    if n.type == "variable_name":
        nm = n.named_children[0] if n.named_children else None
        return text(nm) if nm is not None and nm.type == "name" else "$dynamic"
    return "$dynamic"


def _path(n) -> Optional[str]:
    if n is None:
        return None
    if n.type == "variable_name":
        return _var(n)
    if n.type in ("member_access_expression", "nullsafe_member_access_expression"):
        obj = _path(n.child_by_field_name("object"))
        nm = n.child_by_field_name("name")
        return f"{obj}.{text(nm)}" if obj and nm is not None and nm.type == "name" else None
    return None


def _number(s: str):
    s = s.replace("_", "")
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        if s.lower().startswith("0b"):
            return int(s, 2)
        if re.fullmatch(r"0[0-7]+", s):
            return int(s, 8)
        if re.fullmatch(r"\d+", s):
            return int(s)
        return float(s)
    except ValueError:
        return None


def _string_value(n) -> str:
    raw = text(n)
    if raw[:1] in ("b", "B") and len(raw) > 1 and raw[1] in "'\"":
        raw = raw[1:]
    if raw.startswith("'"):
        return sq_unescape(raw[1:-1])
    if raw.startswith('"'):
        return dq_unescape(raw[1:-1])
    return "".join(text(c) for c in n.named_children)


# -- compilation units -------------------------------------------------------------------------

def parse_unit(path: str, source: str) -> JavaUnit:
    tree = parser().parse(source.encode("utf-8", "replace"))
    root = tree.root_node
    aliases: Dict[str, str] = {}
    classes: List[JavaClass] = []
    funcs = JavaClass("{functions}", f"{path}#functions", "functions", None, [])
    main_cls = JavaClass("{main}", f"{path}#main", "file", None, [])
    ns_holder = {"ns": ""}
    top: List[object] = []

    def walk(nodes, ns, collect_top: bool):
        for c in nodes:
            t = c.type
            if t == "namespace_definition":
                name = name_of(c.child_by_field_name("name")) or ""
                body = c.child_by_field_name("body")
                if body is not None:
                    walk(body.named_children, name, collect_top)
                else:
                    ns = name
                    ns_holder["ns"] = name
                continue
            if t == "namespace_use_declaration":
                for clause in c.named_children:
                    if clause.type == "namespace_use_clause":
                        target = next((x for x in clause.named_children if x.type in ("qualified_name", "name")), None)
                        alias = clause.child_by_field_name("alias")
                        if target is not None:
                            full = name_of(target).lstrip("\\")
                            aliases[(name_of(alias) if alias is not None else full.rsplit("\\", 1)[-1])] = full
                continue
            if t == "function_definition":
                _function(c, funcs, ns)
                continue
            if t in ("class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"):
                _class(c, ns, classes)
                continue
            if collect_top:
                top.append(c)
            # functions and classes declared inside if/blocks at the top level
            for x in _nested_decls(c):
                if x.type == "function_definition":
                    _function(x, funcs, ns)
                else:
                    _class(x, ns, classes)

    walk(root.named_children, "", True)
    main = JavaMethod("{main}", main_cls, [], None, True, root, lowerer=_lower_main)
    main.top_level = top
    main_cls.methods.append(main)
    main_cls.namespace = ns_holder["ns"]
    funcs.namespace = ns_holder["ns"]
    out = [main_cls, funcs] + classes
    unit = JavaUnit(path, ns_holder["ns"], {}, [], out, source_lines(source), _count_errors(root), aliases=aliases)
    return unit


def _nested_decls(n):
    out, stack = [], list(n.named_children)
    while stack:
        x = stack.pop()
        if x.type in ("function_definition", "class_declaration", "interface_declaration", "trait_declaration"):
            out.append(x)
        elif x.type not in ("method_declaration", "anonymous_function", "arrow_function", "compound_statement") or \
                n.type in ("if_statement",):
            stack.extend(x.named_children)
    return out


def _params(n) -> list:
    out = []
    ps = n.child_by_field_name("parameters")
    for p in (ps.named_children if ps is not None else []):
        if p.type in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
            nm = p.child_by_field_name("name")
            out.append((_var(nm), php_type(p.child_by_field_name("type")) or "mixed"))
    return out


def _function(n, holder: JavaClass, ns: str):
    name = name_of(n.child_by_field_name("name")) or "?"
    fq = f"{ns}\\{name}" if ns else name
    m = JavaMethod(fq, holder, _params(n), php_type(n.child_by_field_name("return_type")), True, n,
                   lowerer=lower_php)
    holder.methods.append(m)


def _class(n, ns: str, out: List[JavaClass]):
    name = name_of(n.child_by_field_name("name")) or "?"
    fqn = f"{ns}\\{name}" if ns else name
    base = next((c for c in n.named_children if c.type == "base_clause"), None)
    ifaces = next((c for c in n.named_children if c.type == "class_interface_clause"), None)
    supers = [name_of(x) for x in (base.named_children if base is not None else []) if x.type in ("name", "qualified_name")]
    supers += [name_of(x) for x in (ifaces.named_children if ifaces is not None else [])
               if x.type in ("name", "qualified_name")]
    cls = JavaClass(name, fqn, n.type.split("_")[0], None, [s for s in supers if s], namespace=ns)
    out.append(cls)
    body = n.child_by_field_name("body")
    for m in (body.named_children if body is not None else []):
        if m.type == "property_declaration":
            ty = php_type(m.child_by_field_name("type")) or "mixed"
            for el in m.named_children:
                if el.type == "property_element":
                    cls.fields[_var(el.child_by_field_name("name"))] = ty
        elif m.type == "const_declaration":
            for el in m.named_children:
                if el.type == "const_element" and len(el.named_children) >= 2:
                    v = el.named_children[-1]
                    if v.type in ("string", "integer", "float", "boolean"):
                        cls.constants[name_of(el.named_children[0])] = \
                            _string_value(v) if v.type == "string" else (_number(text(v)) if v.type != "boolean"
                                                                         else text(v).lower() == "true")
        elif m.type == "method_declaration":
            mname = name_of(m.child_by_field_name("name")) or "?"
            is_static = any(c.type == "static_modifier" for c in m.named_children)
            params = _params(m)
            jm = JavaMethod("<init>" if mname == "__construct" else mname, cls, params,
                            php_type(m.child_by_field_name("return_type")), is_static, m, lowerer=lower_php)
            cls.methods.append(jm)
            if mname == "__construct":                    # PHP 8 promoted constructor properties
                ps = m.child_by_field_name("parameters")
                for p in (ps.named_children if ps is not None else []):
                    if p.type == "property_promotion_parameter":
                        cls.fields[_var(p.child_by_field_name("name"))] = php_type(p.child_by_field_name("type")) or \
                            "mixed"
        elif m.type == "use_declaration":                 # traits: their methods are inherited
            cls.interfaces += [name_of(x) for x in m.named_children if x.type in ("name", "qualified_name")]


def has_body(m: JavaMethod) -> bool:
    if getattr(m, "top_level", None) is not None:
        return True
    return m.node is not None and m.node.child_by_field_name("body") is not None


def lower_php(m: JavaMethod) -> FunctionIL:
    lo = PHPLowerer(f"{m.cls.name}.{m.name}")
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
    body = m.node.child_by_field_name("body") if m.node is not None else None
    if body is not None:
        lo.suite(lo.block_of(body))
    return lo.finish()


def _lower_main(m: JavaMethod) -> FunctionIL:
    lo = PHPLowerer(f"{m.cls.fqn}")
    lo.suite(m.top_level)
    return lo.finish()
