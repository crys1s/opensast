"""C and C++ frontend: lower a tree-sitter C/C++ syntax tree to the IL, one FunctionIL per function.

C reuses the Java project model (``opensast.analyzers.c_taint`` resolves the names):

* **Functions.** Every file gets one class (``<c>@<file>``) for its free functions; the
  project joins the non-``static`` ones into one global namespace (C links by name), while a
  ``static`` function is found only from its own file. C++ classes (``N.A`` for ``N::A``) hold
  their methods, whether defined in the class body or out of line (``void N::A::f() {}``).
* **Library calls** have no receiver: the per-file class's supertype is ``libc``, so
  ``system(x)`` is the method ``system`` on ``libc`` in the packs.
* **Macros.** Object-like ``#define``s of the file are expanded where a name is used:
  ``#define EXECL execl`` makes ``EXECL(...)`` a call to ``execl``, ``#define ARG data`` makes
  ``ARG`` the variable ``data``, and number and string values become constants.
  Function-like macros are not expanded.
* **Conditional compilation.** ``#ifdef _WIN32`` / ``#else`` keeps the non-Windows branch (and
  ``#ifndef _WIN32`` its body), in function bodies and for ``#define``s; every other
  conditional block is lowered as if its condition held (Juliet's ``#ifndef OMITBAD``).
* Pointers and references are the data they point to: ``*p``, ``&x``, ``p->f`` and casts pass
  the value through, and ``data + n`` is still ``data`` (pointer arithmetic). Writes through
  out-parameters (``recv(s, buf, ...)``, ``strcpy(dst, src)``) are the analysis's business.

The grammars (``tree-sitter-c``, ``tree-sitter-cpp``) are an optional install
(``pip install --force-reinstall opensast``); without them a scan stops and says how to reinstall.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Return,
                 StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, jnode, text, _count_errors
from ..models import source_lines

_PARSERS: Dict[str, object] = {}
C_EXTS = (".c",)
CPP_EXTS = (".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".c++", ".h++", ".ino")
LIBC = "libc"
GLOBAL = "<c>"


def available() -> bool:
    try:
        import tree_sitter_c  # noqa: F401
        import tree_sitter_cpp  # noqa: F401
        import tree_sitter  # noqa: F401
        return True
    except ImportError:
        return False


def parser(cpp: bool = False):
    key = "cpp" if cpp else "c"
    if key not in _PARSERS:
        try:
            from tree_sitter import Language, Parser
            if cpp:
                import tree_sitter_cpp as g
            else:
                import tree_sitter_c as g
        except ImportError as exc:
            raise TreeSitterMissing('OpenSAST\'s C/C++ engine needs tree-sitter-c and tree-sitter-cpp: '
                                    'pip install --force-reinstall opensast') from exc
        _PARSERS[key] = Parser(Language(g.language()))
    return _PARSERS[key]


_ESC = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\\": "\\",
        "'": "'", '"': '"', "?": "?"}


def _unescape(body: str) -> str:
    def rep(m):
        e = m.group(1)
        if e[0] == "x":
            try:
                return chr(int(e[1:], 16))
            except ValueError:
                return e
        if e[0] in "01234567" and len(e) > 1:
            return chr(int(e, 8))
        return _ESC.get(e, e)
    return re.sub(r"\\(x[0-9a-fA-F]+|[0-7]{1,3}|.)", rep, body)


def string_value(n) -> Optional[str]:
    """``"ab" "cd"`` (concatenated), ``L"x"``, raw strings: the characters, else None."""
    if n.type == "concatenated_string":
        parts = [string_value(c) for c in n.named_children if c.type in ("string_literal", "raw_string_literal")]
        return None if any(p is None for p in parts) else "".join(parts)
    if n.type == "raw_string_literal":
        m = re.match(r'^\w*R"([^(]*)\((.*)\)\1"$', text(n), re.S)
        return m.group(2) if m else None
    s = text(n)
    m = re.match(r'^(?:L|u8|u|U)?"(.*)"$', s, re.S)
    return _unescape(m.group(1)) if m else None


def number_value(s: str):
    v = s.replace("'", "").rstrip("uUlLfF")
    try:
        if v.lower().startswith("0x"):
            return int(v, 16)
        if v.lower().startswith("0b"):
            return int(v[2:], 2)
        if re.fullmatch(r"0[0-7]+", v):
            return int(v, 8)
        if re.fullmatch(r"\d+", v):
            return int(v)
        return float(v)
    except ValueError:
        return None


def literal(n):
    t = n.type
    if t in ("string_literal", "concatenated_string", "raw_string_literal"):
        return string_value(n)
    if t == "char_literal":
        v = _unescape(text(n).split("'", 1)[-1][:-1])
        return ord(v) if len(v) == 1 else None
    if t == "number_literal":
        return number_value(text(n))
    if t == "true":
        return True
    if t == "false":
        return False
    return None


_LITERALS = {"string_literal", "concatenated_string", "raw_string_literal", "char_literal", "number_literal", "true",
             "false", "null", "nullptr"}
_CMP_OPS = {"==", "!=", "<", "<=", ">", ">="}
_STMT_SKIP = {"comment", "preproc_include", "preproc_def", "preproc_function_def", "preproc_call", "type_definition",
              "struct_specifier", "enum_specifier", "union_specifier", "using_declaration", "alias_declaration",
              "static_assert_declaration", "namespace_alias_definition", "goto_statement", ";", "empty_statement"}


def _operator(n) -> str:
    for c in n.children:
        if not c.is_named:
            return text(c)
    return ""


def _windows_cond(n) -> Optional[bool]:
    """For a conditional block: True if its body is the Windows branch (``#ifdef _WIN32``),
    False if it is the non-Windows one (``#ifndef _WIN32``), None for any other condition."""
    if n.type == "preproc_ifdef":
        name = text(n.child_by_field_name("name"))
        if re.fullmatch(r"_?WIN(32|64)|_MSC_VER|_WINDOWS", name):
            return not text(n).lstrip("# \t").startswith("ifndef")
        return None
    if n.type in ("preproc_if", "preproc_elif"):
        cond = text(n.child_by_field_name("condition"))
        if re.search(r"\b_?WIN(32|64)\b|_MSC_VER", cond):
            return not cond.lstrip().startswith("!")
    return None


def branch_children(n) -> list:
    """The children of a conditional block to keep: the non-Windows branch of a Windows test,
    else the block's own body."""
    win = _windows_cond(n)
    body = [c for c in n.named_children if c.type not in ("preproc_else", "preproc_elif", "identifier",
                                                        "preproc_defined", "binary_expression", "unary_expression",
                                                        "parenthesized_expression", "call_expression")
            and n.field_name_for_child(list(n.children).index(c)) not in ("name", "condition", "alternative")]
    if win:
        alt = n.child_by_field_name("alternative")
        if alt is None:
            return []
        if alt.type == "preproc_else":
            return [c for c in alt.named_children]
        return branch_children(alt)
    return body


def declarator_name(d) -> Tuple[Optional[str], str]:
    """The name a declarator declares and the type suffix it adds: ``*argv[]`` -> (argv, "*[]")."""
    suffix = ""
    while d is not None:
        t = d.type
        if t in ("identifier", "field_identifier", "type_identifier", "operator_name", "destructor_name"):
            return text(d), suffix
        if t == "qualified_identifier":
            return text(d).replace("::", "."), suffix
        if t in ("pointer_declarator", "abstract_pointer_declarator"):
            suffix += "*"
        elif t in ("array_declarator", "abstract_array_declarator"):
            suffix += "[]"
        elif t in ("reference_declarator", "abstract_reference_declarator"):
            suffix += "&"
        inner = d.child_by_field_name("declarator")
        if inner is None:
            inner = next((c for c in d.named_children if c.type.endswith(("declarator", "identifier"))), None)
        d = inner
    return None, suffix


def type_name(n, suffix: str = "") -> Optional[str]:
    """``struct sockaddr_in`` -> ``sockaddr_in``; ``std::string`` -> ``std.string``; pointers and
    references are the type itself (``char *`` -> ``char``), arrays end in ``[]``."""
    if n is None:
        return None
    t = n.type
    if t in ("struct_specifier", "class_specifier", "union_specifier", "enum_specifier"):
        nm = n.child_by_field_name("name")
        base = text(nm).replace("::", ".") if nm is not None else t.split("_")[0]
    elif t == "template_type":
        base = text(n.child_by_field_name("name")).replace("::", ".")
    elif t == "qualified_identifier":
        base = re.sub(r"<.*>", "", text(n)).replace("::", ".")
    elif t == "placeholder_type_specifier":
        base = "auto"
    elif t == "sized_type_specifier":
        base = re.sub(r"\s+", " ", text(n))
    else:
        base = re.sub(r"\s+", " ", re.sub(r"<.*>", "", text(n)))
    base = base.replace("const ", "").replace("volatile ", "").strip()
    if suffix.count("[]") and base:
        base += "[]"
    return base or None


class CLowerer(JavaLowerer):
    def __init__(self, name: str, macros: Dict[str, str]):
        super().__init__(name)
        self.macros = macros

    # -- macros ------------------------------------------------------------------------------

    def expand(self, name: str, depth: int = 0) -> str:
        """An object-like macro's value, followed through macros naming macros."""
        v = self.macros.get(name)
        while v is not None and depth < 8 and re.fullmatch(r"[A-Za-z_]\w*", v) and v in self.macros:
            v, depth = self.macros[v], depth + 1
        return v if v is not None else name

    def macro_operand(self, name: str) -> Operand:
        v = self.expand(name)
        if v is name:
            return Var(name)
        if re.fullmatch(r"[A-Za-z_]\w*", v):
            return Var(v)
        m = re.fullmatch(r'(?:L|u8|u|U)?"((?:[^"\\]|\\.)*)"', v)
        if m:
            return Const(_unescape(m.group(1)))
        num = number_value(v.strip("() "))
        if num is not None:
            return Const(num)
        return Var(name)

    # -- statements --------------------------------------------------------------------------

    def block_of(self, n) -> list:
        if n is None:
            return []
        if n.type in ("compound_statement", "declaration_list", "field_declaration_list"):
            return list(n.named_children)
        if n.type == "else_clause":
            return [c for c in n.named_children]
        return [n]

    def stmt(self, s):
        t = s.type
        if not s.is_named or t in _STMT_SKIP:
            return
        if t in ("compound_statement", "else_clause"):
            self.suite(self.block_of(s))
        elif t in ("preproc_ifdef", "preproc_if", "preproc_elif", "preproc_else"):
            self.suite(branch_children(s) if t != "preproc_else" else list(s.named_children))
        elif t == "declaration":
            self.declaration(s)
        elif t == "expression_statement":
            for c in s.named_children:
                self.expr(c)
        elif t == "if_statement":
            init = s.child_by_field_name("initializer")
            if init is not None:
                self.stmt(init) if init.type == "declaration" else self.expr(init)
            cond = s.child_by_field_name("condition")
            br = self.emit(Branch(self.expr(cond)), jnode(s))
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
                self.suite(self.block_of(alt))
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
            init = s.child_by_field_name("initializer")
            if init is not None:
                self.stmt(init) if init.type == "declaration" else self.expr(init)
            upd = s.child_by_field_name("update")
            self.loop(s.child_by_field_name("condition"), s.child_by_field_name("body"), s,
                      updates=[upd] if upd is not None else [])
        elif t == "for_range_loop":
            name, _ = declarator_name(s.child_by_field_name("declarator"))
            it = self.expr(s.child_by_field_name("right"))
            header, body, after = self.block("loop header"), self.block("loop body"), self.block()
            self.edge(self.cur, header)
            self.edge(header, body)
            self.edge(header, after)
            self.loop_stack.append((header, after))
            self.cur = body
            if name:
                tmp = self.temp()
                self.emit(LoadSub(tmp, it, Var("@each")), jnode(s))
                self.emit(Assign(name, Var(tmp), label=name), jnode(s))
            self.suite(self.block_of(s.child_by_field_name("body")))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = after
        elif t == "switch_statement":
            self.switch_c(s)
        elif t == "return_statement":
            value = next((c for c in s.named_children), None)
            self.emit(Return(self.expr(value) if value is not None else Const(None)), jnode(s))
            self.edge(self.cur, self.fn.exit)
            self.dead()
        elif t == "throw_statement":
            for c in s.named_children:
                self.expr(c)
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
        elif t == "labeled_statement":
            for c in s.named_children:
                if c.type != "statement_identifier":
                    self.stmt(c)
        elif t == "try_statement":
            dispatch = self.block("exception dispatch")
            self.edge(self.cur, dispatch)
            self.try_stack.append(dispatch)
            body = self.block("try")
            self.edge(self.cur, body)
            self.cur = body
            self.suite(self.block_of(s.child_by_field_name("body")))
            self.try_stack.pop()
            after = self.block()
            self.edge(self.cur, after)
            for c in (x for x in s.named_children if x.type == "catch_clause"):
                hb = self.block("catch")
                self.edge(dispatch, hb)
                self.cur = hb
                self.suite(self.block_of(c.child_by_field_name("body")))
                self.edge(self.cur, after)
            self.edge(dispatch, after)
            self.cur = after
        else:
            for c in s.named_children:               # anything new: evaluate the parts
                if c.type.endswith("_expression"):
                    self.expr(c)
                elif c.type.endswith("_statement") or c.type == "compound_statement":
                    self.stmt(c)

    def declaration(self, s):
        ty_node = s.child_by_field_name("type")
        for d in s.children_by_field_name("declarator"):
            value = None
            if d.type == "init_declarator":
                value = d.child_by_field_name("value")
                d_inner = d.child_by_field_name("declarator")
            else:
                d_inner = d
            if d_inner is not None and d_inner.type == "function_declarator":
                continue                                 # a prototype
            name, suffix = declarator_name(d_inner)
            if not name:
                continue
            ty = type_name(ty_node, suffix) or "auto"
            self.fn.decl_types[name] = ty
            if value is None:
                continue
            at = jnode(d)
            if value.type in ("initializer_list", "argument_list"):    # T x = {...}; T x(args)
                parts = [self.expr(v) for v in value.named_children]
                if value.type == "argument_list" and ty and ty[0].isupper() or "." in (ty or ""):
                    tmp = self.temp()                                  # std::string s(data): a constructor
                    self.emit(Call(tmp, ty, tuple(parts), method="<init>", new=True), at)
                    self.fn.temp_types[tmp] = ty
                    self.emit(Assign(name, Var(tmp), label=name), at)
                else:
                    tmp = self.temp()
                    self.emit(Build(tmp, "list", tuple(parts)), at)
                    self.emit(Assign(name, Var(tmp) if len(parts) != 1 or value.type == "initializer_list"
                                     else parts[0], label=name), at)
            else:
                self.emit(Assign(name, self.expr(value), label=name), at)

    def switch_c(self, s):
        """C's switch: each ``case`` gets a test; bodies fall through to the next case unless
        they ``break``."""
        subject = self.expr(s.child_by_field_name("condition"))
        body = s.child_by_field_name("body")
        arms = [c for c in (body.named_children if body is not None else []) if c.type == "case_statement"]
        after = self.block()
        self.loop_stack.append((None, after))
        bodies = [self.block("case") for _ in arms]
        default = None
        for i, arm in enumerate(arms):
            value = arm.child_by_field_name("value")
            if value is None:
                default = bodies[i]
                continue
            t = self.temp()
            self.emit(Compare(t, ("==",), (subject, self.expr(value))), jnode(value))
            nxt = self.block("next case")
            br = self.emit(Branch(Var(t)), jnode(arm))
            br.on_true, br.on_false = bodies[i], nxt
            self.edge(self.cur, bodies[i])
            self.edge(self.cur, nxt)
            self.cur = nxt
        self.edge(self.cur, default or after)
        for i, arm in enumerate(arms):
            self.cur = bodies[i]
            value = arm.child_by_field_name("value")
            self.suite([c for c in arm.named_children if c is not value])
            self.edge(self.cur, bodies[i + 1] if i + 1 < len(arms) else after)   # fall through
        self.loop_stack.pop()
        self.cur = after

    # -- expressions -------------------------------------------------------------------------

    def _jexpr(self, e) -> Operand:
        t = e.type
        if t in _LITERALS:
            return Const(literal(e))
        if t == "identifier":
            return self.macro_operand(text(e))
        if t in ("this",):
            return Var("this")
        if t == "qualified_identifier":
            return Var(text(e).replace("::", "."))
        if t in ("parenthesized_expression", "comma_expression"):
            last = Const(None)
            for c in e.named_children:
                last = self.expr(c)
            return last
        if t == "field_expression":
            obj = self.expr(e.child_by_field_name("argument"))
            field = text(e.child_by_field_name("field"))
            path = self.path_of(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, field, path=path, env_path=path), jnode(e))
            return Var(tmp)
        if t == "subscript_expression":
            obj = self.expr(e.child_by_field_name("argument"))
            idx_node = e.child_by_field_name("index")
            if idx_node is None:
                idx_node = next((c for c in e.named_children if c.type == "subscript_argument_list"), None)
                idx_node = idx_node.named_children[0] if idx_node is not None and idx_node.named_children else None
            idx = self.expr(idx_node)
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), jnode(e))
            return Var(tmp)
        if t == "call_expression":
            return self.call(e)
        if t == "assignment_expression":
            return self.assign(e)
        if t == "update_expression":
            target = e.child_by_field_name("argument")
            v = self.expr(target)
            if target is not None and target.type == "identifier":
                tmp = self.temp()
                self.emit(BinOp(tmp, "+" if "++" in text(e) else "-", v, Const(1)), jnode(e))
                self.emit(Assign(text(target), Var(tmp), label=text(target), quiet=True), jnode(e))
            return v
        if t == "pointer_expression":                # *p and &x: the same data
            return self.expr(e.child_by_field_name("argument"))
        if t == "unary_expression":
            op = _operator(e)
            v = self.expr(e.child_by_field_name("argument"))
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
        if t == "conditional_expression":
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
            tyd = e.child_by_field_name("type")
            ty = type_name(tyd.child_by_field_name("type") if tyd is not None else None)
            if ty:
                self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t in ("sizeof_expression", "alignof_expression", "offsetof_expression"):
            tmp = self.temp()                        # a number nobody chose
            self.emit(Build(tmp, "pattern", ()), jnode(e))
            return Var(tmp)
        if t in ("initializer_list", "compound_literal_expression"):
            vals = e.named_children if t == "initializer_list" else \
                (e.child_by_field_name("value").named_children if e.child_by_field_name("value") is not None else [])
            parts = [self.expr(v) for v in vals if v.type != "type_descriptor"]
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), jnode(e))
            return Var(tmp)
        if t == "new_expression":
            ty = type_name(e.child_by_field_name("type")) or "auto"
            args = e.child_by_field_name("arguments")
            ops = tuple(self.expr(a) for a in (args.named_children if args is not None else []))
            for c in e.named_children:
                if c.type == "new_declarator":       # new char[n]: the size
                    self.expr(c.named_children[0] if c.named_children else None)
            tmp = self.temp()
            self.emit(Call(tmp, ty, ops, method="<init>", new=True), jnode(e))
            self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t in ("lambda_expression", "template_function", "requires_expression"):
            return Const(None)
        for c in e.named_children:                   # anything new: evaluate the parts
            self.expr(c)
        return Const(None)

    def path_of(self, e) -> Optional[str]:
        if e.type == "identifier":
            v = self.expand(text(e))
            return v if re.fullmatch(r"[A-Za-z_]\w*", v) else None
        if e.type == "this":
            return "this"
        if e.type == "field_expression":
            obj = self.path_of(e.child_by_field_name("argument"))
            f = e.child_by_field_name("field")
            return f"{obj}.{text(f)}" if obj and f is not None else None
        if e.type in ("parenthesized_expression", "pointer_expression") and e.named_children:
            return self.path_of(e.named_children[-1] if e.type == "parenthesized_expression"
                                else e.child_by_field_name("argument"))
        return None

    def call(self, e) -> Operand:
        fn = e.child_by_field_name("function")
        args_node = e.child_by_field_name("arguments")
        ops = tuple(self.expr(a) for a in (args_node.named_children if args_node is not None else []))
        tmp = self.temp()
        at = jnode(e)
        if fn is not None and fn.type == "identifier":
            name = self.expand(text(fn))
            if not re.fullmatch(r"[A-Za-z_]\w*", name):
                name = text(fn)
            self.emit(Call(tmp, name, ops, method=name), at)
        elif fn is not None and fn.type == "qualified_identifier":   # std::system(x), N::f(x)
            full = text(fn).replace("::", ".")
            scope, _, method = full.rpartition(".")
            self.emit(Call(tmp, full, ops, receiver=Var(scope) if scope else None, method=method), at)
        elif fn is not None and fn.type == "field_expression":       # obj.m(x), p->m(x)
            obj = fn.child_by_field_name("argument")
            method = text(fn.child_by_field_name("field"))
            receiver = self.expr(obj)
            base = self.path_of(obj)
            self.emit(Call(tmp, f"{base}.{method}" if base else method, ops, receiver=receiver, method=method), at)
        elif fn is not None and fn.type == "template_function":      # f<T>(x)
            name = text(fn.child_by_field_name("name")).replace("::", ".")
            self.emit(Call(tmp, name, ops, method=name.rsplit(".", 1)[-1]), at)
        else:                                                        # (*fp)(x), table[i](x)
            func = self.expr(fn) if fn is not None else None
            self.emit(Call(tmp, None, ops, func=func), at)
        return Var(tmp)

    def assign(self, e) -> Operand:
        left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
        op = _operator(e)
        v = self.expr(right)
        at = jnode(e)
        if op != "=":                                # x += y
            cur = self.expr(left)
            tmp = self.temp()
            self.emit(BinOp(tmp, op[:-1], cur, v), at)
            v = Var(tmp)
        while left is not None and left.type in ("parenthesized_expression", "pointer_expression"):
            left = left.named_children[-1] if left.type == "parenthesized_expression" \
                else left.child_by_field_name("argument")
        if left is None:
            return v
        if left.type == "identifier":
            name = self.expand(text(left))
            name = name if re.fullmatch(r"[A-Za-z_]\w*", name) else text(left)
            self.emit(Assign(name, v, label=name), at)
        elif left.type == "field_expression":
            obj = self.expr(left.child_by_field_name("argument"))
            self.emit(StoreAttr(obj, text(left.child_by_field_name("field")), v, path=self.path_of(left),
                                label=self.path_of(left) or ""), at)
        elif left.type == "subscript_expression":
            arr_node = left.child_by_field_name("argument")
            arr = self.expr(arr_node)
            idx_node = left.child_by_field_name("index")
            idx = self.expr(idx_node) if idx_node is not None else Const(None)
            self.emit(StoreSub(arr, idx, v, path=self.path_of(arr_node), label=self.path_of(arr_node) or ""), at)
        else:
            self.expr(left)
        return v


# -- files -----------------------------------------------------------------------------------


def _params(plist) -> List[Tuple[str, str]]:
    out = []
    for p in (plist.named_children if plist is not None else []):
        if p.type not in ("parameter_declaration", "optional_parameter_declaration"):
            continue
        name, suffix = declarator_name(p.child_by_field_name("declarator"))
        ty = type_name(p.child_by_field_name("type"), suffix) or "auto"
        out.append((name or "_", ty))
    return out


def _function_parts(fd):
    """(name as written, parameters, return type, is_static) of a function_definition."""
    decl = fd.child_by_field_name("declarator")
    rsuffix = ""
    while decl is not None and decl.type in ("pointer_declarator", "reference_declarator"):
        rsuffix += "*"
        decl = decl.child_by_field_name("declarator") or next(
            (c for c in decl.named_children if c.type.endswith("declarator")), None)
    if decl is None or decl.type != "function_declarator":
        return None
    name_node = decl.child_by_field_name("declarator")
    name = text(name_node).replace("::", ".") if name_node is not None else ""
    params = _params(decl.child_by_field_name("parameters"))
    rtype = type_name(fd.child_by_field_name("type"), rsuffix)
    static = any(c.type == "storage_class_specifier" and text(c) == "static" for c in fd.named_children)
    return name, params, (None if rtype == "void" else rtype), static


def collect_macros(root) -> Dict[str, str]:
    """Object-like #defines of a file, keeping the non-Windows branch of a Windows test."""
    macros: Dict[str, str] = {}
    stack = [root]
    while stack:
        n = stack.pop()
        for c in reversed(n.named_children if n is root else branch_children(n)):
            if c.type == "preproc_def":
                nm, val = c.child_by_field_name("name"), c.child_by_field_name("value")
                if nm is not None:
                    macros.setdefault(text(nm), text(val).strip() if val is not None else "")
            elif c.type in ("preproc_ifdef", "preproc_if", "preproc_elif", "preproc_else"):
                stack.append(c)
    return macros


def parse_unit(path: str, source: str) -> JavaUnit:
    cpp = os.path.splitext(path)[1].lower() != ".c"
    root = parser(cpp).parse(source.encode("utf-8", "replace")).root_node
    macros = collect_macros(root)
    base = path.replace("\\", "/")
    funcs = JavaClass(f"{GLOBAL}@{base}", f"{GLOBAL}@{base}", "file", LIBC, [], namespace=GLOBAL)
    classes: Dict[str, JavaClass] = {}
    shadows: Dict[str, JavaClass] = {}

    def shadow(owner: str) -> JavaClass:
        if owner not in shadows:
            shadows[owner] = JavaClass(owner.rsplit(".", 1)[-1], f"{owner}@{base}", "file", owner, [],
                                       namespace=owner)
        return shadows[owner]

    def add(cls: JavaClass, fd, name: str, params, rtype, static: bool, owner: Optional[str]):
        m = JavaMethod(name, cls, params, rtype, not owner, fd, lowerer=None)
        m.lowerer = lambda mm, macros=macros: lower_function(mm, macros)
        m.file_static = static
        m.owner = owner
        cls.methods.append(m)

    def walk(n, ns: str, cls_fqn: Optional[str]):
        for c in (branch_children(n) if n.type.startswith("preproc_") else n.named_children):
            t = c.type
            if t in ("preproc_ifdef", "preproc_if", "preproc_elif", "preproc_else", "linkage_specification",
                     "declaration_list"):
                walk(c, ns, cls_fqn)
            elif t == "namespace_definition":
                nm = c.child_by_field_name("name")
                inner = f"{ns}.{text(nm)}" if ns and nm is not None else (text(nm) if nm is not None else ns)
                body = c.child_by_field_name("body")
                if body is not None:
                    walk(body, inner, None)
            elif t in ("class_specifier", "struct_specifier") and c.child_by_field_name("body") is not None:
                nm = c.child_by_field_name("name")
                if nm is None:
                    continue
                fqn = f"{ns}.{text(nm)}" if ns else text(nm)
                k = JavaClass(text(nm), fqn, "class", None, [], namespace=ns)
                for b in (x for x in c.named_children if x.type == "base_class_clause"):
                    k.interfaces += [type_name(x) for x in b.named_children
                                     if x.type in ("type_identifier", "qualified_identifier", "template_type")]
                body = c.child_by_field_name("body")
                for f in body.named_children:
                    if f.type == "field_declaration":
                        fty = type_name(f.child_by_field_name("type"))
                        for d in f.children_by_field_name("declarator"):
                            fname, suffix = declarator_name(d)
                            if fname and d.type != "function_declarator":
                                k.fields[fname] = type_name(f.child_by_field_name("type"), suffix) or fty or "auto"
                    elif f.type == "function_definition":
                        parts = _function_parts(f)
                        if parts:
                            add(shadow(fqn), f, parts[0].rsplit(".", 1)[-1], parts[1], parts[2], False, fqn)
                classes[fqn] = k
            elif t == "function_definition":
                parts = _function_parts(c)
                if not parts or not parts[0]:
                    continue
                name, params, rtype, static = parts
                if cls_fqn is None and "." in name:      # void N::A::f() {...}: a method of N.A
                    owner, _, meth = name.rpartition(".")
                    owner = f"{ns}.{owner}" if ns and not owner.startswith(ns + ".") else owner
                    add(shadow(owner), c, meth, params, rtype, static, owner)
                else:
                    add(funcs, c, f"{ns}.{name}" if ns and cls_fqn is None and False else name, params, rtype,
                        static, None)
            elif t == "template_declaration":
                walk(c, ns, cls_fqn)

    walk(root, "", None)
    unit = JavaUnit(path, GLOBAL, {}, [], [funcs, *classes.values(), *shadows.values()], source_lines(source),
                    _count_errors(root))
    unit.macros = macros
    return unit


def has_body(m: JavaMethod) -> bool:
    return m.node is not None and m.node.child_by_field_name("body") is not None


def lower_function(m: JavaMethod, macros: Dict[str, str]) -> FunctionIL:
    lo = CLowerer(f"{m.cls.name}.{m.name}", macros)
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
    body = m.node.child_by_field_name("body") if m.node is not None else None
    if body is not None:
        lo.suite(lo.block_of(body))
    return lo.finish()
