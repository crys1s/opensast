"""C# frontend: lower a tree-sitter C# syntax tree to the IL, one FunctionIL per method.

It reuses the Java frontend's structures (``JavaUnit``, ``JavaClass``, ``JavaMethod``) and
its lowering of loops, ``try`` and ``switch`` (``JavaLowerer``), and handles what C# adds:

* **namespaces and ``using``**: block and file-scoped namespaces, namespace imports
  (recorded like Java's ``import a.b.*``) and aliases (``using Sql = System.Data.SqlClient``);
* **properties**: auto-properties are recorded as fields, so ``cmd.CommandText = q`` is a
  ``StoreAttr`` on a typed receiver that the packs can name as a sink, and
  ``Request.QueryString`` a ``LoadAttr`` they can name as a source;
* **object initializers** (``new SqlCommand { CommandText = q }``), ``?.``, ``??``,
  interpolated strings (``$"...{x}..."``), verbatim and raw strings, ``is``/``as`` and type
  patterns, ``out var``, ``using`` statements and declarations, ``foreach``, ``lock`` and
  ``switch`` sections and expressions;
* **top-level statements** (C# 9): lowered as ``Program.Main(string[] args)``.

Predefined type names are mapped to their .NET types (``string`` is ``System.String``).
Lambdas and anonymous methods are lowered in place, as code that may run; the handler lambda of
a minimal API route (``app.MapGet(...)``) records its parameters for the engine. Local functions
and LINQ query bodies are not lowered into the enclosing method.

tree-sitter-c-sharp is a required dependency, loaded lazily.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Raise,
                 Return, StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, _count_errors, jnode, text
from ..models import source_lines

_PARSER = None

PREDEFINED = {
    "string": "System.String", "object": "System.Object", "bool": "System.Boolean", "byte": "System.Byte",
    "sbyte": "System.SByte", "char": "System.Char", "decimal": "System.Decimal", "double": "System.Double",
    "float": "System.Single", "int": "System.Int32", "uint": "System.UInt32", "long": "System.Int64",
    "ulong": "System.UInt64", "short": "System.Int16", "ushort": "System.UInt16", "nint": "System.IntPtr",
    "nuint": "System.UIntPtr", "dynamic": "System.Object",
}
NUMERIC = {"System.Boolean", "System.Byte", "System.SByte", "System.Char", "System.Decimal", "System.Double",
           "System.Single", "System.Int32", "System.UInt32", "System.Int64", "System.UInt64", "System.Int16",
           "System.UInt16", "System.IntPtr", "System.UIntPtr", "System.DateTime", "System.Guid", "System.TimeSpan"}
# C# 10 implicit usings of SDK-style projects; harmless for older code, which must import these anyway
IMPLICIT_USINGS = ["System", "System.IO", "System.Collections.Generic", "System.Linq", "System.Net.Http",
                   "System.Threading", "System.Threading.Tasks"]


def parser():
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_c_sharp
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise TreeSitterMissing("OpenSAST's C# engine needs tree-sitter and tree-sitter-c-sharp, which install with "
                                    "OpenSAST; reinstall it: pip install --force-reinstall opensast") from exc
        _PARSER = Parser(Language(tree_sitter_c_sharp.language()))
    return _PARSER


_GENERIC = re.compile(r"<.*>", re.S)


def type_name(n) -> Optional[str]:
    """``List<string>`` -> ``List``; ``string[]`` -> ``System.String[]``; ``string?`` -> ``System.String``."""
    if n is None:
        return None
    t = n.type
    if t == "implicit_type":
        return "var"
    if t == "array_type":
        inner = type_name(n.child_by_field_name("type"))
        return (inner or "System.Object") + "[]"
    if t == "nullable_type":
        return type_name(n.named_children[0]) if n.named_children else None
    if t == "predefined_type":
        return PREDEFINED.get(text(n), text(n))
    if t == "alias_qualified_name":
        return type_name(n.child_by_field_name("name"))
    if t in ("tuple_type", "function_pointer_type", "pointer_type", "ref_type", "scoped_type"):
        return "System.Object"
    s = _GENERIC.sub("", text(n))
    s = re.sub(r"\s+", "", s).replace("global::", "").rstrip("?")
    return PREDEFINED.get(s, s) or None


_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0", "a": "\a", "v": "\v", "\\": "\\",
        "'": "'", '"': '"', "e": "\x1b"}


def unescape(body: str) -> str:
    def rep(m):
        e = m.group(1)
        if e[0] in "uU":
            return chr(int(e[1:], 16))
        if e[0] == "x":
            return chr(int(e[1:], 16))
        return _ESC.get(e, e)
    return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{1,4}|.)", rep, body)


def literal(n):
    t, s = n.type, text(n)
    if t == "string_literal":
        body = s[1:-1] if not s.endswith("u8") else s[1:-3]
        return unescape(body)
    if t == "verbatim_string_literal":
        return s[2:-1].replace('""', '"')
    if t == "raw_string_literal":
        return "".join(text(c) for c in n.named_children if c.type == "raw_string_content")
    if t == "character_literal":
        return unescape(s[1:-1])
    if t == "integer_literal":
        v = s.replace("_", "").rstrip("uUlL")
        try:
            if v[:2].lower() == "0x":
                return int(v, 16)
            if v[:2].lower() == "0b":
                return int(v, 2)
            return int(v)
        except ValueError:
            return None
    if t == "real_literal":
        try:
            return float(s.replace("_", "").rstrip("fFdDmM"))
        except ValueError:
            return None
    if t == "boolean_literal":
        return s == "true"
    return None


_LITERALS = {"string_literal", "verbatim_string_literal", "raw_string_literal", "character_literal", "integer_literal",
             "real_literal", "boolean_literal", "null_literal"}
_CMP_OPS = {"==", "!=", "<", "<=", ">", ">="}
_SKIP = {"local_function_statement", "comment", "empty_statement", "class_declaration", "struct_declaration",
         "interface_declaration", "enum_declaration", "record_declaration", "preprocessor_call", "ERROR"}


def dotted_name(n) -> Optional[str]:
    if n is None:
        return None
    t = n.type
    if t in ("identifier", "this", "base"):
        return text(n)
    if t == "predefined_type":
        return PREDEFINED.get(text(n), text(n))
    if t == "generic_name":
        ident = next((c for c in n.named_children if c.type == "identifier"), None)
        return text(ident) if ident is not None else None
    if t == "member_access_expression":
        obj = dotted_name(n.child_by_field_name("expression"))
        name = dotted_name(n.child_by_field_name("name"))
        return f"{obj}.{name}" if obj and name else None
    if t == "qualified_name":
        return re.sub(r"\s+", "", _GENERIC.sub("", text(n))).replace("global::", "")
    if t == "alias_qualified_name":
        return dotted_name(n.child_by_field_name("name"))
    return None


def _value_of(declarator):
    """The initializer of ``x = value`` in a variable_declarator (it has no field name)."""
    name = declarator.child_by_field_name("name")
    for c in declarator.named_children:
        if c.id != (name.id if name is not None else None) and c.type not in ("bracketed_argument_list",
                                                                             "tuple_pattern"):
            return c
    return None


def _arguments(arglist) -> list:
    """Expressions of an argument_list, without ``ref``/``out``/names."""
    out = []
    for a in (arglist.named_children if arglist is not None else []):
        if a.type == "argument":
            kids = [c for c in a.named_children if c.type != "identifier" or a.child_by_field_name("name") is None
                    or c.id != a.child_by_field_name("name").id]
            out.append(kids[-1] if kids else None)
        else:
            out.append(a)
    return out


MAP_METHODS = {"MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapMethods", "Map", "MapFallback"}


class CSharpLowerer(JavaLowerer):
    """C# locals are block-scoped and sibling blocks may reuse a name with another type
    (``using (StreamReader reader ...) {}`` then ``MySqlDataReader reader``), so a name declared
    again gets its own variable (``reader@2``) for the rest of its block."""

    def __init__(self, name: str):
        super().__init__(name)
        self.scopes: List[Dict[str, str]] = [{}]
        self._declared: Dict[str, int] = {}
        self.ret_stack: List[Tuple[object, str]] = []        # (block after an inlined lambda, its result)
        self._nlambda = 0

    def local(self, name: str) -> str:
        for sc in reversed(self.scopes):
            if name in sc:
                return sc[name]
        return name

    def bind_local(self, name: str, ty: str) -> str:
        n = self._declared.get(name, 0) + 1
        self._declared[name] = n
        actual = name if n == 1 else f"{name}@{n}"
        self.scopes[-1][name] = actual
        self.fn.decl_types[actual] = ty
        return actual

    def scoped(self, fn, *a):
        self.scopes.append({})
        try:
            return fn(*a)
        finally:
            self.scopes.pop()

    def block_of(self, n) -> list:
        if n is None:
            return []
        if n.type == "block":
            return unpreproc(n.named_children)
        if n.type == "arrow_expression_clause":
            return [n]
        return unpreproc([n])

    # -- statements --------------------------------------------------------------------------

    def stmt(self, s):
        t = s.type
        if t in _SKIP or not s.is_named:
            return
        if t == "block":
            self.scoped(self.suite, self.block_of(s))
        elif t == "arrow_expression_clause":               # => expr as a method body
            value = s.named_children[0] if s.named_children else None
            v = self.expr(value)
            self.emit(Return(v), jnode(s))
            self.edge(self.cur, self.fn.exit)
            self.dead()
        elif t in ("local_declaration_statement", "variable_declaration"):
            decl = s if t == "variable_declaration" else next(
                (c for c in s.named_children if c.type == "variable_declaration"), None)
            self.declare(decl)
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
            br = self.emit(Branch(self.expr(cond)), jnode(cond if cond is not None else s))
            br.on_true, br.on_false = body, after
            self.edge(self.cur, body)
            if not (cond is not None and text(cond) == "true"):
                self.edge(self.cur, after)
            else:
                br.on_false = None
            self.cur = after
        elif t == "for_statement":
            self.scoped(self.cs_for, s)
        elif t == "foreach_statement":
            self.scoped(self.cs_foreach, s)
        elif t == "switch_statement":
            self.cs_switch(s)
        elif t == "try_statement":
            self.cs_try(s)
        elif t == "using_statement":
            self.scoped(self.cs_using, s)
        else:
            self.stmt_rest(s)

    def cs_for(self, s):
        if True:
            init = s.child_by_field_name("initializer")
            if init is not None:
                self.stmt(init) if init.type == "variable_declaration" else self.expr(init)
            for c in s.children_by_field_name("initializer")[1:]:
                self.expr(c)
            self.loop(s.child_by_field_name("condition"), s.child_by_field_name("body"), s,
                      updates=s.children_by_field_name("update"))

    def cs_foreach(self, s):
        if True:
            left = s.child_by_field_name("left")
            names = [text(left)] if left is not None and left.type == "identifier" else \
                [text(x) for x in (left.named_children if left is not None else []) if x.type == "identifier"]
            ty = type_name(s.child_by_field_name("type")) or "var"
            it = self.expr(s.child_by_field_name("right"))
            names = [self.bind_local(nm, ty) for nm in names]
            header, body, after = self.block("loop header"), self.block("loop body"), self.block()
            self.edge(self.cur, header)
            self.edge(header, body)
            self.edge(header, after)
            self.loop_stack.append((header, after))
            self.cur = body
            elem = self.temp()
            self.emit(LoadSub(elem, it, Var("@each")), jnode(s))
            for nm in names:
                self.emit(Assign(nm, Var(elem), label=nm), jnode(s))
            self.suite(self.block_of(s.child_by_field_name("body")))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = after

    def cs_using(self, s):
        if True:
            for c in s.named_children:
                if c.type == "variable_declaration":
                    self.declare(c)
                elif c.id != (s.child_by_field_name("body").id if s.child_by_field_name("body") is not None else -1):
                    self.expr(c)
            self.suite(self.block_of(s.child_by_field_name("body")))

    def stmt_rest(self, s):
        t = s.type
        if t in ("lock_statement", "checked_statement", "unsafe_statement", "fixed_statement"):
            for c in s.named_children:
                if c.type == "block":
                    self.suite(self.block_of(c))
                elif c.type == "variable_declaration":
                    self.declare(c)
                else:
                    self.expr(c)
        elif t == "labeled_statement":
            for c in s.named_children:
                if c.type != "identifier":
                    self.stmt(c)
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
                if cont is not None:
                    self.edge(self.cur, cont)
                    break
            self.dead()
        elif t == "goto_statement":
            self.dead()
        elif t == "yield_statement":
            for c in s.named_children:
                self.expr(c)
        elif t == "global_statement":
            for c in s.named_children:
                self.stmt(c)
        else:
            for c in s.named_children:
                if c.type.endswith("expression"):
                    self.expr(c)

    def declare(self, decl):
        if decl is None:
            return
        ty = type_name(decl.child_by_field_name("type")) or "var"
        for d in decl.named_children:
            if d.type != "variable_declarator":
                continue
            name = text(d.child_by_field_name("name"))
            if not name:
                continue
            value = _value_of(d)
            v = self.expr(value) if value is not None else None
            actual = self.bind_local(name, ty)
            if v is not None:
                self.emit(Assign(actual, v, label=name), jnode(d))

    def cs_switch(self, s):
        """``switch`` sections: each label is a test, an empty section falls through to the
        next (C# forbids fall-through out of a non-empty one, so those end in ``break``)."""
        subject = self.expr(s.child_by_field_name("value"))
        body = s.child_by_field_name("body")
        sections = [c for c in (body.named_children if body is not None else []) if c.type == "switch_section"]
        after = self.block()
        self.loop_stack.append((None, after))
        bodies = [self.block("case") for _ in sections]
        default = None
        for i, sec in enumerate(sections):
            labels = [c for c in sec.named_children if c.type.endswith("pattern") or c.type == "when_clause"
                      or c.type in ("case_switch_label", "case_pattern_switch_label")]
            if text(sec).lstrip().startswith("default") or not labels:
                default = bodies[i]
            tests = []
            for lab in labels:
                if lab.type == "constant_pattern" and lab.named_children:
                    t = self.temp()
                    self.emit(Compare(t, ("==",), (subject, self.expr(lab.named_children[0]))), jnode(lab))
                    tests.append(Var(t))
                elif lab.type != "when_clause":
                    t = self.temp()                      # a type or relational pattern: may match
                    self.emit(Build(t, "pattern", ()), jnode(lab))
                    tests.append(Var(t))
            if tests:
                cond = tests[0] if len(tests) == 1 else self.build("or", tests, jnode(sec))
                nxt = self.block("next case")
                br = self.emit(Branch(cond), jnode(sec))
                br.on_true, br.on_false = bodies[i], nxt
                self.edge(self.cur, bodies[i])
                self.edge(self.cur, nxt)
                self.cur = nxt
        self.edge(self.cur, default or after)
        for i, sec in enumerate(sections):
            self.cur = bodies[i]
            stmts = [c for c in sec.named_children if not (c.type.endswith("pattern") or c.type == "when_clause"
                                                           or c.type.endswith("switch_label"))]
            self.suite(stmts)
            self.edge(self.cur, bodies[i + 1] if i + 1 < len(sections) else after)
        self.loop_stack.pop()
        self.cur = after

    def cs_try(self, s):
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
            decl = next((x for x in c.named_children if x.type == "catch_declaration"), None)
            self.scopes.append({})
            if decl is not None and decl.child_by_field_name("name") is not None:
                self.bind_local(text(decl.child_by_field_name("name")),
                                type_name(decl.child_by_field_name("type")) or "System.Exception")
            self.suite(self.block_of(c.child_by_field_name("body")))
            self.scopes.pop()
            self.edge(self.cur, after)
        if not catches:
            self.edge(dispatch, after)
        self.cur = after
        if fin is not None:
            for b in fin.named_children:
                self.suite(self.block_of(b))

    # -- expressions -------------------------------------------------------------------------

    def _jexpr(self, e) -> Operand:
        t = e.type
        if t in _LITERALS:
            return Const(literal(e))
        if t == "identifier":
            return Var(self.local(text(e)))
        if t in ("this", "base"):
            return Var(text(e))
        if t == "generic_name":
            return Var(dotted_name(e) or text(e))
        if t in ("qualified_name", "alias_qualified_name", "predefined_type"):
            return Var(dotted_name(e) or text(e))
        if t in ("parenthesized_expression", "await_expression", "checked_expression", "ref_expression",
                 "postfix_unary_expression") and t != "postfix_unary_expression":
            return self.expr(e.named_children[0]) if e.named_children else Const(None)
        if t == "postfix_unary_expression":
            target = e.named_children[0] if e.named_children else None
            v = self.expr(target)
            op = text(e)[-2:]
            if op in ("++", "--") and target is not None and target.type == "identifier":
                tmp = self.temp()
                self.emit(BinOp(tmp, op[0], v, Const(1)), jnode(e))
                self.emit(Assign(self.local(text(target)), Var(tmp), label=text(target), quiet=True), jnode(e))
            return v                                       # x! (null-forgiving) is x
        if t == "prefix_unary_expression":
            target = e.named_children[0] if e.named_children else None
            op = text(e)[: len(text(e)) - len(text(target))].strip() if target is not None else ""
            v = self.expr(target)
            if op in ("++", "--") and target is not None and target.type == "identifier":
                tmp = self.temp()
                self.emit(BinOp(tmp, op[0], v, Const(1)), jnode(e))
                self.emit(Assign(self.local(text(target)), Var(tmp), label=text(target), quiet=True), jnode(e))
                return Var(tmp)
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not" if op == "!" else op, v), jnode(e))
            return Var(tmp)
        if t == "member_access_expression":
            obj = self.expr(e.child_by_field_name("expression"))
            path = dotted_name(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, dotted_name(e.child_by_field_name("name")) or "", path=path, env_path=path),
                      jnode(e))
            return Var(tmp)
        if t == "conditional_access_expression":         # a?.b, a?[i]
            obj = self.expr(e.child_by_field_name("condition"))
            binding = next((c for c in e.named_children if c.type in ("member_binding_expression",
                                                                     "element_binding_expression")), None)
            tmp = self.temp()
            if binding is not None and binding.type == "member_binding_expression":
                self.emit(LoadAttr(tmp, obj, text(binding.child_by_field_name("name"))), jnode(e))
            else:
                self.emit(LoadSub(tmp, obj, Const(None)), jnode(e))
            return Var(tmp)
        if t == "element_access_expression":
            obj = self.expr(e.child_by_field_name("expression"))
            args = _arguments(e.child_by_field_name("subscript"))
            idx = self.expr(args[0]) if args else Const(None)
            for a in args[1:]:
                self.expr(a)
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), jnode(e))
            return Var(tmp)
        if t == "invocation_expression":
            return self.call(e)
        if t in ("object_creation_expression", "implicit_object_creation_expression"):
            ty = type_name(e.child_by_field_name("type")) if t == "object_creation_expression" else None
            ops = tuple(self.expr(a) for a in _arguments(e.child_by_field_name("arguments") or
                                                         next((c for c in e.named_children
                                                               if c.type == "argument_list"), None)))
            tmp = self.temp()
            self.emit(Call(tmp, ty or "?", ops, method="<init>", new=True), jnode(e))
            if ty:
                self.fn.temp_types[tmp] = ty
            init = e.child_by_field_name("initializer") or next(
                (c for c in e.named_children if c.type == "initializer_expression"), None)
            if init is not None:
                self.initializer(tmp, init)
            return Var(tmp)
        if t in ("array_creation_expression", "implicit_array_creation_expression", "initializer_expression",
                 "stackalloc_expression", "collection_expression", "tuple_expression"):
            init = next((c for c in e.named_children if c.type == "initializer_expression"), None) \
                if t != "initializer_expression" else e
            items = [c for c in (init.named_children if init is not None else
                                 (e.named_children if t in ("collection_expression", "tuple_expression") else []))]
            parts = []
            for it in items:
                if it.type == "argument":
                    it = it.named_children[-1] if it.named_children else None
                parts.append(self.expr(it))
            tmp = self.temp()
            self.emit(Build(tmp, "tuple" if t == "tuple_expression" else "list", tuple(parts)), jnode(e))
            ty = type_name(e.child_by_field_name("type")) if t == "array_creation_expression" else None
            if ty:
                self.fn.temp_types[tmp] = ty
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
            elif op == "??":
                self.emit(Build(tmp, "or", (left, right)), jnode(e))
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
        if t in ("cast_expression", "as_expression"):
            v = self.expr(e.child_by_field_name("value") if t == "cast_expression" else e.child_by_field_name("left"))
            ty = type_name(e.child_by_field_name("type") if t == "cast_expression" else e.child_by_field_name("right"))
            tmp = self.temp()
            self.emit(Build(tmp, "cast", (v,)), jnode(e))
            if ty:
                self.fn.temp_types[tmp] = ty
            return Var(tmp)
        if t in ("is_expression", "is_pattern_expression"):
            subject = self.expr(e.child_by_field_name("expression") or e.child_by_field_name("left"))
            pat = e.child_by_field_name("pattern")
            if pat is not None and pat.type in ("declaration_pattern", "recursive_pattern"):
                nm = pat.child_by_field_name("name")
                if nm is not None:                         # x is string s: s = (string) x
                    actual = self.bind_local(text(nm), type_name(pat.child_by_field_name("type")) or "var")
                    self.emit(Assign(actual, subject, label=text(nm)), jnode(e))
            tmp = self.temp()
            if pat is not None and pat.type == "constant_pattern" and pat.named_children:
                self.emit(Compare(tmp, ("==",), (subject, self.expr(pat.named_children[0]))), jnode(e))
            else:
                self.emit(Build(tmp, "pattern", ()), jnode(e))
            return Var(tmp)
        if t == "assignment_expression":
            return self.assign(e)
        if t == "interpolated_string_expression":
            parts = []
            for c in e.named_children:
                if c.type in ("string_content", "interpolated_verbatim_string_text", "interpolated_string_text"):
                    parts.append(Const(text(c) if "@" in text(e)[:3] else unescape(text(c))))
                elif c.type == "escape_sequence":
                    parts.append(Const(unescape(text(c))))
                elif c.type == "interpolation":
                    inner = next((x for x in c.named_children if x.type not in ("interpolation_brace",
                                                                                "interpolation_alignment_clause",
                                                                                "interpolation_format_clause")),
                                 None)
                    parts.append(self.expr(inner))
            tmp = self.temp()
            self.emit(Build(tmp, "fstring", tuple(parts)), jnode(e))
            return Var(tmp)
        if t == "switch_expression":
            return self.cs_switch_expr(e)
        if t == "declaration_expression":                  # out var x
            nm = e.child_by_field_name("name")
            if nm is not None:
                return Var(self.bind_local(text(nm), type_name(e.child_by_field_name("type")) or "var"))
            return Const(None)
        if t == "throw_expression":
            self.emit(Raise(self.expr(e.named_children[0]) if e.named_children else None), jnode(e))
            return Const(None)
        if t in ("lambda_expression", "anonymous_method_expression"):
            return self.cs_lambda(e)
        if t in ("typeof_expression", "default_expression",
                 "sizeof_expression", "anonymous_object_creation_expression", "query_expression",
                 "with_expression", "range_expression"):
            if t in ("query_expression", "with_expression", "anonymous_object_creation_expression"):
                parts = [self.expr(c) for c in e.named_children if c.type.endswith("expression")
                         or c.type == "identifier"]
                tmp = self.temp()
                self.emit(Build(tmp, "list", tuple(parts)), jnode(e))
                if t == "anonymous_object_creation_expression":
                    self.fn.temp_types[tmp] = "<anonymous>"          # new { name }: bound parameters
                return Var(tmp)
            return Const(None)
        for c in e.named_children:
            self.expr(c)
        return Const(None)

    def cs_lambda(self, e, cb: Optional[Tuple[str, int]] = None) -> Operand:
        """Lower a lambda or anonymous method here, as code that may run (``list.ForEach(x =>
        ...)``, ``Task.Run(() => ...)``), with its parameters as fresh locals and ``return``
        leaving the lambda. The lambda of an ASP.NET Core minimal API route (``app.MapGet("/u",
        (string id) => ...)``) is the request handler: its parameters are recorded in
        ``fn.lambda_params`` so the engine can treat the request-bound ones as sources. ``cb``:
        (the call's result, the argument position) of a lambda passed to a call and lowered after
        it; each parameter is bound to ``@cbarg(dst, i, k)``, what the callee calls it with."""
        route = self._route_of(e)
        self._nlambda += 1
        result = f"lambda@{self._nlambda}"
        after = self.block("after lambda")
        body = self.block("lambda")
        self.edge(self.cur, body)
        self.edge(self.cur, after)                           # it may not run at all
        self.cur = body
        saved_loops, self.loop_stack = self.loop_stack, []
        self.scopes.append({})
        self.ret_stack.append((after, result))
        try:
            ps = e.child_by_field_name("parameters")
            plist = ps.named_children if ps is not None and ps.type == "parameter_list" else \
                ([ps] if ps is not None else [])
            for i, p in enumerate(plist):
                if p.type == "parameter":
                    nm = p.child_by_field_name("name")
                    ty = type_name(p.child_by_field_name("type")) or "var"
                elif p.type in ("identifier", "implicit_parameter"):
                    nm, ty = p, "var"
                else:
                    continue
                if nm is None:
                    continue
                actual = self.bind_local(text(nm), ty)
                if cb is not None:
                    tmp = self.temp()
                    self.emit(Call(tmp, "@cbarg", (Var(cb[0]), Const(i), Const(cb[1])), method="@cbarg"), jnode(p))
                    self.emit(Assign(actual, Var(tmp), label=text(nm), quiet=True), jnode(p))
                if route is not None:
                    self.fn.lambda_params = getattr(self.fn, "lambda_params", []) + [(actual, p, ty, route)]
            b = e.child_by_field_name("body")
            if b is not None and b.type == "block":
                self.scoped(self.suite, b.named_children)
            elif b is not None:                              # x => expr
                self.emit(Assign(result, self.expr(b), label="lambda result", quiet=True), jnode(b))
            self.edge(self.cur, after)
        finally:
            self.ret_stack.pop()
            self.scopes.pop()
            self.loop_stack = saved_loops
        self.cur = after
        return Var(result)

    def _route_of(self, e) -> Optional[str]:
        """``app.MapPost("/x", lambda)``: the Map* method name when the lambda is its handler."""
        arg = e.parent
        if arg is None or arg.type != "argument":
            return None
        call = arg.parent.parent if arg.parent is not None else None
        if call is None or call.type != "invocation_expression":
            return None
        fn = call.child_by_field_name("function")
        name = fn.child_by_field_name("name") if fn is not None and fn.type == "member_access_expression" else None
        method = text(name) if name is not None else ""
        return method if method in MAP_METHODS else None

    def cs_switch_expr(self, e) -> Operand:
        subject = self.expr(e.named_children[0]) if e.named_children else Const(None)
        arms = [c for c in e.named_children if c.type == "switch_expression_arm"]
        after = self.block()
        self._nswitch += 1
        result = f"switch@{self._nswitch}"
        default_seen = False
        for arm in arms:
            kids = arm.named_children
            if not kids:
                continue
            pat, value = kids[0], kids[-1]
            body = self.block("arm")
            if pat.type == "discard" or (pat.type == "constant_pattern" and False):
                self.edge(self.cur, body)
                default_seen = True
                self.cur = body
                self.emit(Assign(result, self.expr(value), label="switch value", quiet=True), jnode(arm))
                self.edge(self.cur, after)
                break
            t = self.temp()
            if pat.type == "constant_pattern" and pat.named_children:
                self.emit(Compare(t, ("==",), (subject, self.expr(pat.named_children[0]))), jnode(pat))
            else:
                self.emit(Build(t, "pattern", ()), jnode(pat))
            nxt = self.block("next arm")
            br = self.emit(Branch(Var(t)), jnode(arm))
            br.on_true, br.on_false = body, nxt
            self.edge(self.cur, body)
            self.edge(self.cur, nxt)
            self.cur = body
            self.emit(Assign(result, self.expr(value), label="switch value", quiet=True), jnode(arm))
            self.edge(self.cur, after)
            self.cur = nxt
        if not default_seen:
            self.edge(self.cur, after)
        self.cur = after
        return Var(result)

    def initializer(self, obj_tmp: str, init):
        """``new T { P = v, ... }`` and collection initializers ``new List<string> { a, b }``."""
        for c in init.named_children:
            if c.type == "assignment_expression":
                left, right = c.child_by_field_name("left"), c.child_by_field_name("right")
                v = self.expr(right)
                if left is not None and left.type == "identifier":
                    self.emit(StoreAttr(Var(obj_tmp), text(left), v, label=text(left)), jnode(c))
                elif left is not None and left.type in ("implicit_element_access", "element_binding_expression"):
                    args = _arguments(next((x for x in left.named_children if x.type == "bracketed_argument_list"),
                                           None))
                    idx = self.expr(args[0]) if args else Const(None)
                    self.emit(StoreSub(Var(obj_tmp), idx, v), jnode(c))
            else:
                items = c.named_children if c.type == "initializer_expression" else [c]
                ops = tuple(self.expr(x) for x in items)
                self.emit(Call(self.temp(), "Add", ops, receiver=Var(obj_tmp), method="Add"), jnode(c))

    def call(self, e) -> Operand:
        f = e.child_by_field_name("function")
        ops_nodes = _arguments(e.child_by_field_name("arguments"))
        receiver, name, base = None, None, None
        if f is not None and f.type == "member_access_expression":
            obj = f.child_by_field_name("expression")
            receiver = self.expr(obj)
            name = dotted_name(f.child_by_field_name("name"))
            base = dotted_name(obj)
        elif f is not None and f.type == "conditional_access_expression":
            receiver = self.expr(f.child_by_field_name("condition"))
            binding = next((c for c in f.named_children if c.type == "member_binding_expression"), None)
            name = text(binding.child_by_field_name("name")) if binding is not None else None
        elif f is not None and f.type in ("identifier", "generic_name"):
            name = dotted_name(f)
        else:
            receiver = self.expr(f)
            name = "Invoke"
        if name == "nameof":
            return Const(text(ops_nodes[0]).rsplit(".", 1)[-1] if ops_nodes and ops_nodes[0] is not None else "")
        # a lambda argument (not a minimal API handler) runs after the call, bound to what the callee passes it
        later = {k for k, a in enumerate(ops_nodes) if a is not None and
                 a.type in ("lambda_expression", "anonymous_method_expression") and self._route_of(a) is None}
        ops = tuple(Const(None) if k in later else self.expr(a) for k, a in enumerate(ops_nodes))
        tmp = self.temp()
        self.emit(Call(tmp, f"{base}.{name}" if base else (name or "?"), ops, receiver=receiver, method=name),
                  jnode(e))
        for k in sorted(later):
            self.cs_lambda(ops_nodes[k], (tmp, k))
        # out arguments receive the call's value: int.TryParse(s, out var n), dict.TryGetValue(k, out v)
        argl = e.child_by_field_name("arguments")
        args = [a for a in (argl.named_children if argl is not None else [])]
        for a, op in zip(args, ops):
            if a.type == "argument" and isinstance(op, Var) and \
                    any(not c.is_named and text(c) in ("out", "ref") for c in a.children):
                self.emit(Assign(op.name, Var(tmp), label=op.name.split("@")[0], quiet=True), jnode(a))
        return Var(tmp)

    def assign(self, e) -> Operand:
        left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
        op = text(e.child_by_field_name("operator"))
        v = self.expr(right)
        if op not in ("=", ""):
            cur = self.expr(left)
            tmp = self.temp()
            if op == "??=":
                self.emit(Build(tmp, "or", (cur, v)), jnode(e))
            else:
                self.emit(BinOp(tmp, op[:-1], cur, v), jnode(e))
            v = Var(tmp)
        at = jnode(e)
        if left is None:
            return v
        if left.type == "identifier":
            self.emit(Assign(self.local(text(left)), v, label=text(left)), at)
        elif left.type == "member_access_expression":
            obj = self.expr(left.child_by_field_name("expression"))
            nm = dotted_name(left.child_by_field_name("name")) or ""
            self.emit(StoreAttr(obj, nm, v, path=dotted_name(left), label=dotted_name(left) or ""), at)
        elif left.type == "element_access_expression":
            arr_node = left.child_by_field_name("expression")
            arr = self.expr(arr_node)
            args = _arguments(left.child_by_field_name("subscript"))
            idx = self.expr(args[0]) if args else Const(None)
            self.emit(StoreSub(arr, idx, v, path=dotted_name(arr_node), label=dotted_name(arr_node) or ""), at)
        elif left.type == "tuple_expression":
            for a in left.named_children:
                x = a.named_children[-1] if a.type == "argument" and a.named_children else a
                if x.type == "identifier":
                    self.emit(Assign(self.local(text(x)), v, label=text(x)), at)
        return v


# -- compilation units -------------------------------------------------------------------------

_CLASS_KINDS = {"class_declaration": "class", "struct_declaration": "struct", "interface_declaration": "interface",
                "record_declaration": "record", "record_struct_declaration": "record", "enum_declaration": "enum"}


def _modifiers(n) -> str:
    return " ".join(text(c) for c in n.named_children if c.type == "modifier")


_PREPROC = {"preproc_if", "preproc_elif", "preproc_else", "preproc_region", "preproc_ifdef"}


def unpreproc(nodes) -> list:
    """Children with ``#if``/``#elif``/``#else``/``#region`` blocks opened: the code in every
    branch counts (``#if (!OMITBAD) ... #endif`` around methods, as in NIST's Juliet suite)."""
    out = []
    for n in nodes:
        if n.type in _PREPROC:
            cond = n.child_by_field_name("condition")
            out += unpreproc([c for c in n.named_children if cond is None or c.id != cond.id])
        elif n.type not in ("preproc_endif", "preproc_endregion", "preproc_define", "preproc_undef",
                            "preproc_pragma", "preproc_nullable", "preproc_warning", "preproc_error",
                            "preproc_line"):
            out.append(n)
    return out


def parse_unit(path: str, source: str) -> JavaUnit:
    tree = parser().parse(source.encode("utf-8"))
    root = tree.root_node
    aliases, wildcards = {}, list(IMPLICIT_USINGS)
    classes: List[JavaClass] = []
    top_stmts = []

    def using(c):
        name_field = c.child_by_field_name("name")
        target = next((x for x in c.named_children if x.type in ("qualified_name", "identifier", "generic_name",
                                                                 "alias_qualified_name")
                       and (name_field is None or x.id != name_field.id)), None)
        tgt = dotted_name(target) if target is not None else None
        if not tgt:
            return
        if any(not x.is_named and text(x) == "static" for x in c.children):
            wildcards.append(tgt)                          # using static System.Math: Math's members
            return
        if name_field is not None:
            aliases[text(name_field)] = tgt
        elif tgt not in wildcards:
            wildcards.append(tgt)

    def walk(nodes, ns):
        file_ns = ns
        for c in unpreproc(nodes):
            t = c.type
            if t == "using_directive":
                using(c)
            elif t == "namespace_declaration":
                name = dotted_name(c.child_by_field_name("name")) or ""
                full = f"{file_ns}.{name}" if file_ns else name
                body = c.child_by_field_name("body")
                walk(body.named_children if body is not None else [], full)
            elif t == "file_scoped_namespace_declaration":
                name = dotted_name(c.child_by_field_name("name")) or ""
                file_ns = f"{ns}.{name}" if ns else name
                walk([x for x in c.named_children if x.type not in ("qualified_name", "identifier")], file_ns)
            elif t in _CLASS_KINDS:
                _collect(c, file_ns, None, classes)
            elif t == "global_statement":
                top_stmts.append(c)

    walk(root.named_children, "")
    if top_stmts:                                          # C# 9 top-level statements
        prog = JavaClass("Program", "Program", "class", None, [])
        m = JavaMethod("Main", prog, [("args", "System.String[]")], None, True, None, lowerer=_lower_top_level)
        m.top_level = top_stmts
        prog.methods.append(m)
        classes.append(prog)
    unit = JavaUnit(path, "", {}, wildcards, classes, source_lines(source), _count_errors(root), aliases=aliases)
    return unit


def _collect(n, ns: str, outer: Optional[JavaClass], out: List[JavaClass]):
    kind = _CLASS_KINDS[n.type]
    name = text(n.child_by_field_name("name"))
    fqn = f"{outer.fqn}.{name}" if outer else (f"{ns}.{name}" if ns else name)
    bases = []
    bl = next((c for c in n.named_children if c.type == "base_list"), None)
    for b in (bl.named_children if bl is not None else []):
        if b.type == "primary_constructor_base_type":
            b = b.named_children[0] if b.named_children else b
        tn = type_name(b)
        if tn:
            bases.append(tn)
    cls = JavaClass(name, fqn, kind, None, bases, outer=outer, namespace=ns)
    out.append(cls)
    body = n.child_by_field_name("body")
    for m in unpreproc(body.named_children if body is not None else []):
        t = m.type
        if t in ("field_declaration", "event_field_declaration"):
            mods = _modifiers(m)
            decl = next((x for x in m.named_children if x.type == "variable_declaration"), None)
            if decl is None:
                continue
            ty = type_name(decl.child_by_field_name("type")) or "System.Object"
            for d in decl.named_children:
                if d.type != "variable_declarator":
                    continue
                fname = text(d.child_by_field_name("name"))
                cls.fields[fname] = ty
                if "static" in mods.split():
                    cls.statics.add(fname)
                v = _value_of(d)
                if v is not None and v.type in _LITERALS and ("const" in mods or ("static" in mods and
                                                                                  "readonly" in mods)):
                    cls.constants[fname] = literal(v)
        elif t == "property_declaration":
            cls.fields[text(m.child_by_field_name("name"))] = type_name(m.child_by_field_name("type")) or \
                "System.Object"
            if "static" in _modifiers(m).split():
                cls.statics.add(text(m.child_by_field_name("name")))
            value = m.child_by_field_name("value")       # string Q => expr;  a getter: get_Q()
            getter = None
            acc = m.child_by_field_name("accessors")
            for a in (acc.named_children if acc is not None else []):
                if text(a).lstrip().startswith("get") and (a.child_by_field_name("body") is not None or
                                                           any(x.type in ("block", "arrow_expression_clause")
                                                               for x in a.named_children)):
                    getter = a
            if value is not None or getter is not None:
                pm = JavaMethod("get_" + text(m.child_by_field_name("name")), cls, [],
                                type_name(m.child_by_field_name("type")), "static" in _modifiers(m),
                                value if value is not None else getter, lowerer=lower_csharp)
                cls.methods.append(pm)
        elif t in ("method_declaration", "constructor_declaration", "operator_declaration",
                   "conversion_operator_declaration"):
            mods = _modifiers(m)
            params = []
            ps = m.child_by_field_name("parameters")
            for p in (ps.named_children if ps is not None else []):
                if p.type == "parameter":
                    pty = type_name(p.child_by_field_name("type")) or "System.Object"
                    if any(not x.is_named and text(x) == "params" for x in p.children) or \
                            any(x.type == "modifier" and text(x) == "params" for x in p.named_children):
                        pty = pty if pty.endswith("[]") else pty + "[]"
                    params.append((text(p.child_by_field_name("name")), pty))
            is_ctor = t == "constructor_declaration"
            rtype = None if is_ctor else type_name(m.child_by_field_name("returns") or m.child_by_field_name("type"))
            mname = "<init>" if is_ctor else text(m.child_by_field_name("name"))
            cls.methods.append(JavaMethod(mname, cls, params, None if rtype in (None, "void") else rtype,
                                          "static" in mods, m, lowerer=lower_csharp))
        elif t in _CLASS_KINDS:
            _collect(m, ns, cls, out)


def _body(m: JavaMethod):
    n = m.node
    if n is None:
        return None
    if n.type == "arrow_expression_clause":
        return n
    if n.type == "accessor_declaration":
        return n.child_by_field_name("body") or next((x for x in n.named_children if x.type in
                                                       ("block", "arrow_expression_clause")), None)
    return n.child_by_field_name("body")


def has_body(m: JavaMethod) -> bool:
    return getattr(m, "top_level", None) is not None or _body(m) is not None


def lower_csharp(m: JavaMethod) -> FunctionIL:
    lo = CSharpLowerer(f"{m.cls.name}.{m.name}")
    for pname, ptype in m.params:
        lo.fn.decl_types[pname] = ptype
    if m.node is not None and m.node.type == "constructor_declaration":
        init = next((c for c in m.node.named_children if c.type == "constructor_initializer"), None)
        if init is not None:                               # : base(x) / : this(x)
            argl = next((c for c in init.named_children if c.type == "argument_list"), None)
            ops = tuple(lo.expr(a) for a in _arguments(argl))
            lo.emit(Call(lo.temp(), "base", ops, method="<init>"), jnode(init))
    body = _body(m)
    if body is not None:
        lo.suite(lo.block_of(body))
    return lo.finish()


def _lower_top_level(m: JavaMethod) -> FunctionIL:
    lo = CSharpLowerer("Program.Main")
    lo.fn.decl_types["args"] = "System.String[]"
    for g in m.top_level:
        lo.suite(list(g.named_children))
    return lo.finish()
