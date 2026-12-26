"""JavaScript and TypeScript frontend: lower a tree-sitter syntax tree to the IL.

Every module becomes three kinds of holder, in the Java frontend's structures
(``JavaUnit``, ``JavaClass``, ``JavaMethod``) so the typed engine's call resolution and
summaries apply:

* ``{main}``: the file's top-level code, analysed as a function of its own. Imports come
  first, as ``x = require("m")`` (``import {a as b} from "m"`` is ``b = require("m").a``).
* the **module** (``mod:routes/search``): its top-level functions (declarations, ``const f =
  () => ...``, ``exports.f = ...``, ``module.exports = {...}`` methods and
  ``export default``), with the names it exports (``JavaClass.exports``).
* each **class**, with its methods (``constructor`` is ``<init>``) and fields.

Closures (arrow functions and function expressions inside code) are not separate
functions: their bodies are lowered in place, as code that may run there, so captured
variables just work. A closure passed to a call runs after the call, with its parameters
bound to what the call hands it: the elements of the receiver for ``forEach``/``map``/...,
the receiver for ``then``, the call's result otherwise (a Node-style ``(err, data)``
callback gets it in ``data``); ``(() => {...})()`` binds the arguments. A ``return`` in a
closure leaves the closure, not the function.

JS specifics: ``===`` is ``==``; ``&&``, ``||`` and ``??`` are ``and``/``or``; template
literals are ``+`` chains; ``{k: v}`` with constant keys is tracked per key
(``fn.dict_sizes``), ``[a, b]`` per index; destructuring (``const {q} = req.query``,
``[a, b] = xs``, defaults, nesting) is a chain of loads. TypeScript annotations give
``decl_types``; ``x as T``, ``x!`` and ``<T>x`` are ``x``.

Recorded beside the IL for the analysis: ``fn.params_js`` (each parameter's variable ->
its name as written, so ``req@2`` is still ``req``) and ``fn.declared`` (every local, so
the analysis knows which names are free: module variables or globals like ``document``).
"""
from __future__ import annotations

import posixpath
import re
from typing import Dict, List, Optional, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Raise,
                 Return, StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, _count_errors, jnode, text
from ..models import source_lines

_PARSERS: Dict[str, object] = {}
JS_EXTS = (".js", ".jsx", ".mjs", ".cjs")
TS_EXTS = (".ts", ".mts", ".cts")
TSX_EXTS = (".tsx",)
FUNCTION_NODES = {"arrow_function", "function_expression", "function", "generator_function",
                  "function_declaration", "generator_function_declaration"}
_CMP = {"==": "==", "===": "==", "!=": "!=", "!==": "!=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
_WRAPPERS = {"as_expression", "satisfies_expression", "non_null_expression", "type_assertion"}
# a callback's parameters get the receiver's elements (arr.forEach(x => ...)) or the receiver (p.then(v => ...))
ELEMENT_CALLBACKS = {"forEach", "map", "filter", "find", "findIndex", "findLast", "some", "every", "flatMap", "sort"}
RECEIVER_CALLBACKS = {"then", "finally"}
ERROR_PARAMS = {"err", "error", "e", "er", "ex", "exc", "_err", "_error", "erro", "error_"}
_SKIP = {"comment", "empty_statement", "debugger_statement", "import_statement", "type_alias_declaration",
         "interface_declaration", "enum_declaration", "abstract_class_declaration", "ambient_declaration",
         "module", "internal_module", "hash_bang_line", "html_comment"}


def dialect(path: str) -> str:
    p = path.lower()
    if p.endswith(TSX_EXTS):
        return "tsx"
    if p.endswith(TS_EXTS) or p.endswith((".vue", ".svelte")):
        return "ts"
    return "js"


def parser(kind: str = "js"):
    if kind not in _PARSERS:
        try:
            from tree_sitter import Language, Parser
            if kind == "js":
                import tree_sitter_javascript as g
                lang = g.language()
            else:
                import tree_sitter_typescript as g
                lang = g.language_tsx() if kind == "tsx" else g.language_typescript()
        except ImportError as exc:
            raise TreeSitterMissing("OpenSAST's JavaScript engine needs tree-sitter, tree-sitter-javascript and "
                                    "tree-sitter-typescript, which install with OpenSAST; reinstall it: "
                                    "pip install --force-reinstall opensast") from exc
        _PARSERS[kind] = Parser(Language(lang))
    return _PARSERS[kind]


# -- literals ----------------------------------------------------------------------------------

_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def unescape(s: str) -> str:
    def rep(m):
        e = m.group(1)
        if e[0] == "x":
            return chr(int(e[1:], 16))
        if e[0] == "u":
            h = e[2:-1] if e[1] == "{" else e[1:]
            try:
                return chr(int(h, 16))
            except ValueError:
                return ""
        if e[0] in "\r\n":
            return ""                                    # a line continuation
        return _ESC.get(e, e)
    return re.sub(r"\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|\r\n|.)", rep, s, flags=re.S)


def string_value(n) -> str:
    out = []
    for c in n.named_children:
        if c.type == "escape_sequence":
            out.append(unescape(text(c)))
        elif c.type in ("string_fragment", "html_character_reference"):
            out.append(text(c))
    if not n.named_children:
        raw = text(n)
        return unescape(raw[1:-1]) if len(raw) >= 2 else ""
    return "".join(out)


def number_value(s: str):
    s = s.replace("_", "").rstrip("n")
    try:
        low = s.lower()
        if low.startswith("0x"):
            return int(s, 16)
        if low.startswith("0b"):
            return int(s, 2)
        if low.startswith("0o"):
            return int(s, 8)
        if re.fullmatch(r"\d+", s):
            return int(s)
        f = float(s)
        return int(f) if f.is_integer() and "e" not in low and "." not in s else f
    except ValueError:
        return None


TOOL_CALL = "<tool call>"                   # fn.params_js: the request of an MCP tool handler


def is_tool_handler(node) -> bool:
    """The callback of an MCP server's ``setRequestHandler(schema, handler)``. Its ``request`` is a tool call that an AI
    client sends, usually to a local process: not an HTTP request."""
    args = getattr(node, "parent", None)
    call = args.parent if args is not None and args.type == "arguments" else None
    fn = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
    return fn is not None and fn.text.endswith(b"setRequestHandler")


def tool_fields(node) -> Optional[Dict[str, str]]:
    """For the callback of ``server.tool("name", {path: z.string(), n: z.number()}, handler)`` or ``registerTool``: what
    each argument can be ("text", "number" or "fixed"). None for any other function, and for a tool without arguments."""
    args = getattr(node, "parent", None)
    call = args.parent if args is not None and args.type == "arguments" else None
    fn = call.child_by_field_name("function") if call is not None and call.type == "call_expression" else None
    if fn is None or not fn.text.endswith((b".tool", b".registerTool")):
        return None
    given = args.named_children
    if len(given) < 3 or given[-1] != node or given[0].type not in ("string", "template_string", "identifier", "member_expression"):
        return None
    schema = [a for a in given[1:-1] if a.type not in ("string", "template_string", "binary_expression")]
    top = node
    while top.parent is not None:
        top = top.parent
    if not schema or b"modelcontextprotocol" not in top.text and b"McpServer" not in top.text:
        return None
    if fn.text.endswith(b".registerTool") and schema[0].type == "object" and b"inputSchema" not in schema[0].text:
        return None
    out: Dict[str, str] = {}
    todo = list(schema)
    while todo:
        n = todo.pop()
        todo += n.named_children
        value = n.child_by_field_name("value") if n.type == "pair" else None
        m = re.match(rb"\s*z\s*\.\s*(?:coerce\s*\.\s*)?(\w+)", value.text) if value is not None else None
        if m:
            kind = "number" if m.group(1) in (b"number", b"int", b"bigint") else \
                "fixed" if m.group(1) in (b"enum", b"nativeEnum", b"boolean", b"literal", b"date", b"uuid") else "text"
            key = text(n.child_by_field_name("key")).strip("'\"")
            out[key] = kind if out.get(key, kind) == kind else "text"
    return out


def type_text(n) -> Optional[str]:
    """``: Request`` -> ``Request``; generics and unions are dropped (a single named type only)."""
    if n is None:
        return None
    if n.type == "type_annotation":
        n = n.named_children[0] if n.named_children else None
        if n is None:
            return None
    if n.type in ("type_identifier", "identifier"):
        return text(n)
    if n.type == "predefined_type":
        return text(n)
    if n.type == "nested_type_identifier":
        return text(n).replace(" ", "")
    if n.type == "generic_type":
        return type_text(n.child_by_field_name("name") or (n.named_children[0] if n.named_children else None))
    if n.type == "union_type":
        parts = [type_text(c) for c in n.named_children]
        if any(c.type == "union_type" and p is None for c, p in zip(n.named_children, parts)):
            return None                                      # string | URL | Request is (string | URL) | Request
        parts = [p for p in parts if p and p not in ("null", "undefined")]
        return parts[0] if len(parts) == 1 else None
    if n.type == "array_type":
        inner = type_text(n.named_children[0]) if n.named_children else None
        return (inner or "any") + "[]"
    return None


def dotted(n) -> Optional[str]:
    if n is None:
        return None
    if n.type in ("identifier", "this", "property_identifier", "private_property_identifier", "shorthand_property_identifier"):
        return text(n)
    if n.type == "member_expression":
        obj = dotted(n.child_by_field_name("object"))
        prop = n.child_by_field_name("property")
        return f"{obj}.{text(prop)}" if obj and prop is not None else None
    if n.type in _WRAPPERS or n.type == "parenthesized_expression":
        inner = n.named_children[0] if n.named_children else None
        return dotted(inner)
    return None


def unwrap(n):
    while n is not None and (n.type in _WRAPPERS or n.type == "parenthesized_expression") and n.named_children:
        n = n.named_children[0]
    return n


def params_of(fn_node) -> list:
    """The parameter nodes of a function: identifiers, patterns, TS ``required_parameter``s."""
    p = fn_node.child_by_field_name("parameters")
    if p is not None:
        return [c for c in p.named_children if c.type != "comment"]
    single = fn_node.child_by_field_name("parameter")
    return [single] if single is not None else []


def param_name(p) -> Optional[str]:
    """The simple name of a parameter, or None for a pattern."""
    if p.type in ("required_parameter", "optional_parameter"):
        pat = p.child_by_field_name("pattern")
        return param_name(pat) if pat is not None else None
    if p.type == "assignment_pattern":
        return param_name(p.child_by_field_name("left"))
    if p.type == "identifier":
        return text(p)
    if p.type == "rest_pattern":
        inner = p.named_children[0] if p.named_children else None
        return text(inner) if inner is not None and inner.type == "identifier" else None
    return None


def simple_param(p) -> Optional[str]:
    """The name of a plain parameter (no pattern, no default), else None."""
    if p.type == "identifier":
        return text(p)
    if p.type in ("required_parameter", "optional_parameter") and p.child_by_field_name("value") is None:
        pat = p.child_by_field_name("pattern")
        return text(pat) if pat is not None and pat.type == "identifier" else None
    return None


def param_type(p) -> Optional[str]:
    if p.type in ("required_parameter", "optional_parameter"):
        return type_text(p.child_by_field_name("type"))
    return None


class JSLowerer(JavaLowerer):
    def __init__(self, name: str):
        super().__init__(name)
        self.fn.dict_sizes: Dict[str, int] = {}
        self.fn.params_js: Dict[str, str] = {}
        self.fn.tool_fields: Dict[str, str] = {}
        self.fn.declared: set = set()
        self.scopes: List[Dict[str, str]] = [{}]
        self._declared: Dict[str, int] = {}
        self.ret_stack: List[Tuple[object, str]] = []        # (block after the closure, its result variable)
        self.skip_nodes: set = set()                          # top-level declarations lowered elsewhere
        self._nclosure = 0
        self.local_fn_nodes: Dict[str, object] = {}          # a local function's variable -> its syntax node
        self._inlining: List[int] = []
        self._inlined: Dict[int, int] = {}
        self.fn.inlined_calls: List[Tuple[int, str, int]] = []   # (call line, function name, its line), for facts

    # -- names -------------------------------------------------------------------------------

    def local(self, name: str) -> str:
        for sc in reversed(self.scopes):
            if name in sc:
                return sc[name]
        return name

    def bind_local(self, name: str, ty: Optional[str] = None) -> str:
        n = self._declared.get(name, 0) + 1
        self._declared[name] = n
        actual = name if n == 1 else f"{name}@{n}"
        self.scopes[-1][name] = actual
        self.fn.declared.add(actual)
        if ty:
            self.fn.decl_types[actual] = ty
        return actual

    def hoist(self, stmts):
        """``var`` and function declarations are visible in the whole function."""
        stack = list(stmts)
        while stack:
            s = stack.pop()
            if s.type == "variable_declaration":
                for d in s.named_children:
                    if d.type == "variable_declarator":
                        for nm in pattern_names(d.child_by_field_name("name")):
                            if nm not in self.scopes[-1]:
                                self.bind_local(nm)
            elif s.type in ("function_declaration", "generator_function_declaration"):
                nm = s.child_by_field_name("name")
                if nm is not None and text(nm) not in self.scopes[-1]:
                    self.bind_local(text(nm))
                if nm is not None:
                    self.local_fn_nodes[self.local(text(nm))] = s
            elif s.type in FUNCTION_NODES or s.type in ("class_declaration", "class"):
                continue
            else:
                stack.extend(c for c in s.named_children if c.type.endswith("statement") or
                             c.type in ("statement_block", "variable_declaration", "else_clause", "switch_body",
                                        "switch_case", "switch_default", "catch_clause", "finally_clause",
                                        "function_declaration", "export_statement"))

    # -- statements --------------------------------------------------------------------------

    def block_of(self, n) -> list:
        if n is None:
            return []
        if n.type in ("statement_block", "class_body"):
            return list(n.named_children)
        if n.type == "else_clause":
            return [c for c in n.named_children]
        return [n]

    def scoped_suite(self, stmts):
        self.scopes.append({})
        try:
            self.suite(stmts)
        finally:
            self.scopes.pop()

    def stmt(self, s):
        t = s.type
        if t in _SKIP or not s.is_named or id(s) in self.skip_nodes:
            return
        if t == "statement_block":
            self.scoped_suite(self.block_of(s))
        elif t in ("lexical_declaration", "variable_declaration"):
            is_var = t == "variable_declaration"
            for d in s.named_children:
                if d.type != "variable_declarator" or id(d) in self.skip_nodes:
                    continue
                target = d.child_by_field_name("name")
                value = d.child_by_field_name("value")
                ty = type_text(d.child_by_field_name("type"))
                v = self.expr(value) if value is not None else None
                self.declare(target, v, d, ty, rebind=not is_var)
                if target is not None and target.type == "identifier" and value is not None and \
                        unwrap(value) is not None and unwrap(value).type in FUNCTION_NODES:
                    self.local_fn_nodes[self.local(text(target))] = unwrap(value)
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
            self.scoped_suite(self.block_of(s.child_by_field_name("consequence")))
            self.edge(self.cur, after)
            self.cur = els
            alt = s.child_by_field_name("alternative")
            if alt is not None:
                self.scoped_suite(self.block_of(alt))
            self.edge(self.cur, after)
            self.cur = after
        elif t == "while_statement":
            self.scopes.append({})
            self.loop(s.child_by_field_name("condition"), s.child_by_field_name("body"), s)
            self.scopes.pop()
        elif t == "do_statement":
            body, header, after = self.block("loop body"), self.block("loop condition"), self.block()
            self.edge(self.cur, body)
            self.loop_stack.append((header, after))
            self.cur = body
            self.scoped_suite(self.block_of(s.child_by_field_name("body")))
            self.edge(self.cur, header)
            self.loop_stack.pop()
            self.cur = header
            cond = s.child_by_field_name("condition")
            br = self.emit(Branch(self.expr(cond)), jnode(cond if cond is not None else s))
            br.on_true, br.on_false = body, after
            self.edge(self.cur, body)
            self.edge(self.cur, after)
            self.cur = after
        elif t == "for_statement":
            self.scopes.append({})
            init = s.child_by_field_name("initializer")
            if init is not None:
                self.stmt(init) if init.type.endswith("declaration") else self.expr(init)
            cond = s.child_by_field_name("condition")
            if cond is not None and cond.type == "expression_statement":
                cond = cond.named_children[0] if cond.named_children else None
            if cond is not None and not cond.is_named:
                cond = None
            upd = s.child_by_field_name("increment")
            self.loop(cond, s.child_by_field_name("body"), s, updates=[upd] if upd is not None else ())
            self.scopes.pop()
        elif t == "for_in_statement":
            self.for_in(s)
        elif t == "switch_statement":
            self.js_switch(s)
        elif t == "try_statement":
            self.js_try(s)
        elif t == "return_statement":
            value = s.named_children[0] if s.named_children else None
            v = self.expr(value) if value is not None else Const(None)
            if self.ret_stack:                               # a return inside an inlined closure
                target, result = self.ret_stack[-1]
                self.emit(Assign(result, v, label="closure result", quiet=True), jnode(s))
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
        elif t == "labeled_statement":
            body = s.child_by_field_name("body")
            if body is not None:
                self.stmt(body)
        elif t in ("function_declaration", "generator_function_declaration"):
            # a function declared inside code: its body may run here (its calls are not resolved)
            self.closure(s, [])
        elif t in ("class_declaration", "class"):
            return
        elif t == "export_statement":
            decl = s.child_by_field_name("declaration")
            if decl is not None:
                self.stmt(decl)
            else:
                for c in s.named_children:
                    if c.type.endswith("expression") or c.type in ("identifier", "call_expression", "object"):
                        self.expr(c)
        elif t == "with_statement":
            for c in s.named_children:
                self.stmt(c) if c.type.endswith("statement") else self.expr(c)
        else:
            for c in s.named_children:
                if c.type.endswith("expression"):
                    self.expr(c)

    def for_in(self, s):
        """``for (const x of xs)`` binds each element, ``for (k in o)`` each key."""
        self.scopes.append({})
        right = self.expr(s.child_by_field_name("right"))
        op = s.child_by_field_name("operator")
        is_of = op is not None and text(op) == "of"
        header, body, after = self.block("loop header"), self.block("loop body"), self.block()
        self.edge(self.cur, header)
        self.edge(header, body)
        self.edge(header, after)
        self.loop_stack.append((header, after))
        self.cur = body
        tmp = self.temp()
        if is_of:
            self.emit(LoadSub(tmp, right, Var("@each")), jnode(s))
        else:
            self.emit(Call(tmp, "@keys", (right,), method="@keys"), jnode(s))
        left = s.child_by_field_name("left")
        kind = s.child_by_field_name("kind")
        if kind is not None:
            self.declare(left, Var(tmp), s, None, rebind=text(kind) != "var")
        else:
            self.store(left, Var(tmp), s)
        self.scoped_suite(self.block_of(s.child_by_field_name("body")))
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = after
        self.scopes.pop()

    def js_switch(self, s):
        subject = self.expr(s.child_by_field_name("value"))
        body = s.child_by_field_name("body")
        arms = [c for c in (body.named_children if body is not None else []) if c.type in ("switch_case", "switch_default")]
        after = self.block()
        self.loop_stack.append((None, after))
        self.scopes.append({})
        bodies = [self.block("case") for _ in arms]
        default = None
        for i, arm in enumerate(arms):
            if arm.type == "switch_default":
                default = bodies[i]
                continue
            v = arm.child_by_field_name("value")
            t = self.temp()
            self.emit(Compare(t, ("==",), (subject, self.expr(v))), jnode(arm))
            nxt = self.block("next case")
            br = self.emit(Branch(Var(t)), jnode(arm))
            br.on_true, br.on_false = bodies[i], nxt
            self.edge(self.cur, bodies[i])
            self.edge(self.cur, nxt)
            self.cur = nxt
        self.edge(self.cur, default or after)
        for i, arm in enumerate(arms):
            self.cur = bodies[i]
            stmts = [c for c in arm.children_by_field_name("body")] or \
                [c for c in arm.named_children if c != arm.child_by_field_name("value")]
            self.suite(stmts)
            self.edge(self.cur, bodies[i + 1] if i + 1 < len(arms) else after)
        self.scopes.pop()
        self.loop_stack.pop()
        self.cur = after

    def js_try(self, s):
        dispatch = self.block("exception dispatch")
        self.edge(self.cur, dispatch)
        self.try_stack.append(dispatch)
        body = self.block("try")
        self.edge(self.cur, body)
        self.cur = body
        self.scoped_suite(self.block_of(s.child_by_field_name("body")))
        self.try_stack.pop()
        fin = s.child_by_field_name("finalizer")
        after = self.block("finally" if fin is not None else "")
        self.edge(self.cur, after)
        handler = s.child_by_field_name("handler")
        if handler is not None:
            hb = self.block("catch")
            self.edge(dispatch, hb)
            self.cur = hb
            self.scopes.append({})
            p = handler.child_by_field_name("parameter")
            if p is not None:
                self.declare(p, Const(None), handler, None)
            self.suite(self.block_of(handler.child_by_field_name("body")))
            self.scopes.pop()
            self.edge(self.cur, after)
        else:
            self.edge(dispatch, after)
        self.cur = after
        if fin is not None:
            self.scoped_suite(self.block_of(fin.child_by_field_name("body")))

    # -- bindings ----------------------------------------------------------------------------

    def declare(self, target, v: Optional[Operand], at, ty: Optional[str], rebind: bool = True):
        """``let/const/var target = v`` (also a parameter): a name or a destructuring pattern."""
        if target is None:
            return
        if target.type == "identifier":
            nm = text(target)
            actual = self.bind_local(nm, ty) if rebind or nm not in self.scopes[-1] else self.local(nm)
            if ty and actual not in self.fn.decl_types:
                self.fn.decl_types[actual] = ty
            if v is not None:
                self.emit(Assign(actual, v, label=nm), jnode(at))
            return
        self.destructure(target, v if v is not None else Const(None), at, declare=True, rebind=rebind)

    def destructure(self, pat, v: Operand, at, declare: bool, rebind: bool = True):
        t = pat.type
        if t == "identifier" or t == "shorthand_property_identifier_pattern":
            if declare:
                nm = text(pat)
                actual = self.bind_local(nm) if rebind or nm not in self.scopes[-1] else self.local(nm)
                self.emit(Assign(actual, v, label=nm), jnode(at))
            else:
                self.store(pat, v, at)
        elif t == "object_pattern":
            for el in pat.named_children:
                if el.type == "shorthand_property_identifier_pattern":
                    tmp = self.temp()
                    self.emit(LoadAttr(tmp, v, text(el)), jnode(el))
                    self.destructure(el, Var(tmp), at, declare, rebind)
                elif el.type == "pair_pattern":
                    key = el.child_by_field_name("key")
                    value = el.child_by_field_name("value")
                    tmp = self.temp()
                    if key is not None and key.type in ("property_identifier", "string", "number"):
                        k = text(key) if key.type == "property_identifier" else (
                            string_value(key) if key.type == "string" else number_value(text(key)))
                        self.emit(LoadAttr(tmp, v, str(k)), jnode(el))
                    else:
                        idx = self.expr(key.named_children[0] if key is not None and key.named_children else key)
                        self.emit(LoadSub(tmp, v, idx), jnode(el))
                    if value is not None:
                        self.destructure(value, Var(tmp), at, declare, rebind)
                elif el.type == "object_assignment_pattern":
                    left = el.child_by_field_name("left")
                    right = el.child_by_field_name("right")
                    tmp = self.temp()
                    name = left if left is not None and left.type == "shorthand_property_identifier_pattern" else None
                    if name is not None:
                        self.emit(LoadAttr(tmp, v, text(name)), jnode(el))
                    else:
                        self.emit(LoadSub(tmp, v, Const(None)), jnode(el))
                    d = self.expr(right)
                    tmp2 = self.temp()
                    self.emit(Build(tmp2, "or", (Var(tmp), d)), jnode(el))
                    if left is not None:
                        self.destructure(left, Var(tmp2), at, declare, rebind)
                elif el.type == "rest_pattern":
                    inner = el.named_children[0] if el.named_children else None
                    if inner is not None:
                        self.destructure(inner, v, at, declare, rebind)
        elif t == "array_pattern":
            i = 0
            for el in pat.children:
                if el.type == ",":                          # const [, name] = match: a hole counts too
                    i += 1
                if not el.is_named or el.type == "comment":
                    continue
                if el.type == "rest_pattern":
                    inner = el.named_children[0] if el.named_children else None
                    if inner is not None:
                        self.destructure(inner, v, at, declare, rebind)
                    continue
                tmp = self.temp()
                self.emit(LoadSub(tmp, v, Const(i)), jnode(el))
                self.destructure(el, Var(tmp), at, declare, rebind)
        elif t == "assignment_pattern":
            left = pat.child_by_field_name("left")
            d = self.expr(pat.child_by_field_name("right"))
            tmp = self.temp()
            self.emit(Build(tmp, "or", (v, d)), jnode(pat))
            if left is not None:
                self.destructure(left, Var(tmp), at, declare, rebind)
        elif t in ("required_parameter", "optional_parameter"):
            inner = pat.child_by_field_name("pattern")
            if inner is not None:
                value = pat.child_by_field_name("value")
                if value is not None:
                    d = self.expr(value)
                    tmp = self.temp()
                    self.emit(Build(tmp, "or", (v, d)), jnode(pat))
                    v = Var(tmp)
                self.destructure(inner, v, at, declare, rebind)
        elif t == "rest_pattern":
            inner = pat.named_children[0] if pat.named_children else None
            if inner is not None:
                self.destructure(inner, v, at, declare, rebind)
        elif not declare:
            self.store(pat, v, at)

    def bind_params(self, fn_node, values: List[Optional[Operand]]):
        """Declare a function's parameters in the current scope, bound to ``values``."""
        for i, p in enumerate(params_of(fn_node)):
            v = values[i] if i < len(values) else None
            nm = param_name(p)
            ty = param_type(p)
            fields = tool_fields(fn_node) if i == 0 else None
            if fields is not None:                           # the arguments an AI client chose, as if read from its request
                raw = self.bind_local("tool call", None)
                self.fn.params_js[raw] = TOOL_CALL
                for k, kind in fields.items():
                    same = self.fn.tool_fields.setdefault(k, kind) == kind
                    self.fn.tool_fields[k] = kind if same else "text"
                tmp = self.temp()
                self.emit(LoadAttr(tmp, Var(raw), "params"), jnode(p))
                v, ty = Var(tmp), None
            if simple_param(p) is not None:
                actual = self.bind_local(nm, ty)
                self.fn.params_js[actual] = TOOL_CALL if i == 0 and is_tool_handler(fn_node) else nm
                if v is not None:
                    self.emit(Assign(actual, v, label=nm, quiet=True), jnode(p))
                continue
            # a pattern, or x = default: destructuring declares the names
            if v is None and ty:
                self.fn.decl_types[f"@param{i}"] = ty           # ({ query }: Request) => ...
            self.destructure(p, v if v is not None else Var(f"@param{i}"), p, declare=True)
            if nm is not None:
                actual = self.local(nm)
                self.fn.params_js[actual] = nm
                if ty:
                    self.fn.decl_types.setdefault(actual, ty)

    def closure(self, fn_node, values: List[Optional[Operand]]) -> Operand:
        """Lower a closure's body here, as code that may run: its parameters bound to
        ``values``, its ``return`` leaving the closure. The value is the closure's result."""
        self._nclosure += 1
        result = f"closure@{self._nclosure}"
        after = self.block("after closure")
        body = self.block("closure")
        self.edge(self.cur, body)
        self.edge(self.cur, after)                           # it may not run at all
        self.cur = body
        saved_loops, self.loop_stack = self.loop_stack, []
        self.scopes.append({})
        self.ret_stack.append((after, result))
        try:
            nm = fn_node.child_by_field_name("name")
            if nm is not None and fn_node.type in ("function_declaration", "generator_function_declaration"):
                pass                                          # hoisted already
            self.bind_params(fn_node, values)
            b = fn_node.child_by_field_name("body")
            if b is not None and b.type == "statement_block":
                self.hoist(b.named_children)
                self.suite(b.named_children)
            elif b is not None:                               # x => expr
                self.emit(Assign(result, self.expr(b), label="closure result", quiet=True), jnode(b))
            self.edge(self.cur, after)
        finally:
            self.ret_stack.pop()
            self.scopes.pop()
            self.loop_stack = saved_loops
        self.cur = after
        return Var(result)

    def store(self, left, v: Operand, at):
        if left is None:
            return
        left = unwrap(left)
        t = left.type
        node = jnode(at)
        if t in ("identifier", "shorthand_property_identifier_pattern"):
            nm = text(left)
            self.emit(Assign(self.local(nm), v, label=nm), node)
        elif t == "member_expression":
            obj = self.expr(left.child_by_field_name("object"))
            prop = left.child_by_field_name("property")
            self.emit(StoreAttr(obj, text(prop), v, path=self.path_of(left), label=dotted(left) or ""), node)
        elif t == "subscript_expression":
            base = left.child_by_field_name("object")
            obj = self.expr(base)
            idx = self.expr(left.child_by_field_name("index"))
            self.emit(StoreSub(obj, idx, v, path=self.path_of(base), label=dotted(base) or ""), node)
        elif t in ("object_pattern", "array_pattern", "assignment_pattern"):
            self.destructure(left, v, at, declare=False)

    def path_of(self, n) -> Optional[str]:
        """The dotted path of a member chain with its root renamed to the local it means."""
        d = dotted(n)
        if not d:
            return None
        head, sep, rest = d.partition(".")
        return self.local(head) + sep + rest

    # -- expressions -------------------------------------------------------------------------

    def _jexpr(self, e) -> Operand:
        t = e.type
        if t == "identifier":
            nm = text(e)
            if nm == "undefined":
                return Const(None)
            return Var(self.local(nm))
        if t in ("this", "super"):
            return Var("this")
        if t == "string":
            return Const(string_value(e))
        if t == "number":
            return Const(number_value(text(e)))
        if t in ("true", "false"):
            return Const(t == "true")
        if t in ("null", "undefined"):
            return Const(None)
        if t == "regex":
            return Const(text(e))
        if t == "template_string":
            return self.template(e)
        if t in ("parenthesized_expression",) or t in _WRAPPERS:
            kids = [c for c in e.named_children if not c.type.endswith("type") and c.type not in ("type_identifier",
                                                                                                    "type_arguments")]
            return self.expr(kids[0]) if kids else Const(None)
        if t == "sequence_expression":
            v = Const(None)
            for c in e.named_children:
                v = self.expr(c)
            return v
        if t == "member_expression":
            obj = self.expr(e.child_by_field_name("object"))
            prop = e.child_by_field_name("property")
            path = self.path_of(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, obj, text(prop), path=path, env_path=path), jnode(e))
            return Var(tmp)
        if t == "subscript_expression":
            obj = self.expr(e.child_by_field_name("object"))
            idx = self.expr(e.child_by_field_name("index"))
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), jnode(e))
            return Var(tmp)
        if t == "call_expression":
            return self.js_call(e)
        if t == "new_expression":
            ctor = e.child_by_field_name("constructor")
            args, closures = self.arguments(e.child_by_field_name("arguments"))
            name = dotted(unwrap(ctor)) or "?"
            tmp = self.temp()
            if ctor is not None and ctor.type == "member_expression":
                head = name.split(".")[0]
                name = self.local(head) + name[len(head):]
            elif ctor is not None and ctor.type == "identifier":
                name = self.local(name)
            self.emit(Call(tmp, name, args, method="<init>", new=True), jnode(e))
            self.fn.temp_types[tmp] = name
            self.run_closures(closures, tmp, None, "<init>")
            return Var(tmp)
        if t == "binary_expression":
            op = text(e.child_by_field_name("operator"))
            left = self.expr(e.child_by_field_name("left"))
            right = self.expr(e.child_by_field_name("right"))
            tmp = self.temp()
            if op in _CMP:
                self.emit(Compare(tmp, (_CMP[op],), (left, right)), jnode(e))
            elif op in ("&&", "||", "??"):
                self.emit(Build(tmp, "and" if op == "&&" else "or", (left, right)), jnode(e))
            elif op in ("instanceof", "in"):
                self.emit(Build(tmp, "pattern", ()), jnode(e))
            else:
                self.emit(BinOp(tmp, op, left, right), jnode(e))
            return Var(tmp)
        if t == "unary_expression":
            op = text(e.child_by_field_name("operator"))
            v = self.expr(e.child_by_field_name("argument"))
            tmp = self.temp()
            if op in ("typeof", "void", "delete"):
                self.emit(Build(tmp, "pattern", ()), jnode(e))
            else:
                self.emit(UnaryOp(tmp, "not" if op == "!" else op, v), jnode(e))
            return Var(tmp)
        if t == "update_expression":
            target = e.child_by_field_name("argument")
            v = self.expr(target)
            tmp = self.temp()
            self.emit(BinOp(tmp, "+" if "++" in text(e) else "-", v, Const(1)), jnode(e))
            self.store(target, Var(tmp), e)
            return v
        if t == "ternary_expression":
            cond = self.expr(e.child_by_field_name("condition"))
            a = self.expr(e.child_by_field_name("consequence"))
            b = self.expr(e.child_by_field_name("alternative"))
            tmp = self.temp()
            self.emit(Build(tmp, "select", (a, b), cond=cond), jnode(e))
            return Var(tmp)
        if t == "assignment_expression":
            v = self.expr(e.child_by_field_name("right"))
            self.store(e.child_by_field_name("left"), v, e)
            return v
        if t == "augmented_assignment_expression":
            left = e.child_by_field_name("left")
            op = text(e.child_by_field_name("operator"))
            right = self.expr(e.child_by_field_name("right"))
            cur = self.expr(left)
            tmp = self.temp()
            if op in ("&&=", "||=", "??="):
                self.emit(Build(tmp, "and" if op == "&&=" else "or", (cur, right)), jnode(e))
            else:
                self.emit(BinOp(tmp, op[:-1], cur, right), jnode(e))
            self.store(left, Var(tmp), e)
            return Var(tmp)
        if t == "array":
            parts = []
            for c in e.named_children:
                if c.type == "spread_element":
                    parts.append(self.expr(c.named_children[0] if c.named_children else None))
                elif c.type != "comment":
                    parts.append(self.expr(c))
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), jnode(e))
            return Var(tmp)
        if t == "object":
            return self.object(e)
        if t in ("arrow_function", "function_expression", "function", "generator_function"):
            self.closure(e, [])
            return Const(None)
        if t in ("await_expression", "yield_expression", "spread_element"):
            return self.expr(e.named_children[0]) if e.named_children else Const(None)
        if t == "class":
            return Const(None)
        if t in ("jsx_element", "jsx_self_closing_element", "jsx_fragment"):
            return self.jsx(e)
        for c in e.named_children:                   # anything new: evaluate the parts
            if c.is_named and not c.type.endswith("type"):
                self.expr(c)
        return Const(None)

    def template(self, e) -> Operand:
        acc: Optional[Operand] = None
        buf = ""
        for c in e.named_children:
            if c.type in ("string_fragment",):
                buf += text(c)
                continue
            if c.type == "escape_sequence":
                buf += unescape(text(c))
                continue
            if c.type == "template_substitution":
                inner = c.named_children[0] if c.named_children else None
                v = self.expr(inner)
                left = Const(buf) if acc is None else acc
                if acc is not None and buf:
                    tmp = self.temp()
                    self.emit(BinOp(tmp, "+", acc, Const(buf)), jnode(c))
                    left = Var(tmp)
                elif acc is None:
                    left = Const(buf)
                buf = ""
                tmp = self.temp()
                self.emit(BinOp(tmp, "+", left, v), jnode(c))
                acc = Var(tmp)
        if acc is None:
            return Const(buf)
        if buf:
            tmp = self.temp()
            self.emit(BinOp(tmp, "+", acc, Const(buf)), jnode(e))
            acc = Var(tmp)
        return acc

    def object(self, e) -> Operand:
        keys, values, constant = [], [], True
        for c in e.named_children:
            if c.type == "pair":
                key = c.child_by_field_name("key")
                value = c.child_by_field_name("value")
                if key is not None and key.type == "property_identifier":
                    k: Operand = Const(text(key))
                elif key is not None and key.type == "string":
                    k = Const(string_value(key))
                elif key is not None and key.type == "number":
                    k = Const(number_value(text(key)))
                elif key is not None and key.type == "computed_property_name":
                    k = self.expr(key.named_children[0] if key.named_children else None)
                else:
                    k = Const(text(key))
                keys.append(k)
                values.append(self.expr(value))
            elif c.type == "shorthand_property_identifier":
                keys.append(Const(text(c)))
                values.append(Var(self.local(text(c))))
            elif c.type == "spread_element":
                constant = False
                values.append(self.expr(c.named_children[0] if c.named_children else None))
            elif c.type == "method_definition":
                self.closure(c, [])
                nm = c.child_by_field_name("name")
                keys.append(Const(text(nm)))
                values.append(Const(None))
        tmp = self.temp()
        if constant:
            self.emit(Build(tmp, "dict", tuple(keys + values)), jnode(e))
            self.fn.dict_sizes[tmp] = len(keys)
        else:
            self.emit(Build(tmp, "dict", tuple(values)), jnode(e))
        return Var(tmp)

    def jsx(self, e) -> Operand:
        """JSX: the expressions in it are evaluated; ``dangerouslySetInnerHTML={{__html: x}}``
        is a call to the pseudo-function ``@innerHTML`` (a sink in the packs)."""
        stack = [e]
        while stack:
            n = stack.pop()
            if n.type == "jsx_attribute":
                kids = n.named_children
                name = text(kids[0]) if kids else ""
                val = kids[1] if len(kids) > 1 else None
                if val is not None and val.type == "jsx_expression":
                    inner = val.named_children[0] if val.named_children else None
                    v = self.expr(inner) if inner is not None else Const(None)
                    if name == "dangerouslySetInnerHTML":
                        tmp = self.temp()
                        self.emit(LoadAttr(tmp, v, "__html"), jnode(n))
                        self.emit(Call(self.temp(), "@dangerouslySetInnerHTML", (Var(tmp),),
                                       method="@dangerouslySetInnerHTML"), jnode(n))
                    elif name == "href" or name == "src":
                        self.emit(Call(self.temp(), "@jsx_" + name, (v,), method="@jsx_" + name), jnode(n))
                continue
            if n.type == "jsx_expression" and n.parent is not None and n.parent.type != "jsx_attribute":
                inner = n.named_children[0] if n.named_children else None
                if inner is not None:
                    self.expr(inner)                         # React escapes {x} in children
                continue
            stack.extend(reversed(n.named_children))
        return Const(None)

    def arguments(self, args) -> tuple:
        """Argument operands; closures among them are run after the call (``run_closures``)."""
        ops, closures = [], []
        for a in (args.named_children if args is not None else []):
            if a.type == "comment":
                continue
            u = unwrap(a)
            if u is not None and u.type in ("arrow_function", "function_expression", "function", "generator_function"):
                closures.append((len(ops), u))
                ops.append(Const(None))
            elif a.type == "spread_element":
                ops.append(self.expr(a.named_children[0] if a.named_children else None))
            else:
                ops.append(self.expr(a))
        return tuple(ops), closures

    def run_closures(self, closures, dst: str, receiver: Optional[Operand], method: Optional[str]):
        for pos, fn_node in closures:
            ps = params_of(fn_node)
            values: List[Optional[Operand]] = []
            if method in ELEMENT_CALLBACKS and receiver is not None:
                tmp = self.temp()
                self.emit(LoadSub(tmp, receiver, Var("@each")), jnode(fn_node))
                values = [Var(tmp)]
            elif method == "reduce" and receiver is not None:
                tmp = self.temp()
                self.emit(LoadSub(tmp, receiver, Var("@each")), jnode(fn_node))
                values = [None, Var(tmp)]
            elif method in RECEIVER_CALLBACKS and receiver is not None:
                values = [receiver]
            elif method in ("catch",):
                values = []
            else:
                first = param_name(ps[0]) if ps else None
                for i, _p in enumerate(ps):
                    if i == 0 and len(ps) > 1 and first in ERROR_PARAMS:
                        values.append(None)
                        continue
                    tmp = self.temp()
                    self.emit(Call(tmp, "@cbarg", (Var(dst), Const(i), Const(pos)), method="@cbarg"), jnode(fn_node))
                    values.append(Var(tmp))
            self.closure(fn_node, values)

    def js_call(self, e) -> Operand:
        f = e.child_by_field_name("function")
        argn = e.child_by_field_name("arguments")
        uf = unwrap(f)
        if argn is not None and argn.type == "template_string":
            # sql`... ${x}`: a tag gets the pieces separately, not one string
            subs = [c.named_children[0] for c in argn.named_children if c.type == "template_substitution" and
                    c.named_children]
            args, closures = tuple(self.expr(s) for s in subs), []
        else:
            args, closures = self.arguments(argn)
        tmp = self.temp()
        if uf is not None and uf.type in ("arrow_function", "function_expression", "function"):
            return self.closure(uf, list(args))              # (() => {...})()
        if uf is not None and uf.type == "member_expression":
            obj_node = uf.child_by_field_name("object")
            prop = uf.child_by_field_name("property")
            receiver = self.expr(obj_node)
            method = text(prop)
            path = self.path_of(uf)
            self.emit(Call(tmp, path or method, args, receiver=receiver, method=method), jnode(e))
            self.run_closures(closures, tmp, receiver, method)
            return Var(tmp)
        if uf is not None and uf.type == "identifier":
            nm = text(uf)
            node = self.local_fn_nodes.get(self.local(nm))
            if node is not None and id(node) not in self._inlining and self._inlined.get(id(node), 0) < 4:
                # a function declared in this one: its body runs here with these arguments
                self._inlined[id(node)] = self._inlined.get(id(node), 0) + 1
                self.fn.inlined_calls.append((e.start_point[0] + 1, nm, node.start_point[0] + 1))
                self._inlining.append(id(node))
                try:
                    r = self.closure(node, list(args))
                finally:
                    self._inlining.pop()
                value = Build(tmp, "or", (r,))
                value.inlined = Call(tmp, nm, args, method=nm)
                value.inlined.node = jnode(e)
                self.emit(value, jnode(e))
                self.run_closures(closures, tmp, None, nm)
                return Var(tmp)
            self.emit(Call(tmp, self.local(nm), args, method=nm), jnode(e))
            self.run_closures(closures, tmp, None, nm)
            return Var(tmp)
        if uf is not None and uf.type in ("super",):
            self.emit(Call(tmp, "super", args, method="<init>"), jnode(e))
            return Var(tmp)
        if uf is not None and uf.type == "import":
            self.emit(Call(tmp, "require", args, method="require"), jnode(e))
            return Var(tmp)
        fv = self.expr(f)
        self.emit(Call(tmp, None, args, func=fv, method="?"), jnode(e))
        self.run_closures(closures, tmp, None, None)
        return Var(tmp)


def pattern_names(n) -> List[str]:
    if n is None:
        return []
    if n.type in ("identifier", "shorthand_property_identifier_pattern"):
        return [text(n)]
    out = []
    for c in n.named_children:
        if c.type in ("pair_pattern",):
            out += pattern_names(c.child_by_field_name("value"))
        elif c.type in ("object_assignment_pattern", "assignment_pattern"):
            out += pattern_names(c.child_by_field_name("left"))
        else:
            out += pattern_names(c)
    return out


# -- compilation units -------------------------------------------------------------------------

def module_id(path: str) -> str:
    """``routes/search.ts`` -> ``mod:routes/search``; ``lib/index.js`` -> ``mod:lib``."""
    p = path.replace("\\", "/")
    for ext in (".d.ts",) + JS_EXTS + TS_EXTS + TSX_EXTS:
        if p.lower().endswith(ext):
            p = p[: -len(ext)]
            break
    if p.endswith("/index"):
        p = p[: -len("/index")]
    elif p == "index":
        p = "."
    return "mod:" + posixpath.normpath(p)


def resolve_spec(from_path: str, spec: str) -> Optional[str]:
    """``require("./x")`` in ``a/b.js`` -> ``mod:a/x``; a package name -> None."""
    if not spec.startswith("."):
        return None
    base = posixpath.dirname(from_path.replace("\\", "/"))
    target = posixpath.normpath(posixpath.join(base, spec))
    return module_id(target)


def package_name(spec: str) -> str:
    """``node:fs`` -> ``fs``; ``lodash/template`` stays; ``@scope/pkg/sub`` stays."""
    return spec[5:] if spec.startswith("node:") else spec


def _is_function(n) -> bool:
    n = unwrap(n)
    return n is not None and n.type in FUNCTION_NODES


def _init_type(value) -> Optional[str]:
    """``new Foo()`` or Angular's ``inject(Foo)``: the type a field is initialised with."""
    v = unwrap(value)
    if v is None:
        return None
    if v.type == "new_expression":
        return dotted(unwrap(v.child_by_field_name("constructor")))
    if v.type == "call_expression":
        f = v.child_by_field_name("function")
        args = v.child_by_field_name("arguments")
        if f is not None and text(f) == "inject" and args is not None and args.named_children:
            return dotted(args.named_children[0])
    return None


def _js_method(name, holder, fn_node, is_static=True) -> JavaMethod:
    params = []
    for i, p in enumerate(params_of(fn_node)):
        params.append((simple_param(p) or f"@param{i}", param_type(p) or ""))
    rt = type_text(fn_node.child_by_field_name("return_type"))
    m = JavaMethod(name, holder, params, rt, is_static, fn_node, lowerer=lower_js)
    holder.methods.append(m)
    return m


def parse_unit(path: str, source: str) -> JavaUnit:
    tree = parser(dialect(path)).parse(source.encode("utf-8", "replace"))
    root = tree.root_node
    mid = module_id(path)
    main_cls = JavaClass("{main}", f"{mid}#main", "file", None, [])
    mod = JavaClass(mid.split("/")[-1], mid, "module", None, [])
    mod.exports = {}                                     # export name -> local function or class name
    mod.export_values = {}                               # export name -> the expression node (other values)
    classes: List[JavaClass] = []
    imports: List[tuple] = []                             # (local name, spec, member or None for the module)
    skip: set = set()

    def add_class(n, name):
        fqn = f"{mid}.{name}"
        heritage = next((c for c in n.named_children if c.type == "class_heritage"), None)
        sup = None
        if heritage is not None:
            ext = next((c for c in heritage.named_children if c.type == "extends_clause"), heritage)
            v = ext.child_by_field_name("value") or (ext.named_children[0] if ext.named_children else None)
            sup = dotted(unwrap(v)) if v is not None else None
        cls = JavaClass(name, fqn, "class", sup, [], namespace=mid)
        body = n.child_by_field_name("body")
        for m in (body.named_children if body is not None else []):
            if m.type == "method_definition":
                nm = m.child_by_field_name("name")
                mname = text(nm) if nm is not None else "?"
                is_static = any(not c.is_named and text(c) == "static" for c in m.children) or \
                    any(c.type == "static" for c in m.children)
                jm = _js_method("<init>" if mname == "constructor" else mname, cls, m, is_static)
                if mname == "constructor":
                    for p in params_of(m):
                        if p.type in ("required_parameter", "optional_parameter") and \
                                any(c.type in ("accessibility_modifier", "readonly") for c in p.named_children):
                            pn = param_name(p)
                            if pn:
                                cls.fields[pn] = param_type(p) or ""
                jm.is_ctor_js = mname == "constructor"
            elif m.type in ("public_field_definition", "field_definition"):
                nm = m.child_by_field_name("name") or m.child_by_field_name("property")
                value = m.child_by_field_name("value")
                if nm is not None:
                    cls.fields[text(nm)] = type_text(m.child_by_field_name("type")) or _init_type(value) or ""
                if value is not None and _is_function(value):
                    _js_method(text(nm), cls, unwrap(value), False)
        classes.append(cls)
        return cls

    def object_exports(obj):
        for c in obj.named_children:
            if c.type == "pair":
                key = c.child_by_field_name("key")
                value = c.child_by_field_name("value")
                k = text(key) if key is not None and key.type == "property_identifier" else (
                    string_value(key) if key is not None and key.type == "string" else None)
                if k is None:
                    continue
                u = unwrap(value)
                if u is not None and _is_function(u):
                    _js_method(k, mod, u)
                    mod.exports[k] = k
                elif u is not None and u.type == "identifier":
                    mod.exports[k] = text(u)
                elif u is not None:
                    mod.export_values[k] = u
            elif c.type == "shorthand_property_identifier":
                mod.exports[text(c)] = text(c)
            elif c.type == "method_definition":
                nm = c.child_by_field_name("name")
                if nm is not None:
                    _js_method(text(nm), mod, c)
                    mod.exports[text(nm)] = text(nm)

    def constructor_function(fn_node, name):
        """``function Dao(db) { this.get = (id) => {...} }``: a class whose methods are the
        functions it assigns to ``this``."""
        body = fn_node.child_by_field_name("body")
        members = []
        for st in (body.named_children if body is not None else []):
            e = st.named_children[0] if st.type == "expression_statement" and st.named_children else None
            if e is not None and e.type == "assignment_expression":
                left, right = e.child_by_field_name("left"), unwrap(e.child_by_field_name("right"))
                if left is not None and left.type == "member_expression" and \
                        text(left.child_by_field_name("object")) == "this" and right is not None and _is_function(right):
                    members.append((st, text(left.child_by_field_name("property")), right))
        if not members:
            return
        cls = JavaClass(name, f"{mid}.{name}", "class", None, [], namespace=mid)
        ctor = _js_method("<init>", cls, fn_node, False)
        ctor.skip = {id(st) for st, _, _ in members}
        for _st, mname, fn in members:
            _js_method(mname, cls, fn, False)
        classes.append(cls)

    def top(c, exported=False, default=False):
        t = c.type
        if t in ("function_declaration", "generator_function_declaration"):
            nm = text(c.child_by_field_name("name")) if c.child_by_field_name("name") is not None else "default"
            _js_method(nm, mod, c)
            constructor_function(c, nm)
            if exported:
                mod.exports["default" if default else nm] = nm
            skip.add(id(c))
        elif t in ("class_declaration", "class", "abstract_class_declaration"):
            nm = c.child_by_field_name("name")
            name = text(nm) if nm is not None else "default"
            add_class(c, name)
            if exported:
                mod.exports["default" if default else name] = name
            skip.add(id(c))
        elif t in ("lexical_declaration", "variable_declaration"):
            for d in c.named_children:
                if d.type != "variable_declarator":
                    continue
                target, value = d.child_by_field_name("name"), d.child_by_field_name("value")
                u = unwrap(value)
                if target is not None and target.type == "identifier" and u is not None and _is_function(u):
                    _js_method(text(target), mod, u)
                    constructor_function(u, text(target))
                    skip.add(id(d))
                    if exported:
                        mod.exports[text(target)] = text(target)
                elif target is not None and target.type == "identifier" and u is not None and u.type == "class":
                    add_class(u, text(target))
                    skip.add(id(d))
                    if exported:
                        mod.exports[text(target)] = text(target)
                elif exported and target is not None and target.type == "identifier":
                    mod.export_values[text(target)] = u
        elif t == "export_statement":
            decl = c.child_by_field_name("declaration")
            is_default = any(not x.is_named and text(x) == "default" for x in c.children)
            if decl is not None:
                top(decl, True, is_default)
                if id(decl) in skip:
                    skip.add(id(c))
                return
            value = c.child_by_field_name("value")
            u = unwrap(value)
            if is_default and u is not None:
                if _is_function(u):
                    _js_method("default", mod, u)
                    mod.exports["default"] = "default"
                    skip.add(id(c))
                elif u.type == "identifier":
                    mod.exports["default"] = text(u)
                elif u.type == "class":
                    add_class(u, "default")
                    mod.exports["default"] = "default"
                    skip.add(id(c))
                elif u.type == "object":
                    object_exports(u)
                else:
                    mod.export_values["default"] = u
            clause = next((x for x in c.named_children if x.type == "export_clause"), None)
            src = c.child_by_field_name("source")
            for spec in (clause.named_children if clause is not None else []):
                if spec.type == "export_specifier":
                    nm = spec.child_by_field_name("name")
                    alias = spec.child_by_field_name("alias")
                    if nm is None:
                        continue
                    if src is not None:                      # export {a} from "./b": a re-export
                        local = f"@reexport:{text(alias or nm)}"
                        imports.append((local, string_value(src), text(nm)))
                        mod.exports[text(alias or nm)] = local
                    else:
                        mod.exports[text(alias or nm)] = text(nm)
        elif t == "import_statement":
            src = c.child_by_field_name("source")
            req = next((x for x in c.named_children if x.type == "import_require_clause"), None)
            if req is not None:                              # import x = require("y")
                nm = next((x for x in req.named_children if x.type == "identifier"), None)
                s = req.child_by_field_name("source")
                if nm is not None and s is not None:
                    imports.append((text(nm), string_value(s), None))
                return
            if src is None:
                return
            spec = string_value(src)
            clause = next((x for x in c.named_children if x.type == "import_clause"), None)
            for x in (clause.named_children if clause is not None else []):
                if x.type == "identifier":
                    imports.append((text(x), spec, "default"))
                elif x.type == "namespace_import":
                    nm = next((y for y in x.named_children if y.type == "identifier"), None)
                    if nm is not None:
                        imports.append((text(nm), spec, None))
                elif x.type == "named_imports":
                    for y in x.named_children:
                        if y.type == "import_specifier":
                            nm, alias = y.child_by_field_name("name"), y.child_by_field_name("alias")
                            if nm is not None:
                                imports.append((text(alias or nm), spec, text(nm)))
        elif t == "expression_statement":
            e = c.named_children[0] if c.named_children else None
            if e is not None and e.type == "assignment_expression":
                left = dotted(e.child_by_field_name("left"))
                right = unwrap(e.child_by_field_name("right"))
                if left in ("module.exports", "exports") and right is not None:
                    if _is_function(right):
                        _js_method("default", mod, right)
                        mod.exports["default"] = "default"
                        skip.add(id(c))
                    elif right.type == "object":
                        object_exports(right)
                        mod.exports.setdefault("@object", "@object")
                    elif right.type == "identifier":
                        mod.exports["default"] = text(right)
                    elif right.type == "class":
                        nm = right.child_by_field_name("name")
                        add_class(right, text(nm) if nm is not None else "default")
                        mod.exports["default"] = text(nm) if nm is not None else "default"
                        skip.add(id(c))
                    else:
                        mod.export_values["default"] = right
                elif left and ".prototype." in left and left.count(".") == 2 and right is not None and \
                        _is_function(right):
                    cname, _, mname = left.split(".")
                    cls = next((k for k in classes if k.name == cname), None)
                    if cls is None:
                        cls = JavaClass(cname, f"{mid}.{cname}", "class", None, [], namespace=mid)
                        classes.append(cls)
                    _js_method(mname, cls, right, False)
                    skip.add(id(c))
                elif left and (left.startswith("module.exports.") or left.startswith("exports.")) and \
                        left.count(".") == (2 if left.startswith("module.") else 1) and right is not None:
                    k = left.rsplit(".", 1)[-1]
                    if _is_function(right):
                        _js_method(k, mod, right)
                        mod.exports[k] = k
                        skip.add(id(c))
                    elif right.type == "identifier":
                        mod.exports[k] = text(right)
                    else:
                        mod.export_values[k] = right

    for c in root.named_children:
        top(c)
    main = JavaMethod("{main}", main_cls, [], None, True, root, lowerer=_lower_main)
    main.top_level = [c for c in root.named_children]
    main.imports = imports
    main.skip = skip
    main_cls.methods.append(main)
    unit = JavaUnit(path, mid, {}, [], [main_cls, mod] + classes, source_lines(source), _count_errors(root))
    unit.module = mod
    unit.js_imports = {local: (spec, member) for local, spec, member in imports}
    return unit


def has_body(m: JavaMethod) -> bool:
    if getattr(m, "top_level", None) is not None:
        return True
    return m.node is not None and m.node.child_by_field_name("body") is not None


def lower_js(m: JavaMethod) -> FunctionIL:
    lo = JSLowerer(f"{m.cls.name}.{m.name}")
    lo.skip_nodes = set(getattr(m, "skip", ()))
    lo.bind_params(m.node, [])
    body = m.node.child_by_field_name("body") if m.node is not None else None
    if body is not None and body.type in ("statement_block", "class_body"):
        lo.hoist(body.named_children)
        lo.suite(body.named_children)
    elif body is not None:                                   # (x) => expr
        lo.emit(Return(lo.expr(body)), jnode(body))
        lo.edge(lo.cur, lo.fn.exit)
        lo.dead()
    return lo.finish()


def _lower_main(m: JavaMethod) -> FunctionIL:
    lo = JSLowerer(m.cls.fqn)
    lo.skip_nodes = set(m.skip)
    for local, spec, member in m.imports:                   # imports are hoisted
        req = lo.temp()
        lo.emit(Call(req, "require", (Const(spec),), method="require"), jnode(m.node))
        actual = lo.bind_local(local)
        if member is None:
            lo.emit(Assign(actual, Var(req), label=local, quiet=True), jnode(m.node))
        else:
            tmp = lo.temp()
            lo.emit(LoadAttr(tmp, Var(req), member), jnode(m.node))
            lo.emit(Assign(actual, Var(tmp), label=local, quiet=True), jnode(m.node))
    stmts = []
    for c in m.top_level:
        if c.type in ("lexical_declaration", "variable_declaration"):
            kept = [d for d in c.named_children if d.type == "variable_declarator" and id(d) not in m.skip]
            if not kept:
                continue
        stmts.append(c)
    lo.hoist(stmts)
    for c in stmts:
        if c.type in ("lexical_declaration", "variable_declaration"):
            for d in c.named_children:
                if d.type == "variable_declarator" and id(d) in m.skip:
                    lo.skip_nodes.add(id(d))
            _declarations(lo, c)
        else:
            lo.stmt(c)
            if lo.try_stack:
                nxt = lo.block()
                lo.edge(lo.cur, nxt)
                lo.cur = nxt
    return lo.finish()


def _declarations(lo: JSLowerer, c):
    is_var = c.type == "variable_declaration"
    for d in c.named_children:
        if d.type != "variable_declarator" or id(d) in lo.skip_nodes:
            continue
        target, value = d.child_by_field_name("name"), d.child_by_field_name("value")
        v = lo.expr(value) if value is not None else None
        lo.declare(target, v, d, type_text(d.child_by_field_name("type")), rebind=not is_var)
