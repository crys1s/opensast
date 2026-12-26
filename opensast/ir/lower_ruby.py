"""Ruby frontend: lower a tree-sitter Ruby syntax tree to the IL, one FunctionIL per method.

Ruby reuses the Java project model (``opensast.analyzers.java_taint``), with these mappings
(``opensast.analyzers.ruby_taint`` resolves the names):

* **Files, classes and modules.** Each ``class``/``module`` is a ``JavaClass`` named by its
  full constant path (``Api::V1::MobileController``), with its superclass and the modules it
  ``include``s as supertypes. ``def m`` is an instance method, ``def self.m`` and the methods
  of ``class << self`` are class methods; ``initialize`` is the constructor ``<init>``. A
  file's top-level ``def``s are functions of the file (callable from anywhere), and its
  top-level code is ``{main}``.
* **Names.** A bare identifier is a local variable when the method assigns it or has it as a
  parameter, and otherwise a method call with no arguments (``params``, ``request``,
  ``current_user``). ``@x`` is the field ``@x`` of ``this``; a constant (``File``,
  ``Net::HTTP``) names a class.
* **Values.** A string with ``#{...}`` is a ``+`` chain; a symbol is its name as a string; a
  hash (and keyword arguments, gathered into one trailing hash) is a ``dict``; a heredoc is
  its body. A backtick or ``%x()`` command is a call of ```` ` ````.
* **Implicit return.** The value of a method's last expression is returned.
* **Blocks** run after the call as code that may run: for ``each``/``map``/... their first
  parameter gets the receiver's elements; otherwise each parameter is bound to
  ``@cbarg(call, i, k)``, what the callee passes it, with the block as one argument after the
  others (``yield x`` in the callee calls it). A method that yields gets a trailing
  ``&block`` parameter.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from .il import (Assign, BinOp, Branch, Build, Call, Compare, Const, FunctionIL, LoadAttr, LoadSub, Operand, Raise,
                 Return, StoreAttr, StoreSub, UnaryOp, Var)
from .lower_java import JavaClass, JavaLowerer, JavaMethod, JavaUnit, TreeSitterMissing, jnode, text, _count_errors
from ..models import source_lines

_PARSER = None
RUBY_EXTS = (".rb", ".rake")
# a block's first parameter gets the receiver's elements
ELEMENT_BLOCKS = {"each", "map", "collect", "select", "filter", "reject", "find", "detect", "each_with_index",
                  "each_with_object", "flat_map", "find_all", "filter_map", "sum", "group_by", "partition",
                  "sort_by", "min_by", "max_by", "each_value", "each_key", "map!", "select!", "any?", "all?",
                  "none?", "count", "each_slice", "each_line", "each_char", "times", "upto", "downto"}
_CMP = {"==", "!=", "<", "<=", ">", ">=", "===", "=~", "!~", "<=>", "eql?", "equal?"}
_LOGIC = {"&&", "||", "and", "or"}
_SKIP = {"comment", "empty_statement", "heredoc_body", "begin_block", "end_block", "alias", "undef", "uninterpreted",
         "class", "module", "method", "singleton_method", "singleton_class"}
_ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "s": " ", "e": "\x1b", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def available() -> bool:
    try:
        import tree_sitter_ruby  # noqa: F401
        import tree_sitter  # noqa: F401
        return True
    except ImportError:
        return False


def parser():
    global _PARSER
    if _PARSER is None:
        try:
            import tree_sitter_ruby
            from tree_sitter import Language, Parser
        except ImportError as exc:
            raise TreeSitterMissing('OpenSAST\'s Ruby engine needs tree-sitter-ruby: pip install --force-reinstall opensast') from exc
        _PARSER = Parser(Language(tree_sitter_ruby.language()))
    return _PARSER


def const_name(n) -> Optional[str]:
    """``Foo``, ``Foo::Bar``, ``::Foo`` -> the constant path; None for anything else."""
    if n is None:
        return None
    if n.type == "constant":
        return text(n)
    if n.type == "scope_resolution":
        scope = n.child_by_field_name("scope")
        name = n.child_by_field_name("name")
        head = const_name(scope) if scope is not None else ""
        if name is None or (scope is not None and head is None):
            return None
        return f"{head}::{text(name)}" if head else text(name)
    return None


def _assigned(n, out: Set[str]):
    """Names a method body assigns (its local variables), without entering nested definitions."""
    stack = [n]
    while stack:
        x = stack.pop()
        t = x.type
        if t in ("method", "singleton_method", "class", "module", "singleton_class"):
            continue
        if t in ("assignment", "operator_assignment"):
            left = x.child_by_field_name("left")
            for name in _target_names(left):
                out.add(name)
        elif t == "for":
            for name in _target_names(x.child_by_field_name("pattern")):
                out.add(name)
        elif t == "exception_variable":
            for c in x.named_children:
                if c.type == "identifier":
                    out.add(text(c))
        elif t in ("block_parameters", "lambda_parameters"):
            for name in _param_names(x):
                out.add(name)
        stack.extend(x.named_children)


def _target_names(n) -> List[str]:
    if n is None:
        return []
    if n.type == "identifier":
        return [text(n)]
    if n.type in ("left_assignment_list", "destructured_left_assignment", "rest_assignment", "mlhs"):
        out = []
        for c in n.named_children:
            out += _target_names(c)
        return out
    return []


def _param_names(ps) -> List[str]:
    out = []
    for p in (ps.named_children if ps is not None else []):
        if p.type == "identifier":
            out.append(text(p))
        elif p.type in ("optional_parameter", "splat_parameter", "hash_splat_parameter", "keyword_parameter",
                        "block_parameter", "optional_block_parameter"):
            nm = p.child_by_field_name("name")
            if nm is not None:
                out.append(text(nm))
        elif p.type == "destructured_parameter":
            out += _param_names(p)
    return out


def _unescape(s: str) -> str:
    return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{1,2}|.)",
                  lambda m: _ESC.get(m.group(1), chr(int(m.group(1)[1:].strip("{}"), 16))
                                     if m.group(1)[0] in "ux" and len(m.group(1)) > 1 else m.group(1)), s)


class RubyLowerer(JavaLowerer):
    def __init__(self, name: str, local_names: Set[str], heredocs: list):
        super().__init__(name)
        self.locals = set(local_names)
        self.heredocs = heredocs                     # heredoc bodies of the method, in order
        self._nheredoc = 0
        self.block_param: Optional[str] = None       # the name ``yield`` calls
        self.fn.dict_sizes: Dict[str, int] = {}

    # -- statements --------------------------------------------------------------------------

    def body(self, nodes, tail: bool) -> Operand:
        """Lower statements; the value of the last one (a method's implicit return value)."""
        value: Operand = Const(None)
        nodes = [n for n in nodes if n.is_named and n.type not in ("comment", "heredoc_body")]
        for i, n in enumerate(nodes):
            value = self.expr(n)
        if tail and nodes and nodes[-1].type not in ("return",):
            self.emit(Return(value), jnode(nodes[-1]))
            self.edge(self.cur, self.fn.exit)
            self.dead()
        return value

    def stmts_of(self, n) -> list:
        if n is None:
            return []
        if n.type in ("body_statement", "then", "else", "do", "begin", "ensure", "program", "block_body"):
            return [c for c in n.named_children if c.type not in ("rescue", "else", "ensure")
                    or n.type not in ("body_statement", "begin")]
        return [n]

    def seq(self, n) -> Operand:
        """The statements of ``n`` (a body, ``then``, ``else``) and the value of the last."""
        if n is None:
            return Const(None)
        if n.type in ("body_statement", "begin") and any(c.type in ("rescue", "ensure") for c in n.named_children):
            return self.begin_rescue(n)
        return self.body(self.stmts_of(n), False)

    def begin_rescue(self, n) -> Operand:
        """``begin ... rescue ... else ... ensure ... end``: a rescue clause may run after any part
        of the body, the ensure clause after either."""
        result = self.temp()
        main = [c for c in n.named_children if c.type not in ("rescue", "else", "ensure")]
        start = self.cur
        v = self.body(main, False)
        self.emit(Assign(result, v, label="begin result", quiet=True), jnode(n))
        joins = [self.cur]
        els = next((c for c in n.named_children if c.type == "else"), None)
        if els is not None:
            v = self.seq(els)
            self.emit(Assign(result, v, label="begin result", quiet=True), jnode(els))
            joins = [self.cur]
        for r in (c for c in n.named_children if c.type == "rescue"):
            blk = self.block("rescue")
            self.edge(start, blk)
            self.edge(joins[0], blk)
            self.cur = blk
            var = r.child_by_field_name("variable")
            for c in (var.named_children if var is not None else []):
                if c.type == "identifier":
                    self.emit(Assign(text(c), Const(None), label=text(c), quiet=True), jnode(c))
            v = self.seq(r.child_by_field_name("body"))
            self.emit(Assign(result, v, label="begin result", quiet=True), jnode(r))
            joins.append(self.cur)
        after = self.block()
        for j in joins:
            self.edge(j, after)
        self.cur = after
        ens = next((c for c in n.named_children if c.type == "ensure"), None)
        if ens is not None:
            self.body(self.stmts_of(ens), False)
        return Var(result)

    def branches(self, cond_node, arms, node, negate: bool = False) -> Operand:
        """``if``/``unless``/``case``: each arm (a node or None) may run; the value is the arm's."""
        result = self.temp()
        cond = self.expr(cond_node) if cond_node is not None else Const(True)
        if negate:
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not", cond), jnode(node))
            cond = Var(tmp)
        br = self.emit(Branch(cond), jnode(node)) if len(arms) == 2 else None
        start, after = self.cur, self.block()
        blocks = []
        for arm in arms:
            b = self.block("then" if not blocks else "else")
            blocks.append(b)
            self.edge(start, b)
            self.cur = b
            v = self.arm(arm)
            self.emit(Assign(result, v, label="value", quiet=True), jnode(node))
            self.edge(self.cur, after)
        if br is not None:
            br.on_true, br.on_false = blocks[0], blocks[1]
        self.cur = after
        return Var(result)

    def arm(self, n) -> Operand:
        if n is None:
            return Const(None)
        if n.type in ("elsif", "if", "unless"):
            return self.if_(n)
        if n.type in ("then", "else", "body_statement", "begin"):
            return self.seq(n)
        return self.expr(n)

    def if_(self, n) -> Operand:
        return self.branches(n.child_by_field_name("condition"),
                             [n.child_by_field_name("consequence"), n.child_by_field_name("alternative")], n,
                             negate=n.type == "unless")

    def case(self, n) -> Operand:
        value = n.child_by_field_name("value")
        if value is not None:
            self.expr(value)
        arms = []
        for c in n.named_children:
            if c.type in ("when", "in_clause"):
                for p in c.children_by_field_name("pattern"):
                    for x in p.named_children:
                        self.expr(x)
                arms.append(c.child_by_field_name("body"))
            elif c.type == "else":
                arms.append(c)
        if not any(c.type == "else" for c in n.named_children):
            arms.append(None)
        return self.branches(None, arms, n)

    def loop_(self, n, until: bool = False, modifier: bool = False) -> Operand:
        header, body, after = self.block("loop header"), self.block("loop body"), self.block()
        self.edge(self.cur, header)
        self.cur = header
        cond = self.expr(n.child_by_field_name("condition"))
        if until:
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not", cond), jnode(n))
            cond = Var(tmp)
        br = self.emit(Branch(cond), jnode(n))
        br.on_true, br.on_false = body, after
        self.edge(self.cur, body)
        self.edge(self.cur, after)
        self.loop_stack.append((header, after))
        self.cur = body
        b = n.child_by_field_name("body")
        if modifier:
            self.expr(b)
        else:
            self.seq(b)
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = after
        return Const(None)

    def for_(self, n) -> Operand:
        coll = self.expr(n.child_by_field_name("value"))
        header, body, after = self.block("loop header"), self.block("loop body"), self.block()
        self.edge(self.cur, header)
        self.edge(header, body)
        self.edge(header, after)
        self.loop_stack.append((header, after))
        self.cur = body
        tmp = self.temp()
        self.emit(LoadSub(tmp, coll, Var("@each")), jnode(n))
        self.store(n.child_by_field_name("pattern"), Var(tmp), n)
        self.seq(n.child_by_field_name("body"))
        self.edge(self.cur, header)
        self.loop_stack.pop()
        self.cur = after
        return Const(None)

    # -- assignment --------------------------------------------------------------------------

    def store(self, left, v: Operand, at):
        if left is None:
            return
        t = left.type
        node = jnode(at)
        if t == "identifier":
            self.locals.add(text(left))
            self.emit(Assign(text(left), v, label=text(left)), node)
        elif t in ("instance_variable", "class_variable"):
            nm = text(left)
            self.emit(StoreAttr(Var("this"), nm, v, path=f"this.{nm}", label=nm), node)
        elif t in ("global_variable", "constant"):
            self.emit(Assign(text(left), v, label=text(left)), node)
        elif t == "call":                            # obj.name = v: a setter
            obj = self.expr(left.child_by_field_name("receiver"))
            m = left.child_by_field_name("method")
            self.emit(StoreAttr(obj, text(m) if m is not None else "?", v, label=text(left)), node)
        elif t == "element_reference":
            obj_node = left.child_by_field_name("object")
            obj = self.expr(obj_node)
            idx_nodes = [c for c in left.named_children if c.id != obj_node.id] if obj_node is not None else []
            idx = self.expr(idx_nodes[0]) if idx_nodes else Var("@each")
            path = text(obj_node) if obj_node is not None and obj_node.type in ("identifier", "instance_variable") \
                else None
            self.emit(StoreSub(obj, idx, v, path=path, label=path or ""), node)
        elif t in ("left_assignment_list", "destructured_left_assignment", "mlhs"):
            for i, c in enumerate(left.named_children):
                if c.type == "rest_assignment":
                    inner = c.named_children[0] if c.named_children else None
                    self.store(inner, v, at)
                    continue
                tmp = self.temp()
                self.emit(LoadSub(tmp, v, Const(i)), node)
                self.store(c, Var(tmp), at)
        elif t == "rest_assignment":
            self.store(left.named_children[0] if left.named_children else None, v, at)

    def assignment(self, e) -> Operand:
        left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
        if right is not None and right.type == "right_assignment_list":
            parts = [self.expr(c) for c in right.named_children]
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), jnode(e))
            v: Operand = Var(tmp)
            if left is not None and left.type not in ("left_assignment_list", "destructured_left_assignment"):
                v = parts[0] if parts else Const(None)
        else:
            v = self.expr(right)
        self.store(left, v, e)
        return v

    def op_assignment(self, e) -> Operand:
        left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
        op = text(e.child_by_field_name("operator")) if e.child_by_field_name("operator") is not None else "+="
        cur = self.expr(left)
        v = self.expr(right)
        tmp = self.temp()
        if op in ("||=", "&&="):
            self.emit(Build(tmp, "or", (cur, v)), jnode(e))
        else:
            self.emit(BinOp(tmp, op[:-1], cur, v), jnode(e))
        self.store(left, Var(tmp), e)
        return Var(tmp)

    # -- expressions -------------------------------------------------------------------------

    def string(self, e, parts_of=None) -> Operand:
        parts: List[Operand] = []
        buf = ""
        for c in (parts_of if parts_of is not None else e.named_children):
            if c.type == "string_content":
                buf += text(c)
            elif c.type == "escape_sequence":
                buf += _unescape(text(c))
            elif c.type == "interpolation":
                if buf:
                    parts.append(Const(buf))
                    buf = ""
                inner = [x for x in c.named_children if x.type != "comment"]
                parts.append(self.body(inner, False) if inner else Const(""))
            elif c.type in ("heredoc_end", "heredoc_content"):
                if c.type == "heredoc_content":
                    buf += text(c)
        if buf or not parts:
            parts.append(Const(buf))
        if len(parts) == 1 and isinstance(parts[0], Const):
            return parts[0]
        out = parts[0]
        for p in parts[1:]:
            tmp = self.temp()
            self.emit(BinOp(tmp, "+", out, p), jnode(e))
            out = Var(tmp)
        if len(parts) == 1:                          # "#{x}": the value as text
            tmp = self.temp()
            self.emit(BinOp(tmp, "+", Const(""), out), jnode(e))
            out = Var(tmp)
        return out

    def heredoc(self, e) -> Operand:
        i = self._nheredoc
        self._nheredoc += 1
        body = self.heredocs[i] if i < len(self.heredocs) else None
        if body is None:
            return Const("")
        return self.string(body)

    def args(self, argl) -> Tuple[List[Operand], list]:
        """Positional arguments, then the keyword arguments as one hash, and the block argument."""
        ops: List[Operand] = []
        keys: List[Operand] = []
        vals: List[Operand] = []
        block_arg = []
        for a in (argl.named_children if argl is not None else []):
            if a.type == "comment":
                continue
            if a.type == "pair":
                keys.append(self.key(a.child_by_field_name("key")))
                vals.append(self.expr(a.child_by_field_name("value")))
            elif a.type in ("splat_argument", "hash_splat_argument"):
                ops.append(self.expr(a.named_children[0] if a.named_children else None))
            elif a.type == "block_argument":
                block_arg.append(a)
            else:
                ops.append(self.expr(a))
        if keys:
            tmp = self.temp()
            self.emit(Build(tmp, "dict", tuple(keys + vals)), jnode(argl))
            self.fn.dict_sizes[tmp] = len(keys)
            ops.append(Var(tmp))
        return ops, block_arg

    def key(self, k) -> Operand:
        if k is None:
            return Const(None)
        if k.type == "hash_key_symbol":
            return Const(text(k))
        return self.expr(k)

    def call(self, e) -> Operand:
        recv_node = e.child_by_field_name("receiver")
        m = e.child_by_field_name("method")
        method = text(m) if m is not None else "call"
        if recv_node is None and method in self.locals and e.child_by_field_name("arguments") is None and \
                e.child_by_field_name("block") is None:
            return Var(method)
        receiver = None
        base = None
        if recv_node is not None:
            receiver = self.expr(recv_node)
            base = const_name(recv_node) or (text(recv_node) if recv_node.type in ("identifier", "self") else None)
        ops, block_args = self.args(e.child_by_field_name("arguments"))
        blk = e.child_by_field_name("block")
        tmp = self.temp()
        if method == "new" and recv_node is not None and const_name(recv_node):
            cname = const_name(recv_node)
            self.emit(Call(tmp, cname, tuple(ops), method="<init>", new=True), jnode(e))
            self.fn.temp_types[tmp] = cname
            return Var(tmp)
        if blk is not None or block_args:
            ops.append(Const(None))                  # the block, as the last argument
        if method == "call" and recv_node is not None and receiver is not None and recv_node.type == "identifier" \
                and text(recv_node) in self.locals:
            self.emit(Call(tmp, text(recv_node), tuple(ops), func=receiver, method="call"), jnode(e))
        else:
            self.emit(Call(tmp, f"{base}.{method}" if base else method, tuple(ops), receiver=receiver, method=method),
                      jnode(e))
        if blk is not None:
            self.block_after(blk, tmp, receiver, method, len(ops) - 1)
        return Var(tmp)

    def block_after(self, blk, dst: str, receiver: Optional[Operand], method: str, k: int):
        """A block passed to a call, lowered after it as code that may run."""
        ps = blk.child_by_field_name("parameters")
        names = _param_names(ps)
        self.locals.update(names)
        body, after = self.block("block"), self.block("after block")
        self.edge(self.cur, body)
        self.edge(self.cur, after)
        self.cur = body
        saved_loops, self.loop_stack = self.loop_stack, [(after, after)]   # next / break leave the block
        try:
            for i, n in enumerate(names):
                tmp = self.temp()
                if method in ELEMENT_BLOCKS and receiver is not None and i == 0:
                    self.emit(LoadSub(tmp, receiver, Var("@each")), jnode(blk))
                elif method in ELEMENT_BLOCKS:
                    self.emit(Assign(tmp, Const(None), quiet=True), jnode(blk))
                else:
                    self.emit(Call(tmp, "@cbarg", (Var(dst), Const(i), Const(k)), method="@cbarg"), jnode(blk))
                self.emit(Assign(n, Var(tmp), label=n, quiet=True), jnode(blk))
            b = blk.child_by_field_name("body")
            if b is not None:
                self.seq(b)
            self.edge(self.cur, after)
        finally:
            self.loop_stack = saved_loops
        self.cur = after

    def expr(self, e) -> Operand:
        if e is None:
            return Const(None)
        t = e.type
        node = jnode(e)
        if t in _SKIP:
            return Const(None)
        if t == "identifier":
            nm = text(e)
            if nm in self.locals:
                return Var(nm)
            tmp = self.temp()
            self.emit(Call(tmp, nm, (), method=nm), node)
            return Var(tmp)
        if t in ("instance_variable", "class_variable"):
            nm = text(e)
            tmp = self.temp()
            self.emit(LoadAttr(tmp, Var("this"), nm, path=f"this.{nm}", env_path=f"this.{nm}"), node)
            return Var(tmp)
        if t == "global_variable":
            return Var(text(e))
        if t in ("constant", "scope_resolution"):
            nm = const_name(e)
            if nm is not None:
                return Var(nm)
            for c in e.named_children:
                self.expr(c)
            return Const(None)
        if t == "self":
            return Var("this")
        if t == "nil":
            return Const(None)
        if t == "true":
            return Const(True)
        if t == "false":
            return Const(False)
        if t == "integer":
            try:
                return Const(int(text(e).replace("_", ""), 0))
            except ValueError:
                return Const(0)
        if t == "float":
            try:
                return Const(float(text(e).replace("_", "")))
            except ValueError:
                return Const(0.0)
        if t in ("rational", "complex", "character"):
            return Const(text(e))
        if t == "regex" and not any(c.type == "interpolation" for c in e.named_children):
            return Const(text(e))                            # as written, /\A[a-z]+\z/i: its escapes mean something
        if t in ("string", "regex"):
            return self.string(e)
        if t == "chained_string":
            parts = [self.expr(c) for c in e.named_children]
            out = parts[0] if parts else Const("")
            for p in parts[1:]:
                tmp = self.temp()
                self.emit(BinOp(tmp, "+", out, p), node)
                out = Var(tmp)
            return out
        if t == "heredoc_beginning":
            return self.heredoc(e)
        if t == "subshell":                         # `ls #{x}`, %x(...)
            cmd = self.string(e)
            tmp = self.temp()
            self.emit(Call(tmp, "`", (cmd,), method="`"), node)
            return Var(tmp)
        if t == "simple_symbol":
            return Const(text(e)[1:])
        if t == "hash_key_symbol":
            return Const(text(e))
        if t == "delimited_symbol":
            v = self.string(e)
            return v
        if t in ("array", "string_array", "symbol_array"):
            parts = []
            for c in e.named_children:
                if c.type == "bare_string":
                    parts.append(self.string(c))
                elif c.type == "bare_symbol":
                    parts.append(Const(text(c)))
                else:
                    parts.append(self.expr(c))
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), node)
            return Var(tmp)
        if t == "hash":
            keys, vals = [], []
            for c in e.named_children:
                if c.type == "pair":
                    keys.append(self.key(c.child_by_field_name("key")))
                    vals.append(self.expr(c.child_by_field_name("value")))
                elif c.type == "hash_splat_argument":
                    vals.append(self.expr(c.named_children[0] if c.named_children else None))
            tmp = self.temp()
            self.emit(Build(tmp, "dict", tuple(keys + vals)), node)
            self.fn.dict_sizes[tmp] = len(keys)
            return Var(tmp)
        if t == "range":
            parts = [self.expr(c) for c in e.named_children]
            tmp = self.temp()
            self.emit(Build(tmp, "list", tuple(parts)), node)
            return Var(tmp)
        if t == "element_reference":
            obj_node = e.child_by_field_name("object")
            obj = self.expr(obj_node)
            idx_nodes = [c for c in e.named_children if obj_node is None or c.id != obj_node.id]
            idx = self.expr(idx_nodes[0]) if idx_nodes else Const(None)
            for extra in idx_nodes[1:]:
                self.expr(extra)
            tmp = self.temp()
            self.emit(LoadSub(tmp, obj, idx), node)
            return Var(tmp)
        if t == "call":
            return self.call(e)
        if t in ("super", "zsuper"):
            ops, _ = self.args(e.child_by_field_name("arguments") if t == "super" else None)
            tmp = self.temp()
            self.emit(Call(tmp, "super", tuple(ops), method="super"), node)
            return Var(tmp)
        if t == "yield":
            argl = next((c for c in e.named_children if c.type == "argument_list"), None)
            ops, _ = self.args(argl)
            tmp = self.temp()
            name = self.block_param or "&block"
            self.emit(Call(tmp, name, tuple(ops), func=Var(name), method="call"), node)
            return Var(tmp)
        if t == "assignment":
            return self.assignment(e)
        if t == "operator_assignment":
            return self.op_assignment(e)
        if t == "binary":
            op = text(e.child_by_field_name("operator"))
            a, b = self.expr(e.child_by_field_name("left")), self.expr(e.child_by_field_name("right"))
            tmp = self.temp()
            if op in _LOGIC:
                self.emit(Build(tmp, "or", (a, b)), node)
            elif op in _CMP:
                self.emit(Compare(tmp, ("==" if op in ("===", "eql?", "equal?") else op,), (a, b)), node)
            else:
                self.emit(BinOp(tmp, op, a, b), node)
            return Var(tmp)
        if t == "unary":
            op_node = e.child_by_field_name("operator")
            op = text(op_node) if op_node is not None else "!"
            v = self.expr(e.child_by_field_name("operand"))
            if op == "defined?":
                return Const(None)
            tmp = self.temp()
            self.emit(UnaryOp(tmp, "not" if op in ("!", "not") else op, v), node)
            return Var(tmp)
        if t == "parenthesized_statements":
            return self.body(list(e.named_children), False)
        if t == "conditional":
            return self.branches(e.child_by_field_name("condition"),
                                 [e.child_by_field_name("consequence"), e.child_by_field_name("alternative")], e)
        if t in ("if", "unless"):
            return self.if_(e)
        if t in ("if_modifier", "unless_modifier"):
            return self.branches(e.child_by_field_name("condition"), [e.child_by_field_name("body"), None], e,
                                 negate=t == "unless_modifier")
        if t in ("while", "until"):
            return self.loop_(e, until=t == "until")
        if t in ("while_modifier", "until_modifier"):
            return self.loop_(e, until=t == "until_modifier", modifier=True)
        if t == "for":
            return self.for_(e)
        if t == "case":
            return self.case(e)
        if t in ("begin", "body_statement"):
            return self.seq(e)
        if t == "rescue_modifier":
            v = self.expr(e.child_by_field_name("body"))
            alt = self.expr(e.child_by_field_name("handler"))
            tmp = self.temp()
            self.emit(Build(tmp, "or", (v, alt)), node)
            return Var(tmp)
        if t == "return":
            argl = next((c for c in e.named_children if c.type == "argument_list"), None)
            vals = [self.expr(c) for c in (argl.named_children if argl is not None else [])]
            if len(vals) > 1:
                tmp = self.temp()
                self.emit(Build(tmp, "list", tuple(vals)), node)
                v: Operand = Var(tmp)
            else:
                v = vals[0] if vals else Const(None)
            self.emit(Return(v), node)
            self.edge(self.cur, self.fn.exit)
            self.dead()
            return Const(None)
        if t in ("break", "next"):
            argl = next((c for c in e.named_children if c.type == "argument_list"), None)
            for c in (argl.named_children if argl is not None else []):
                self.expr(c)
            if self.loop_stack:
                header, after = self.loop_stack[-1]
                self.edge(self.cur, after if t == "break" else header)
            self.dead()
            return Const(None)
        if t in ("redo", "retry"):
            self.dead()
            return Const(None)
        if t in ("lambda", "block", "do_block"):
            return Const(None)                       # a lambda's body is not followed
        if t in ("argument_list", "pattern", "then", "else"):
            v: Operand = Const(None)
            for c in e.named_children:
                v = self.expr(c)
            return v
        for c in e.named_children:                   # anything new: evaluate the parts
            self.expr(c)
        return Const(None)


# -- compilation units -------------------------------------------------------------------------

def _heredocs(n) -> list:
    """The heredoc bodies in ``n``, in order; for a file's top-level code, not those of its definitions."""
    out, stack = [], [n] if n is not None else []
    while stack:
        x = stack.pop()
        if x.type == "heredoc_body":
            out.append(x)
            continue
        if x is not n and n.type == "program" and x.type in ("class", "module", "method", "singleton_method"):
            continue
        stack.extend(reversed(x.named_children))
    return sorted(out, key=lambda b: b.start_byte)


def _yields(n) -> bool:
    stack = [n] if n is not None else []
    while stack:
        x = stack.pop()
        if x.type == "yield":
            return True
        if x.type in ("method", "singleton_method", "class", "module"):
            continue
        stack.extend(x.named_children)
    return False


def _method_params(n) -> Tuple[List[Tuple[str, str]], Optional[str]]:
    """(name, type) per parameter, and the block parameter's name. A method that yields
    without naming its block gets ``&block``."""
    ps = n.child_by_field_name("parameters")
    out: List[Tuple[str, str]] = []
    block = None
    for p in (ps.named_children if ps is not None else []):
        if p.type == "identifier":
            out.append((text(p), ""))
        elif p.type in ("optional_parameter", "splat_parameter", "hash_splat_parameter", "keyword_parameter"):
            nm = p.child_by_field_name("name")
            if nm is not None:
                out.append((text(nm), "[]" if p.type == "splat_parameter" else ""))
        elif p.type == "block_parameter":
            nm = p.child_by_field_name("name")
            block = text(nm) if nm is not None else "&block"
    if block is None and _yields(n.child_by_field_name("body")):
        block = "&block"
    if block is not None:
        out.append((block, "Proc"))
    return out, block


def parse_unit(path: str, source: str) -> JavaUnit:
    tree = parser().parse(source.encode("utf-8"))
    root = tree.root_node
    top = JavaClass(f"{path}#top", f"{path}#top", "file", None, [])
    classes: List[JavaClass] = [top]
    main = JavaMethod("{main}", top, [], None, True, root, lowerer=lower_main)
    top.methods.append(main)

    def add_method(cls: JavaClass, n, static: bool):
        name_node = n.child_by_field_name("name")
        name = text(name_node) if name_node is not None else "?"
        if name == "initialize" and not static:
            name = "<init>"
        params, block = _method_params(n)
        m = JavaMethod(name, cls, params, None, static, n, lowerer=lower_method)
        m.block_param = block
        cls.methods.append(m)

    def walk(body, cls: Optional[JavaClass], prefix: str, static_ctx: bool):
        for c in (body.named_children if body is not None else []):
            t = c.type
            if t in ("class", "module"):
                cn = const_name(c.child_by_field_name("name")) or "?"
                fqn = cn if cn.startswith("::") is False and not prefix else f"{prefix}::{cn}" if prefix else cn
                fqn = fqn.lstrip(":")
                sup = c.child_by_field_name("superclass")
                sup_name = None
                if sup is not None:
                    sn = next((x for x in sup.named_children), None)
                    sup_name = const_name(sn)
                k = JavaClass(fqn.rsplit("::", 1)[-1], fqn, "class" if t == "class" else "module", sup_name, [],
                              outer=cls if cls is not None and cls is not top else None, namespace=prefix)
                classes.append(k)
                walk(c.child_by_field_name("body"), k, fqn, False)
            elif t == "singleton_class" and cls is not None:
                walk(c.child_by_field_name("body"), cls, prefix, True)
            elif t == "method":
                add_method(cls or top, c, static_ctx or cls is None)
            elif t == "singleton_method":
                add_method(cls or top, c, True)
            elif t == "call" and cls is not None and cls is not top:
                m = c.child_by_field_name("method")
                mname = text(m) if m is not None else ""
                argl = c.child_by_field_name("arguments")
                if mname in ("include", "extend", "prepend") and argl is not None:
                    for a in argl.named_children:
                        nm = const_name(a)
                        if nm:
                            cls.interfaces.append(nm)
                elif mname in ("attr_accessor", "attr_reader", "attr_writer") and argl is not None:
                    for a in argl.named_children:
                        if a.type == "simple_symbol":
                            cls.fields.setdefault("@" + text(a)[1:], "")
            elif t in ("body_statement", "begin", "if", "unless") and cls is not None:
                walk(c, cls, prefix, static_ctx)

    walk(root, None, "", False)
    return JavaUnit(path, "", {}, [], classes, source_lines(source), _count_errors(root))


def has_body(m: JavaMethod) -> bool:
    return m.node is not None


def _lower(name: str, body, params: List[str], block: Optional[str], outer) -> FunctionIL:
    local_names: Set[str] = set(params)
    if body is not None:
        _assigned(body, local_names)
    lo = RubyLowerer(name, local_names, _heredocs(outer))
    lo.block_param = block
    if body is not None:
        lo.body(lo.stmts_of(body) if body.type != "program" else
                [c for c in body.named_children if c.type not in ("class", "module", "method", "singleton_method")],
                True)
    return lo.finish()


def lower_method(m: JavaMethod) -> FunctionIL:
    body = m.node.child_by_field_name("body") if m.node is not None else None
    lo_params = [p for p, _ in m.params]
    fn = _lower(f"{m.cls.name}.{m.name}", body, lo_params, getattr(m, "block_param", None), m.node)
    for p, ty in m.params:
        fn.decl_types.setdefault(p, ty or "var")
    return fn


def lower_main(m: JavaMethod) -> FunctionIL:
    return _lower(f"{m.cls.name}.{{main}}", m.node, [], None, m.node)
