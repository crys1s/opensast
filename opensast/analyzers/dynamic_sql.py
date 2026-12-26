"""Coverage tier: SQL text built from non-constant parts at a query call (SAST-SQLI-002), Python.

The default tier reports a query only when untrusted data reaches it (SAST-SQLI-001). The coverage
pass (``--profile coverage``) also reports a query whose text is built by concatenation, ``%``,
``.format()`` or an f-string with a non-constant part, whatever that part holds: the shape of
Semgrep's and Bandit's string-built-SQL checks. Findings are low confidence; triage decides.
"""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterable, List, Optional

QUERY_METHODS = {"execute", "executemany", "executescript", "mogrify", "raw", "extra", "fetch", "fetchrow",
                 "fetchval", "fetchall", "run_sql", "query", "exec_driver_sql"}
QUERY_FUNCS = {"text", "read_sql", "read_sql_query", "RawSQL"}
SQL_WORDS = ("select ", "insert ", "update ", "delete ", "replace ", " where ", " from ", "order by", "exec ",
             "call ", "create ", "drop ", "alter ")


def _looks_sql(text: str) -> bool:
    t = " " + text.lower()
    return any(w in t for w in SQL_WORDS)


_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def walk_scope(body: Iterable[ast.stmt]):
    """Every node of these statements, without descending into nested functions and classes."""
    todo = list(body)
    while todo:
        node = todo.pop()
        yield node
        todo.extend(c for c in ast.iter_child_nodes(node) if not isinstance(c, _NESTED))


class _Scope:
    def __init__(self, body: Iterable[ast.stmt]):
        self.assigns: Dict[str, List[ast.AST]] = {}
        for node in walk_scope(body):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.assigns.setdefault(t.id, []).append(node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                self.assigns.setdefault(node.target.id, []).append(node)


def non_constant(node: ast.AST) -> bool:
    """True when an expression reads a variable, a call, an attribute or an item: "a" + "b",
    () and "x" % () are constant."""
    return any(isinstance(n, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.Starred, ast.Await))
               for n in ast.walk(node))


def dynamic(node: ast.AST, scope: _Scope, depth: int = 0) -> Optional[str]:
    """How a SQL string is built from non-constant parts ("concatenation", "f-string" ...), or None."""
    if depth > 6 or node is None:
        return None
    if isinstance(node, ast.JoinedStr):
        lits = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if any(isinstance(v, ast.FormattedValue) and non_constant(v) for v in node.values) and _looks_sql(lits):
            return "an f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        lits = [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        if lits and _looks_sql(" ".join(lits)) and non_constant(node):
            return "concatenation" if isinstance(node.op, ast.Add) else "% formatting"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" and \
            isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str) and \
            _looks_sql(node.func.value.value) and any(non_constant(a) for a in [*node.args, *node.keywords]):
        return ".format()"
    if isinstance(node, ast.Name):
        vals = scope.assigns.get(node.id, [])
        for v in vals:
            if isinstance(v, ast.AugAssign):
                if non_constant(v.value):
                    return "concatenation (+=)"
                continue
            how = dynamic(v, scope, depth + 1)
            if how:
                return how
    return None


# --- text nobody outside the program chose ------------------------------------------------------------
_NUMBER_CALLS = {"int", "float", "len", "round", "abs", "sum", "ord", "bool", "hash", "id"}
_SAME_TEXT = {"str", "repr", "min", "max", "sorted", "list", "tuple", "set", "reversed", "join", "strip", "lstrip", "rstrip", "lower",
              "upper", "format", "title", "encode", "decode", "keys", "values", "items", "copy", "dict", "zip", "enumerate", "ljust"}
_QUOTING = re.compile(r"(?i)^(?:quote|escape|sanitize)_?\w*(?:ident|name|table|column|literal|sql|string)|(?:ident|literal)$|^sql_?(?:string|str|literal|quote|ident)")


class Origins:
    """Whether an expression can hold text from outside: constants, numbers, quoted values (``x.replace("'", "''")``), what
    the program's own command line says, and names and helpers that only hold those, cannot."""

    def __init__(self, tree: ast.Module):
        self.scope_of: Dict[int, tuple] = {}             # id(node) -> (assignments, parameters) of its function
        self.funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.top = self._assigns([s for s in tree.body if not isinstance(s, _NESTED)])
        self.scopes: Dict[int, tuple] = {}
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = fn.args
                names = {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, (a.vararg, a.kwarg))]}
                self.scopes[id(fn)] = scope = (self._assigns(fn.body), names)
                for n in walk_scope(fn.body):
                    self.scope_of[id(n)] = scope
        self.busy: set = set()

    @staticmethod
    def _assigns(body) -> Dict[str, list]:
        out: Dict[str, list] = {}
        for n in walk_scope(body):
            pairs = []
            if isinstance(n, ast.Assign):
                pairs = [(t, n.value) for t in n.targets]
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
                pairs = [(n.target, n.value)]
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                pairs = [(n.target, n.iter)]
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                pairs = [(n.optional_vars, n.context_expr)]
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and \
                    n.func.attr in ("append", "extend", "insert", "add", "update"):
                pairs = [(n.func.value, a) for a in n.args]
            for t, v in pairs:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name):
                        out.setdefault(x.id, []).append(v)
        return out

    def own(self, node: ast.AST, scope=None, depth: int = 0) -> bool:
        """True when nothing in ``node`` can hold text somebody outside chose."""
        if node is None:
            return True
        if depth > 12:
            return False
        scope = scope if scope is not None else self.scope_of.get(id(node), (self.top, set()))
        ok = lambda n: self.own(n, scope, depth + 1)                                        # noqa: E731
        if isinstance(node, (ast.Constant, ast.Compare)):
            return True
        if isinstance(node, ast.JoinedStr):
            return all(ok(v.value) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Sub, ast.Div, ast.FloorDiv, ast.Pow)):
                return True                              # numbers
            if isinstance(node.op, ast.Mult):
                return ok(node.left) or ok(node.right) if not isinstance(node.left, ast.Constant) else True
            return ok(node.left) and ok(node.right)
        if isinstance(node, ast.IfExp):
            return ok(node.body) and ok(node.orelse)
        if isinstance(node, ast.BoolOp):
            return all(ok(v) for v in node.values)
        if isinstance(node, ast.UnaryOp):
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(ok(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(ok(v) for v in [*node.keys, *node.values])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return ok(node.elt)
        if isinstance(node, (ast.Starred, ast.Await)):
            return ok(node.value)
        if isinstance(node, ast.Subscript):
            return ok(node.value)
        if isinstance(node, ast.Name):
            return self._name(node.id, scope, depth)
        if isinstance(node, ast.Attribute):
            if node.attr.isupper() or self._command_line(node.value, scope):
                return True
            return isinstance(node.value, ast.Name) and node.attr in ("name", "stem", "parent") and ok(node.value)
        if isinstance(node, ast.Call):
            return self._call(node, scope, depth, ok)
        return False

    def _name(self, name: str, scope, depth: int) -> bool:
        assigns, params = scope
        if name in params:
            return False
        key = (id(assigns), name)
        if key in self.busy:
            return True                                  # total = total + part: decided by the other parts
        self.busy.add(key)
        try:
            if name in assigns:
                return all(self.own(v, scope, depth + 1) for v in assigns[name])
            if name in self.top and assigns is not self.top:
                return all(self.own(v, (self.top, set()), depth + 1) for v in self.top[name])
        finally:
            self.busy.discard(key)
        return name.isupper()                            # a constant of another module

    def _command_line(self, node, scope) -> bool:
        """``args`` of ``args = parser.parse_args()``: the operator runs the script with their own rights."""
        vals = scope[0].get(node.id) or self.top.get(node.id) if isinstance(node, ast.Name) and node.id not in scope[1] else None
        return bool(vals) and all(isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and
                                  v.func.attr in ("parse_args", "parse_known_args") for v in vals)

    def _call(self, node: ast.Call, scope, depth: int, ok) -> bool:
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
        if name in _NUMBER_CALLS or isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "math":
            return True
        if name == "replace" and len(node.args) == 2 and isinstance(node.args[0], ast.Constant) and \
                isinstance(node.args[1], ast.Constant) and (node.args[0].value, node.args[1].value) in (("'", "''"), ('"', '""')):
            return True                                  # the quote is doubled: it stays inside its literal
        if _QUOTING.search(name) and name not in self.funcs:
            return True                                  # a library's: quote_ident(name). One written here is read below
        if name in _SAME_TEXT or name == "replace":
            recv = ok(f.value) if isinstance(f, ast.Attribute) else True
            return recv and all(ok(a) for a in node.args) and all(ok(k.value) for k in node.keywords)
        fn = self.funcs.get(name) if isinstance(f, ast.Name) else None
        if fn is not None and id(fn) not in self.busy:
            self.busy.add(id(fn))
            try:
                rets = [n.value for n in walk_scope(fn.body) if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None]
                return bool(rets) and all(self.own(r, self.scopes[id(fn)], depth + 1) for r in rets)
            finally:
                self.busy.discard(id(fn))
        return False


def query_arg(c: ast.Call) -> Optional[ast.AST]:
    f = c.func
    name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
    if name not in QUERY_METHODS and name not in QUERY_FUNCS:
        return None
    if name == "extra":
        for k in c.keywords:
            if k.arg in ("where", "select", "tables"):
                return k.value
        return None
    for k in c.keywords:
        if k.arg in ("sql", "query", "statement", "operation"):
            return k.value
    return c.args[0] if c.args else None


def scan_module(path: str, tree: ast.Module, lines: List[str]):
    """(line, column, how, snippet) of each string-built query call in a module."""
    out = []
    top = [st for st in tree.body if not isinstance(st, _NESTED)]
    scopes = [(top, _Scope(top))]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes.append((node.body, _Scope(node.body)))
    seen = set()
    for body, scope in scopes:
        for node in walk_scope(body):
            if not isinstance(node, ast.Call) or id(node) in seen:
                continue
            arg = query_arg(node)
            how = dynamic(arg, scope) if arg is not None else None
            if how:
                seen.add(id(node))
                snippet = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
                out.append((node.lineno, node.col_offset + 1, how, snippet))
    return out
