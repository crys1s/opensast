"""Coverage tier: SQL text built from non-constant parts at a query call (SAST-SQLI-002), Python.

The default tier reports a query only when untrusted data reaches it (SAST-SQLI-001). The coverage
pass (``--profile coverage``) also reports a query whose text is built by concatenation, ``%``,
``.format()`` or an f-string with a non-constant part, whatever that part holds: the shape of
Semgrep's and Bandit's string-built-SQL checks. Findings are low confidence; triage decides.
"""
from __future__ import annotations

import ast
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
