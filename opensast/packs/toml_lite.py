"""A small TOML reader for Python 3.9 and 3.10, which have no ``tomllib``.

OpenSAST has no runtime dependencies, so on Python 3.11+ model packs are read with the
standard library's ``tomllib`` and this module is not used. On older versions it reads
the subset of TOML that model packs use:

* ``# comments`` and blank lines
* ``[table]`` and ``[[array.of.tables]]`` headers (dotted names allowed)
* ``key = value`` with bare or quoted keys (no dotted keys)
* values: basic strings ``"..."`` with escapes, literal strings ``'...'``, integers,
  floats, booleans, and arrays of those, which may span several lines

Anything else (multi-line strings, inline tables, dates) raises ``TOMLError`` with the line
number, so a pack never loads differently on two Python versions; the test suite checks
every shipped pack against ``tomllib``.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple


class TOMLError(ValueError):
    pass


_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
_NUMBER = re.compile(r"[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d+)?")


def loads(text: str) -> Dict[str, Any]:
    return _Parser(text).parse()


class _Parser:
    def __init__(self, text: str):
        self.s = text.replace("\r\n", "\n")
        self.i = 0
        self.line = 1

    # -- helpers -----------------------------------------------------------------------------

    def error(self, msg: str):
        raise TOMLError(f"line {self.line}: {msg}")

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def advance(self, n: int = 1):
        for _ in range(n):
            if self.peek() == "\n":
                self.line += 1
            self.i += 1

    def skip_space(self, newlines: bool = False):
        while True:
            c = self.peek()
            if c in (" ", "\t") or (newlines and c == "\n"):
                self.advance()
            elif c == "#":
                while self.peek() not in ("\n", ""):
                    self.advance()
            else:
                return

    def end_of_line(self):
        self.skip_space()
        if self.peek() not in ("\n", ""):
            self.error(f"unexpected {self.peek()!r} after the value")
        self.advance()

    # -- structure ---------------------------------------------------------------------------

    def parse(self) -> Dict[str, Any]:
        root: Dict[str, Any] = {}
        table = root
        defined = set()
        while True:
            self.skip_space(newlines=True)
            if not self.peek():
                return root
            if self.peek() == "[":
                table = self.header(root, defined)
            else:
                key = self.key()
                self.skip_space()
                if self.peek() != "=":
                    self.error("expected '=' after the key")
                self.advance()
                self.skip_space()
                if key in table:
                    self.error(f"key {key!r} defined twice")
                table[key] = self.value()
                self.end_of_line()

    def header(self, root, defined) -> Dict[str, Any]:
        array = self.s.startswith("[[", self.i)
        self.advance(2 if array else 1)
        self.skip_space()
        names = [self.key()]
        self.skip_space()
        while self.peek() == ".":
            self.advance()
            self.skip_space()
            names.append(self.key())
            self.skip_space()
        close = "]]" if array else "]"
        if not self.s.startswith(close, self.i):
            self.error(f"expected {close!r}")
        self.advance(len(close))
        self.end_of_line()
        node = root
        for name in names[:-1]:
            node = node.setdefault(name, {})
            if isinstance(node, list):
                node = node[-1]
            if not isinstance(node, dict):
                self.error(f"{name!r} is not a table")
        last = names[-1]
        if array:
            items = node.setdefault(last, [])
            if not isinstance(items, list):
                self.error(f"{last!r} is not an array of tables")
            items.append({})
            return items[-1]
        path = tuple(names)
        if path in defined:
            self.error(f"table [{'.'.join(names)}] defined twice")
        defined.add(path)
        table = node.setdefault(last, {})
        if not isinstance(table, dict):
            self.error(f"{last!r} is not a table")
        return table

    def key(self) -> str:
        c = self.peek()
        if c == '"':
            return self.basic_string()
        if c == "'":
            return self.literal_string()
        m = _BARE_KEY.match(self.s, self.i)
        if not m:
            self.error("expected a key")
        self.advance(m.end() - self.i)
        return m.group(0)

    # -- values ------------------------------------------------------------------------------

    def value(self) -> Any:
        c = self.peek()
        if c == '"':
            if self.s.startswith('"""', self.i):
                self.error("multi-line strings are not supported in model packs")
            return self.basic_string()
        if c == "'":
            if self.s.startswith("'''", self.i):
                self.error("multi-line strings are not supported in model packs")
            return self.literal_string()
        if c == "[":
            return self.array()
        if c == "{":
            self.error("inline tables are not supported in model packs; use a [table]")
        for word, val in (("true", True), ("false", False)):
            if self.s.startswith(word, self.i):
                self.advance(len(word))
                return val
        m = _NUMBER.match(self.s, self.i)
        if m and m.group(0):
            self.advance(m.end() - self.i)
            text = m.group(0).replace("_", "")
            return float(text) if any(ch in text for ch in ".eE") else int(text)
        self.error(f"unsupported value starting with {c!r}")

    def array(self) -> List[Any]:
        self.advance()                        # [
        out: List[Any] = []
        while True:
            self.skip_space(newlines=True)
            if self.peek() == "]":
                self.advance()
                return out
            out.append(self.value())
            self.skip_space(newlines=True)
            if self.peek() == ",":
                self.advance()
            elif self.peek() != "]":
                self.error("expected ',' or ']' in an array")

    def basic_string(self) -> str:
        self.advance()                        # "
        out: List[str] = []
        while True:
            c = self.peek()
            if c in ("", "\n"):
                self.error("unterminated string")
            self.advance()
            if c == '"':
                return "".join(out)
            if c != "\\":
                out.append(c)
                continue
            e = self.peek()
            self.advance()
            if e in _ESCAPES:
                out.append(_ESCAPES[e])
            elif e in ("u", "U"):
                n = 4 if e == "u" else 8
                digits = self.s[self.i:self.i + n]
                if not re.fullmatch(r"[0-9A-Fa-f]{%d}" % n, digits):
                    self.error(f"bad \\{e} escape")
                out.append(chr(int(digits, 16)))
                self.advance(n)
            else:
                self.error(f"unknown escape \\{e}")

    def literal_string(self) -> str:
        self.advance()                        # '
        start = self.i
        while self.peek() not in ("'", "\n", ""):
            self.advance()
        if self.peek() != "'":
            self.error("unterminated string")
        text = self.s[start:self.i]
        self.advance()
        return text


def load_file(path: str) -> Tuple[Dict[str, Any], str]:
    """Read a TOML file with tomllib when available; returns (data, reader name)."""
    try:
        import tomllib                       # Python 3.11+
    except ImportError:
        tomllib = None
    with open(path, "rb") as fh:
        raw = fh.read()
    if tomllib is not None:
        try:
            return tomllib.loads(raw.decode("utf-8")), "tomllib"
        except tomllib.TOMLDecodeError as exc:
            raise TOMLError(str(exc)) from None
    return loads(raw.decode("utf-8")), "toml_lite"
