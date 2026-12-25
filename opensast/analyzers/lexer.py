"""A small, length-preserving lexer for C-like and scripting languages.

Regex rules are only reliable if they do not match inside comments or string literals.
``prepare`` returns two views of the source with **identical offsets**:

* ``code``   – comments replaced with spaces, strings intact (for pattern rules that need
               to see string contents, e.g. ``createHash('md5')``)
* ``masked`` – comments *and* string contents replaced with spaces, except interpolated
               expressions such as JS ``${x}``, Ruby ``#{x}`` or PHP ``"$x"`` (for data-flow
               rules, so a variable name inside a plain string is not mistaken for a use)
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import List, Optional, Pattern


@dataclass(frozen=True)
class LexConfig:
    line_comments: tuple = ("//",)
    block_comments: bool = True
    quotes: str = "\"'"
    interpolation: Optional[Pattern] = None     # matched inside double-quoted/template strings
    backslash_escapes: bool = True              # False for VB, where "" is the only escape


def _blank(chars: List[str], start: int, end: int):
    for i in range(start, end):
        if chars[i] != "\n":
            chars[i] = " "


_STARTS: dict = {}


def _starts(cfg: LexConfig):
    """A regex for the next place where a comment or string can start: everything between two such
    places is copied unchanged, so the loop below jumps there instead of stepping one character at a time."""
    key = (cfg.line_comments, cfg.block_comments, cfg.quotes)
    rx = _STARTS.get(key)
    if rx is None:
        alts = (["/\\*"] if cfg.block_comments else []) + [re.escape(c) for c in cfg.line_comments]
        if cfg.quotes:
            alts.append("[" + re.escape(cfg.quotes) + "]")
        rx = _STARTS[key] = re.compile("|".join(alts) if alts else "(?!)")
    return rx


def prepare(src: str, cfg: LexConfig):
    code = list(src)
    masked = list(src)
    i, n = 0, len(src)
    nxt = _starts(cfg).search
    while i < n:
        m = nxt(src, i)
        if m is None:
            break
        i = m.start()
        ch = src[i]
        # comments
        if cfg.block_comments and src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            _blank(code, i, j)
            _blank(masked, i, j)
            i = j
            continue
        lc = next((c for c in cfg.line_comments if src.startswith(c, i)), None)
        if lc is not None:
            j = src.find("\n", i)
            j = n if j == -1 else j
            _blank(code, i, j)
            _blank(masked, i, j)
            i = j
            continue
        # strings
        if ch in cfg.quotes:
            j = i + 1
            while j < n and src[j] != ch:
                if src[j] == "\\" and ch != "`" and cfg.backslash_escapes:
                    j += 1
                elif src[j] == "\n" and ch not in "`":
                    break  # unterminated: stop at end of line
                j += 1
            end = min(j + 1, n)
            body_start, body_end = i + 1, max(i + 1, end - 1)
            _blank(masked, body_start, body_end)
            if cfg.interpolation is not None and ch in "\"`":
                for m in cfg.interpolation.finditer(src, body_start, body_end):
                    for k in range(m.start(), m.end()):
                        masked[k] = src[k]
            i = end
            continue
        i += 1
    return "".join(code), "".join(masked)


class LineIndex:
    def __init__(self, text: str):
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.text = text

    def line_of(self, offset: int) -> int:
        return bisect_right(self.starts, offset)

    def col_of(self, offset: int) -> int:
        return offset - self.starts[self.line_of(offset) - 1] + 1

    def line_text(self, line: int) -> str:
        start = self.starts[line - 1]
        end = self.text.find("\n", start)
        return self.text[start:end if end != -1 else None]


def balanced_args(text: str, open_paren: int, limit: int = 3000) -> str:
    """Return the text between ``text[open_paren] == '('`` and its matching ``)``."""
    depth = 0
    end = min(len(text), open_paren + limit)
    for i in range(open_paren, end):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
    return text[open_paren + 1:end]


def statement_from(text: str, start: int, limit: int = 1500) -> str:
    """Text from ``start`` to the end of the statement (``;`` or a newline at depth 0)."""
    depth = 0
    end = min(len(text), start + limit)
    for i in range(start, end):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return text[start:i]
        elif depth <= 0 and c == ";":
            return text[start:i]
        elif depth <= 0 and c == "\n":
            stripped = text[start:i].rstrip()
            if not stripped.endswith(("+", ".", ",", "(", "||", "&&", "?", ":", "=")):
                return text[start:i]
    return text[start:end]


def split_args(args: str) -> list:
    """Split an argument list on top-level commas: ``a, f(b, c), d`` -> 3 parts."""
    parts, depth, cur = [], 0, []
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


_BLOB = re.compile(r"[\w.\-+/=]{1000,}")


def without_blobs(text: str) -> str:
    """``text`` with runs of 1,000 or more word characters (embedded data, minified names) blanked
    after their first 100, at the same length: no rule needs them, and patterns that start with
    ``\\w*`` take quadratic time on them."""
    return _BLOB.sub(lambda m: m.group(0)[:100] + " " * (len(m.group(0)) - 100), text)
