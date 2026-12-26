"""Which text must be in a file before a pattern can match there.

Several hundred patterns run over every file, and most of them cannot match in most files. ``needs(pattern)`` reads the
parsed pattern and returns strings of which at least one is part of every match; looking for those is far cheaper than
running the pattern. When nothing certain can be said it returns None and the pattern always runs.
"""
from __future__ import annotations

import re
from typing import Dict, FrozenSet, Optional

try:
    from re import _constants as C, _parser as P           # Python 3.11 and later
except ImportError:                                        # pragma: no cover
    import sre_constants as C
    import sre_parse as P

SHORTEST, MOST = 3, 24
_CACHE: Dict["re.Pattern", Optional[FrozenSet[str]]] = {}


def _better(a: Optional[frozenset], b: Optional[frozenset]) -> Optional[frozenset]:
    """The more telling of two requirements that both hold."""
    if a is None or b is None:
        return a or b
    return max(a, b, key=lambda s: (min(map(len, s)), -len(s)))


def _of(items) -> Optional[frozenset]:
    best, run = None, ""

    def close():
        nonlocal best, run
        if len(run) >= SHORTEST:
            best = _better(best, frozenset((run,)))
        run = ""

    for op, arg in items:
        if op is C.LITERAL and arg < 128:
            run += chr(arg).lower()
            continue
        close()
        found = None
        if op is C.SUBPATTERN:
            found = _of(arg[3])
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT) or op is getattr(C, "POSSESSIVE_REPEAT", None):
            found = _of(arg[2]) if arg[0] >= 1 else None
        elif op is getattr(C, "ATOMIC_GROUP", None):
            found = _of(arg)
        elif op is C.ASSERT:                               # (?=...) and (?<=...): elsewhere in the text, but in it
            found = _of(arg[1])
        elif op is C.BRANCH:
            parts = [_of(p) for p in arg[1]]
            if all(parts):
                found = frozenset().union(*parts)
                found = found if len(found) <= MOST else None
        best = _better(best, found)
    close()
    return best


def needs(pattern: "re.Pattern") -> Optional[FrozenSet[str]]:
    """Lower-case strings, one of which is in every text this pattern matches; None when that is not known."""
    if pattern not in _CACHE:
        try:
            _CACHE[pattern] = _of(P.parse(pattern.pattern, pattern.flags & ~re.DEBUG))
        except (re.error, RecursionError, ValueError, TypeError):
            _CACHE[pattern] = None
    return _CACHE[pattern]


def lowered(text: str) -> str:
    """``text`` the way ``possible`` wants it. Two letters that ``re.IGNORECASE`` treats as s and i are written so."""
    low = text.lower()
    return low if low.isascii() else low.replace("\u017f", "s").replace("\u0131", "i")


def possible(pattern: "re.Pattern", low: str) -> bool:
    """False when ``pattern`` certainly matches nowhere in the text whose ``lowered`` form is ``low``."""
    must = needs(pattern)
    return must is None or any(m in low for m in must)
