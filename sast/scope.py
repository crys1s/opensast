"""Find the function or method that encloses a line, for stable fingerprints.

This is deliberately approximate and language-agnostic: it walks up from the finding to the
nearest line that looks like a definition. A wrong guess only makes a fingerprint less
stable; it never changes what is reported.
"""
from __future__ import annotations

import re
from typing import List

_DEF = re.compile(
    r"""^\s*(?:
        (?:async\s+)?def\s+(?P<py>\w+)                                   # Python, Ruby
      | (?:export\s+)?(?:async\s+)?function\s*\*?\s*(?P<js>\w+)          # JS/TS, PHP
      | (?:public\s+|private\s+|protected\s+|static\s+)*function\s+&?(?P<php>\w+)
      | func\s+(?:\([^)]*\)\s*)?(?P<go>\w+)                              # Go
      | (?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(?P<rs>\w+)   # Rust
      | (?:(?:public|private|protected|internal|static|final|override|virtual|abstract|async|synchronized|partial)\s+)+
        [\w<>\[\],.?\s]*?\s(?P<jv>\w+)\s*\([^;]*$                        # Java / C# / Kotlin methods
      | (?:Public|Private|Protected|Friend)?\s*(?:Shared\s+)?(?:Sub|Function)\s+(?P<vb>\w+)   # VB
    )""", re.X)
# C / C++ definitions start in column 0: `static int parse(char *buf, size_t n) {`
_C_DEF = re.compile(r"^(?!return\b|else\b|case\b)[A-Za-z_][\w\*\s:<>,]*?\b(\w+)\s*\([^;=]*\)\s*(?:const\s*)?\{?\s*$")
_NOT_NAMES = {"if", "for", "while", "switch", "catch", "return", "else", "new", "sizeof", "foreach", "using", "lock"}
MAX_LOOKBACK = 400


def enclosing_scope(lines: List[str], line: int) -> str:
    """Name of the nearest definition at or above `line` (1-based), or "" at module level."""
    start = min(line, len(lines))
    for n in range(start, max(0, start - MAX_LOOKBACK), -1):
        m = _DEF.match(lines[n - 1])
        c = None if m else _C_DEF.match(lines[n - 1])
        if m or c:
            name = next((v for v in m.groupdict().values() if v), "") if m else c.group(1)
            if name and name not in _NOT_NAMES:
                return name
    return ""
