"""A shell command or an SQL value put together from a parameter of the function around it.

``const branch = (folder) => execSync(`git -C "${folder}" branch`)``: the data-flow engines report this once they see outside data
arrive. In a library, or behind a dispatcher they cannot follow, they never do, and the function is still unsafe for whoever calls
it. Only direct building in the call counts, and only from a parameter: a constant or a table name is no finding, and neither is a
value that was quoted or made a number (SAST-CMDI-002, SAST-SQLI-002; Python has its own check on the syntax
tree). The SQL form is part of --profile coverage, like Python's."""
from __future__ import annotations

import re
from typing import List, Set

from .. import rules
from ..models import Confidence, Finding
from .generic_analyzer import GenericAnalyzer
from .lexer import LineIndex, balanced_args, split_args

LANGS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".cs", ".php")
_WORTH_READING = re.compile(r"\b(?:exec\w*|spawn\w*|system|passthru|p?open|Process\w*|query\w*|Execute\w*|createQuery|prepare\w*)\s*\(", re.I)
_MADE_SAFE = re.compile(r"escape|quote|parseInt|parseFloat|\bNumber\(|Integer|Long\.|intval|\(int\)|encodeURI|sanitiz|prepare\(|placeholder", re.I)
# files that only the project's own developers run
_BUILD = re.compile(r"(?:^|/)(?:scripts?|build|ci|\.github|tasks|release|dev|benchmarks?|migrations?)/|(?:^|/)(?:gulp|webpack|rollup|vite)[\w.]*\.[cm]?[jt]s$", re.I)
_HEAD = re.compile(r"(\b\w+)?\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*(?::\s*[^={;]+?)?\s*(?:=>|\{|throws\b[^{;]*\{)")
_NOT_A_FUNCTION = frozenset("if for while catch switch foreach using lock synchronized elseif".split())
# `${x}`, "..." + x, "... $x ...", '...' . $x; the text before it tells a value from a table name
_PIECE = re.compile(r"\$\{([A-Za-z_$][\w$]*)[^{}]*\}|['\"`]\s*[+.]\s*\$?([A-Za-z_][\w$]*)|\{?\$([A-Za-z_]\w*)")
_VALUE_BEFORE = re.compile(r"(?:=|<|>|\blike|\bin\s*\(|\bvalues\s*\()\s*['\"%`\s]*(?:[+.]\s*)?$", re.I)
_SQL = re.compile(r"\b(?:select|insert|update|delete)\b", re.I)


def _params(lines: List[str], line: int) -> Set[str]:
    heads = [m for m in _HEAD.finditer("\n".join(lines[max(0, line - 70):line])) if (m.group(1) or "") not in _NOT_A_FUNCTION]
    return set(re.findall(r"[A-Za-z_]\w*", heads[-1].group(2))) if heads else set()


def find(rel: str, text: str, spec) -> List[Finding]:
    if not rel.lower().endswith(LANGS) or _BUILD.search(rel) or not _WORTH_READING.search(text):
        return []
    code, masked = GenericAnalyzer(spec).views(text)
    idx, lines, out = LineIndex(text), text.split("\n"), []
    for sink in spec.sinks:
        if sink.fallback not in ("SAST-CMDI-002", "SAST-SQLI-002") or sink.kind != "call":
            continue
        for m in sink.pattern.finditer(masked):
            args = balanced_args(masked, m.end() - 1)
            first = code[m.end():m.end() + len(split_args(args)[0])] if args else ""
            if not re.search(r"['\"`]", first) or _MADE_SAFE.search(first):
                continue
            sql = sink.fallback == "SAST-SQLI-002"
            if sql and not _SQL.search(first):
                continue
            names = {next(g for g in p.groups() if g) for p in _PIECE.finditer(first)
                     if not sql or _VALUE_BEFORE.search(first[:p.start()] + ("'" if p.group(2) else ""))}
            line = idx.line_of(m.start())
            hit = sorted(names & _params(lines, line)) if names else []
            if hit:
                rule = rules.get(sink.fallback)
                out.append(Finding(rule, rel, line, idx.col_of(m.start()),
                                   f"The parameter '{hit[0]}' is put into the text of {sink.label}; whoever calls this function with outside "
                                   f"data lets it change the {'query' if sql else 'command'}.",
                                   idx.line_text(line).strip(), rule.severity, Confidence.LOW if sql else Confidence.MEDIUM,
                                   extra={"tier": "coverage"} if sql else {}))
    return out
