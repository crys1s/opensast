"""Pattern rules for non-Python languages, and the retired regex taint engine.

The scanner runs only the pattern rules (``analyze``): weak ciphers, cookie flags and the like, beside
the parser-based engines. The taint tracking below (``analyze_taint``) is **deprecated and no scan
calls it** (24 December 2026). It stays with the rule tables in ``languages.py`` as the reference for
porting Rust, VB.NET, Web Forms, Scala, Groovy, JSP, Razor, ERB, Vue and Svelte to the main engine;
remove both when that is done.

There is no full parser here; instead each language gets a :class:`LangSpec` of regular
expressions, applied to a comment-free, string-masked view of the file (see ``lexer``).
Data flow is tracked through simple assignments in source order:

* a variable assigned from a *source* (``req.query``, ``$_GET``, ``r.FormValue``...) is tainted,
* a variable assigned from an expression mentioning a tainted variable is tainted,
* a *sanitiser* in the expression removes or narrows the taint,
* re-assigning a variable to clean data removes its taint,
* the variable environment is reset at function boundaries the spec can recognise.

When a sink's arguments mention a source or a tainted variable a high-severity taint
finding is reported with its trace. If they are merely built dynamically (concatenation,
interpolation) a lower-confidence "fallback" finding is reported instead.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Pattern, Tuple

from .. import rules
from ..models import Confidence, Finding, Severity, TraceStep
from .lexer import LexConfig, LineIndex, balanced_args, prepare, split_args, statement_from
from .prefilter import lowered, possible


SQL_KEYWORDS = re.compile(r"\b(select|insert|update|delete|where|from|values|drop|union)\b", re.I)


@dataclass(frozen=True)
class Sink:
    pattern: Pattern
    category: str
    label: str
    kind: str = "call"                 # call: (args) | stmt: rest of statement | index: [expr]
                                       # | receiver: the expression the method is called on
    # category "none" marks an entry that only propagates taint (see taints_first_arg)
    fallback: Optional[str] = None     # rule id when args are dynamic but not tainted
    require: Optional[Pattern] = None  # args must also match this for a taint finding
    arg: Optional[int] = None          # only this argument matters (e.g. the SQL text, not bound params)
    taints_first_arg: bool = False     # C-style out-parameter: strcpy(dst, src) taints dst


@dataclass(frozen=True)
class PatternRule:
    pattern: Pattern
    rule_id: str
    message: str
    confidence: Confidence = Confidence.HIGH
    severity: Optional[Severity] = None
    unless: Optional[Pattern] = None   # skip the whole file if this matches anywhere
    view: Optional[str] = None         # "code" or "masked"; default: decided from the regex


@dataclass(frozen=True)
class TypedSink:
    """A sink on any variable declared with one of `types` (a local type-resolution step).

    `methods` is a regex alternation of method names; `names` lists receiver names that are
    always accepted (the old name-based heuristic), so resolution only ever adds matches.
    """
    types: str
    methods: str
    category: str
    label: str
    names: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Sanitizer:
    pattern: Pattern
    categories: frozenset             # empty = sanitises everything


@dataclass
class LangSpec:
    name: str
    extensions: Tuple[str, ...]
    lex: LexConfig
    sources: List[Tuple[Pattern, str]]
    sinks: List[Sink]
    sanitizers: List[Sanitizer]
    patterns: List[PatternRule]
    assignments: List[Pattern]
    dynamic: Pattern                   # "this argument is built from pieces"
    # (regex with a 'name' group, label) - e.g. annotated controller parameters
    param_sources: List[Tuple[Pattern, str]] = field(default_factory=list)
    scope_reset: Optional[Pattern] = None
    local_sources: List[Tuple[Pattern, str]] = field(default_factory=list)  # argv, stdin, ...
    local_by_default: bool = False
    ident: str = r"[A-Za-z_$][\w$]*"
    # text before a pattern match that means "this is a declaration", e.g. `extern char *strtok(`
    decl_prefix: Optional[Pattern] = None
    # package prefixes blanked before matching, so `new java.io.File(` is seen as `new File(`
    qualified_prefix: Optional[Pattern] = None
    # sinks found through declared receiver types: XPath xp = ...; xp.evaluate(...)
    typed_sinks: List["TypedSink"] = field(default_factory=list)


@dataclass
class VarTaint:
    label: str
    steps: List[TraceStep]
    sanitized: frozenset = frozenset()
    numeric: bool = False              # converted to a number: only size/count/index sinks still care


_CLOSURE_HEAD = re.compile(r"(?:\)|=>|->|\|)\s*$|\bfunc\b[^{};]*$|\bdo\s*(?:\|[^|]*\|)?\s*$")


def _closure_ranges(text: str) -> List[Tuple[int, int]]:
    """Bodies of function literals inside an expression (`func(w, r) {...}`, `(req) => {...}`).

    Code inside a callback runs later, with its own inputs, so a request read there does not
    taint the variable the callback is assigned to (e.g. ``ts := httptest.NewServer(...)``).
    """
    out = []
    i = text.find("{")
    while i != -1:
        if _CLOSURE_HEAD.search(text[max(0, i - 200):i]):
            depth, j = 0, i
            while j < len(text):
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            out.append((i + 1, j))
            i = text.find("{", j + 1)
        else:
            i = text.find("{", i + 1)
    return out


def _blank_ranges(text: str, ranges) -> str:
    chars = list(text)
    for a, b in ranges:
        for k in range(a, min(b, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def _matching_bracket(text: str, open_pos: int) -> str:
    depth = 0
    for i in range(open_pos, min(len(text), open_pos + 2000)):
        ch = text[i]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        elif ch in ";{}":
            break
    return ""


def _typed_sinks(spec: LangSpec, masked: str) -> List[Sink]:
    out = []
    for ts in spec.typed_sinks:
        names = set(ts.names)
        decl = re.compile(r"\b(?:" + ts.types + r")(?:<[^>;]*>)?\s+(\w+)\s*[=;,)]")
        names.update(m.group(1) for m in decl.finditer(masked))
        if names:
            alt = "|".join(sorted(re.escape(n) for n in names))
            out.append(Sink(re.compile(r"\b(?:" + alt + r")\.(?:" + ts.methods + r")\s*\("), ts.category, ts.label))
    return out


class GenericAnalyzer:
    def __init__(self, spec: LangSpec, local_sources: bool = False):
        self.spec = spec
        self.sources = list(spec.sources)
        if local_sources or spec.local_by_default:
            self.sources += spec.local_sources

    def views(self, src: str) -> Tuple[str, str]:
        """The code without comments, and the same with string contents masked."""
        spec = self.spec
        code, masked = prepare(src, spec.lex)
        if spec.qualified_prefix is not None:
            spans = [m.span() for m in spec.qualified_prefix.finditer(masked)]
            if spans:
                code, masked = _blank_ranges(code, spans), _blank_ranges(masked, spans)
        return code, masked

    def analyze_taint(self, path: str, src: str) -> List[Finding]:
        """Deprecated: the regex taint engine. Not called by any scan."""
        spec = self.spec
        code, masked = self.views(src)
        idx = LineIndex(src)
        findings: List[Finding] = []

        events = []  # (offset, order, kind, payload)
        for rx in spec.assignments:
            for m in rx.finditer(masked):
                events.append((m.start(), 1, "assign", m))
        for sink in list(spec.sinks) + _typed_sinks(spec, masked):
            for m in sink.pattern.finditer(masked):
                events.append((m.start(), 2, "sink", (sink, m)))
        for rx, label in spec.param_sources:
            for m in rx.finditer(masked):
                events.append((m.start(), 0, "param", (m, label)))
        if spec.scope_reset is not None:
            for m in spec.scope_reset.finditer(masked):
                events.append((m.start(), -1, "reset", m))
        events.sort(key=lambda e: (e[0], e[1]))

        env: Dict[str, VarTaint] = {}

        def step(offset: int, msg: str) -> TraceStep:
            return TraceStep(path, idx.line_of(offset), idx.col_of(offset), msg)

        def evaluate(text: str, offset: int) -> Optional[VarTaint]:
            found: Optional[VarTaint] = None
            # Sources are matched on the unmasked code so they can look at keys such as
            # $_SERVER['HTTP_HOST'], but a match that starts inside a string literal is ignored.
            code_text = code[offset:offset + len(text)]
            if "{" in text:
                ranges = _closure_ranges(text)
                if ranges:
                    text, code_text = _blank_ranges(text, ranges), _blank_ranges(code_text, ranges)
            for rx, label in self.sources:
                for m in rx.finditer(code_text):
                    pos = offset + m.start()
                    if masked[pos] == code[pos]:
                        found = VarTaint(label, [step(pos, f"source: {label}")])
                        break
                if found:
                    break
            if found is None:
                for name, vt in env.items():
                    if re.search(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", text):
                        found = VarTaint(vt.label, list(vt.steps), vt.sanitized, vt.numeric)
                        break
            if found is None:
                return None
            for san in spec.sanitizers:
                if san.pattern.search(text):
                    if not san.categories:
                        # int()/parseInt() etc. neutralise strings, but a huge number is still a
                        # problem for allocation sizes, loop counts and array indexes
                        found.numeric = True
                        continue
                    found.sanitized = found.sanitized | san.categories
            return found

        for offset, _, kind, payload in events:
            if kind == "reset":
                env.clear()
            elif kind == "param":
                m, label = payload
                name = m.group("name")
                label = label.format(name=name)
                env[name] = VarTaint(label, [step(m.start("name"), f"source: {label}")])
            elif kind == "assign":
                m = payload
                rhs_start = m.start("rhs")
                rhs = statement_from(masked, rhs_start)
                t = evaluate(rhs, rhs_start)
                op = m.groupdict().get("op") or "="
                for raw in re.split(r"\s*,\s*", m.group("lhs").strip()):
                    # `{ id: userId = 1, ...rest }` destructuring binds userId and rest
                    name = raw.split(":", 1)[1] if ":" in raw else raw
                    name = name.split("=")[0].strip().lstrip(".")
                    if not name or not re.fullmatch(r"[$\w.]+", name) or name in ("_",):
                        continue
                    if t is not None:
                        env[name] = VarTaint(t.label, t.steps + [step(m.start("lhs"), f"assigned to '{name}'")],
                                             t.sanitized, t.numeric)
                    elif op in ("=", ":=") and name in env:
                        del env[name]
            elif kind == "sink":
                sink, m = payload
                if sink.kind == "call":
                    args_masked = balanced_args(masked, m.end() - 1)
                elif sink.kind == "index":
                    args_masked = _matching_bracket(masked, m.end() - 1)
                elif sink.kind == "receiver":            # params[:type].classify.constantize
                    j = m.start()
                    while j > 0 and (masked[j - 1].isalnum() or masked[j - 1] in "_.[]:@?!\"' "):
                        if masked[j - 1] == " " and not masked[j - 2:j - 1] in (",", "["):
                            break
                        j -= 1
                    args_masked = masked[j:m.start()]
                else:
                    args_masked = statement_from(masked, m.end())
                arg_offset = m.start() - len(args_masked) if sink.kind == "receiver" else m.end()
                if sink.arg is not None:
                    pm = split_args(args_masked)
                    arg_offset += sum(len(x) + 1 for x in pm[:sink.arg])
                    args_masked = pm[sink.arg] if sink.arg < len(pm) else ""
                # the code view has the same layout, so slice it by the masked boundaries
                # (commas and brackets inside string literals must not split arguments)
                args_code = code[arg_offset:arg_offset + len(args_masked)]
                t = evaluate(args_masked, arg_offset)
                if t is not None and t.numeric and sink.category not in rules.NUMERIC_SINKS \
                        and sink.category != "none":
                    t = None
                if sink.taints_first_arg and t is not None:
                    dst = split_args(balanced_args(masked, m.end() - 1))[0].strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", dst):
                        env[dst] = VarTaint(t.label, t.steps + [step(m.start(), f"copied into '{dst}'")], t.sanitized)
                line = idx.line_of(m.start())
                snippet = idx.line_text(line).strip()
                if spec.decl_prefix is not None and spec.decl_prefix.search(code[idx.starts[line - 1]:m.start()]):
                    continue
                if sink.category == "none":
                    continue  # propagation-only entry
                if t is not None and sink.category not in t.sanitized and \
                        (sink.require is None or sink.require.search(args_code)):
                    rule = rules.get(rules.TAINT_RULE_FOR[sink.category])
                    trace = t.steps + [step(m.start(), f"sink: {sink.label}")]
                    direct = len(t.steps) == 1
                    findings.append(Finding(
                        rule, path, line, idx.col_of(m.start()),
                        f"{t.label} (line {t.steps[0].line}) flows into {sink.label} without sanitisation.",
                        snippet, rule.severity, Confidence.HIGH if direct or len(t.steps) <= 3 else Confidence.MEDIUM,
                        trace=trace))
                elif sink.fallback and t is None and spec.dynamic.search(args_code) and \
                        (sink.category != "sql" or SQL_KEYWORDS.search(args_code)):
                    rule = rules.get(sink.fallback)
                    findings.append(Finding(
                        rule, path, line, idx.col_of(m.start()),
                        f"{sink.label} is called with a dynamically built argument.",
                        snippet, rule.severity, Confidence.LOW if sink.category != "sql" else Confidence.MEDIUM))

        return findings

    def analyze(self, path: str, src: str) -> List[Finding]:
        """The language's pattern rules."""
        spec = self.spec
        code, masked = self.views(src)
        idx = LineIndex(src)
        findings: List[Finding] = []
        low = {"code": lowered(code), "masked": lowered(masked)}
        for pr in spec.patterns:
            # A rule that mentions a quote needs to see string contents; every other rule runs
            # on the masked view so that e.g. "never call eval()" in a string is not a hit.
            needs_strings = any(q in pr.pattern.pattern for q in "\"'`")
            name = pr.view if pr.view in low else "code" if needs_strings else "masked"
            if not possible(pr.pattern, low[name]) or pr.unless is not None and pr.unless.search(code):
                continue
            view = code if name == "code" else masked
            for m in pr.pattern.finditer(view):
                at = m.start("at") if "at" in pr.pattern.groupindex and m.group("at") is not None else m.start()
                line = idx.line_of(at)
                if spec.decl_prefix is not None and \
                        spec.decl_prefix.search(code[idx.starts[line - 1]:m.start()]):
                    continue
                rule = rules.get(pr.rule_id)
                findings.append(Finding(rule, path, line, idx.col_of(at), pr.message,
                                        idx.line_text(line).strip(), pr.severity or rule.severity,
                                        pr.confidence))
        return findings
