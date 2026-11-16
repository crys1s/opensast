"""The agent's tools: read-only, answered by the engine's data, jailed to the repository root.

Every path goes through ``TriageWorkspace.resolve``: it must stay under the scan root after
symlinks are resolved (``../``, absolute paths and links out are refused), files that usually hold
credentials and the ``send_paths_exclude`` globs are refused, and lines where a secret was found
are withheld. Each tool's output is capped at about 1.5k tokens.

* ``read_file``: at most 120 lines, line-numbered.
* ``callers``: up to 10 call sites of a function, with the argument text at each.
* ``callees``: the project functions a function calls.
* ``inspect_symbol``: a function's definition, parameters, annotations and engine summary.
* ``route_guards``: the route inventory's method, path, guards and global middleware.
* ``find_sanitiser``: on the trace's path, the pack sanitisers, casts, comparisons and guards
  that mention the variable.
* ``find_definition``: where a symbol is defined, with its body (code triage only).

``callers``, ``callees``, ``inspect_symbol`` and ``find_definition`` answer from the engine's facts
(``opensast.facts``: its call graph and summaries) when the scan recorded them for the language.
Otherwise they search by name, and every such answer says it is a name match only.
"""
from __future__ import annotations

import fnmatch
import os
import re
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple

from ..review.workspace import Workspace

MAX_READ = 120
MAX_CHARS = 6000
MAX_CALLERS = 10
CODE_EXTS = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".java", ".kt", ".scala", ".cs",
             ".php", ".phtml", ".inc", ".go", ".rb", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift", ".vue", ".svelte")
CASTS = re.compile(r"\b(?:int|float|bool|Decimal|uuid\.UUID|UUID|Integer\.parseInt|Integer\.valueOf|Long\.parseLong|"
                   r"Long\.valueOf|Double\.parseDouble|parseInt|parseFloat|Number|intval|floatval|filter_var|"
                   r"Convert\.ToInt\d*|int\.Parse|int\.TryParse|long\.Parse|Guid\.Parse|strconv\.Atoi|strconv\.ParseInt|"
                   r"atoi|strtol)\s*\(|\(\s*int\s*\)|\bas\s+int\b|\.to_i\b")
CHECKS = re.compile(r"\bin\s*[\[({]|\bnot\s+in\b|[!=]==?|\.includes\(|\.contains\(|\.containsKey\(|\bstartswith\(|"
                    r"\bstartsWith\(|\bendswith\(|\bmatch(?:es)?\(|\bfullmatch\(|\bre\.(?:match|fullmatch|search)\(|"
                    r"\bpreg_match\(|\bin_array\(|\bisdigit\(|\bisalnum\(|\ballow|\bwhitelist|\bvalid|\bif\b")
ESCAPES = re.compile(r"escape|quote|encode|sanitiz|sanitis|clean|secure_filename|realpath|normpath|abspath|basename|"
                     r"getCanonical|normalize|htmlspecialchars|bleach|markupsafe|DOMPurify|prepare|bind|"
                     r"parameter|placeholder|\?\s*[,)]|%s", re.I)


class TriageWorkspace(Workspace):
    """The review workspace plus the ``send_paths_exclude`` path globs."""

    def __init__(self, root: str, secret_lines=(), path_excludes: Sequence[str] = ()):
        super().__init__(root, secret_lines)
        self.path_excludes = tuple(path_excludes)

    def excluded(self, rel: str) -> bool:
        rel = rel.replace("\\", "/")
        name = rel.rsplit("/", 1)[-1]
        for pat in self.path_excludes:
            if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch("/" + rel, pat) or fnmatch.fnmatch(name, pat):
                return True
        return False

    def resolve(self, rel: str) -> Tuple[Optional[str], str]:
        if rel and (os.path.isabs(rel) or re.match(r"^[A-Za-z]:", rel) or rel.startswith(("\\\\", "//"))):
            return None, "absolute paths are not allowed; give a path relative to the repository root"
        full, relpath = super().resolve(rel)
        if full is not None and self.excluded(relpath):
            return None, "excluded from what is sent to the model (send_paths_exclude)"
        return full, relpath

    def files(self, glob: Optional[str] = None):
        for rel in super().files(glob):
            full = os.path.join(self.root, rel)
            if os.path.islink(full):
                if self.resolve(rel)[0] is None:
                    continue
            if not self.excluded(rel):
                yield rel


def _cap(text: str) -> str:
    return text if len(text) <= MAX_CHARS else text[:MAX_CHARS] + "\n(output truncated)"


def _args_at(line: str, start: int) -> str:
    """The text between the parentheses that open at ``start`` (on this line)."""
    depth, out = 0, []
    for ch in line[start:]:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        if depth >= 1:
            out.append(ch)
    return "".join(out).strip()[:200]


def _definition_patterns(name: str) -> List[re.Pattern]:
    n = re.escape(name)
    return [re.compile(rf"^\s*(?:async\s+)?def\s+{n}\s*\("),
            re.compile(rf"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+{n}\s*\("),
            re.compile(rf"^\s*(?:export\s+)?(?:const|let|var)\s+{n}\s*=\s*(?:async\s*)?(?:function|\(|[\w$]+\s*=>)"),
            re.compile(rf"^\s*(?:static\s+|async\s+|public\s+|private\s+|protected\s+)*{n}\s*\([^)]*\)\s*\{{"),
            re.compile(rf"^\s*func\s+(?:\([^)]*\)\s*)?{n}\s*\("),
            re.compile(rf"^\s*(?:public|private|protected|internal|static|final|abstract|virtual|override|async|"
                       rf"synchronized|\s)*[\w<>\[\],.?]+\s+{n}\s*\([^;]*$"),
            re.compile(rf"^\s*(?:public\s+|private\s+|protected\s+|static\s+)*function\s+&?{n}\s*\("),
            re.compile(rf"^\s*(?:class|interface|struct|module)\s+{n}\b"),
            re.compile(rf"^\s*def\s+(?:self\.)?{n}\b")]


@lru_cache(maxsize=8)
def _sanitiser_names(language: str) -> frozenset:
    names = set()
    try:
        if language == "python":
            from .. import packs
            m = packs.default()
            names |= {n.rsplit(".", 1)[-1] for n in list(m.SANITIZERS) + list(m.SANITIZE_ALL)}
        elif language in ("java", "csharp", "go", "c"):
            from ..packs import java_model
            names |= {meth for (_t, meth) in java_model.default(language).sanitizers}
        elif language == "javascript":
            from ..packs import js_model
            names |= {meth for (_t, meth) in js_model.load([]).sanitizers}
        elif language == "php":
            from ..packs import php_model
            names |= {meth for (_t, meth) in php_model.load([]).sanitizers}
    except Exception:                                          # noqa: BLE001 - a hint, never fatal
        pass
    return frozenset(n for n in names if n and n not in ("()", "<init>") and len(n) > 2)


def language_of(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return {".py": "python", ".java": "java", ".cs": "csharp", ".php": "php", ".go": "go", ".c": "c", ".cc": "c",
            ".cpp": "c", ".h": "c", ".rb": "ruby"}.get(ext, "javascript" if ext in (".js", ".jsx", ".mjs", ".cjs", ".ts",
                                                                                     ".tsx", ".mts", ".cts") else "other")


class Tools:
    """One instance per scan; ``run`` is called per tool use, with the current bundle."""

    def __init__(self, ws: TriageWorkspace, routes=None, facts=None):
        self.ws = ws
        self.routes = routes
        self.facts = facts
        self._code_files: Optional[List[str]] = None

    # -- schemas ---------------------------------------------------------------------------------

    @staticmethod
    def specs(code_mode: bool = False) -> List[dict]:
        s = [
            {"name": "read_file", "description": f"Read lines of a repository file (line-numbered, at most {MAX_READ} "
             "lines). Paths are relative to the repository root.",
             "inputSchema": {"json": {"type": "object", "properties": {
                 "path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}},
                 "required": ["path"]}}},
            {"name": "callers", "description": f"Up to {MAX_CALLERS} call sites of a function or method, with the "
             "argument text passed at each, from the engine's call graph when it has one for the language (else a "
             "name search, labelled as such). Qualify the name (Class.method) to narrow it.",
             "inputSchema": {"json": {"type": "object", "properties": {"name": {"type": "string"}},
                                      "required": ["name"]}}},
            {"name": "callees", "description": "The project functions and methods a function calls, with the line "
             "of each call, from the engine's call graph.",
             "inputSchema": {"json": {"type": "object", "properties": {"name": {"type": "string"}},
                                      "required": ["name"]}}},
            {"name": "inspect_symbol", "description": "A function or method as the engine sees it: file and lines, "
             "parameters, annotations/decorators, which inputs reach its return value (and for which sink kinds "
             "the result is safe), which inputs reach a sink inside it, and its number of callers and callees.",
             "inputSchema": {"json": {"type": "object", "properties": {"name": {"type": "string"}},
                                      "required": ["name"]}}},
            {"name": "route_guards", "description": "The HTTP routes matching a path or handler name, with method, "
             "decorators/middleware guards and global guards, from the engine's route inventory.",
             "inputSchema": {"json": {"type": "object", "properties": {"route": {"type": "string"}},
                                      "required": ["route"]}}},
            {"name": "find_sanitiser", "description": "First what the engine applied: sanitisers on this finding's "
             "path (and the sink kinds they are safe for), and nearby flows a sanitiser stopped. Then a text search "
             "for sanitisers (from the model packs), casts, comparisons, allow-list checks and guards on the trace's "
             "path, for a variable or a trace hop.",
             "inputSchema": {"json": {"type": "object", "properties": {
                 "var": {"type": "string"}, "hop": {"type": "integer"}}, "required": []}}},
        ]
        if code_mode:
            s.append({"name": "find_definition", "description": "Where a function, method or class is defined, with "
                      "its body (capped).",
                      "inputSchema": {"json": {"type": "object", "properties": {"symbol": {"type": "string"}},
                                               "required": ["symbol"]}}})
        return s

    # -- dispatch --------------------------------------------------------------------------------

    def run(self, name: str, args: dict, bundle: Optional[dict] = None, code_mode: bool = False) -> Tuple[str, bool]:
        args = args if isinstance(args, dict) else {}
        try:
            if name == "read_file":
                out = self.read_file(str(args.get("path", "")), args.get("start"), args.get("end"))
            elif name == "callers":
                out = self.callers(str(args.get("name", "")))
            elif name == "callees":
                out = self.callees(str(args.get("name", "")))
            elif name == "inspect_symbol":
                out = self.inspect_symbol(str(args.get("name", "")))
            elif name == "route_guards":
                out = self.route_guards(str(args.get("route", "")))
            elif name == "find_sanitiser":
                out = self.find_sanitiser(bundle or {}, args.get("var"), args.get("hop"))
            elif name == "find_definition" and code_mode:
                out = self.find_definition(str(args.get("symbol", "")))
            else:
                return f"error: unknown tool {name}", True
        except (TypeError, ValueError) as exc:
            return f"error: bad arguments: {exc}", True
        out = _cap(out)
        return out, out.startswith("error:")

    # -- tools -----------------------------------------------------------------------------------

    def read_file(self, path: str, start=None, end=None) -> str:
        start = max(1, int(start or 1))
        end = int(end) if end else start + MAX_READ - 1
        end = min(end, start + MAX_READ - 1)
        return self.ws.read_file(path, start, end)

    def code_files(self) -> List[str]:
        if self._code_files is None:
            self._code_files = [r for r in self.ws.files() if r.lower().endswith(CODE_EXTS)]
        return self._code_files

    def lines_of(self, path: str) -> Optional[List[str]]:
        """The scanned file's lines for the evidence check, through the same path jail as the tools
        (None for paths outside the repository or excluded from what may be sent)."""
        full, rel = self.ws.resolve(str(path or ""))
        if full is None or not os.path.isfile(full):
            return None
        return self._lines(rel)

    def _lines(self, rel: str) -> Optional[List[str]]:
        full = os.path.join(self.ws.root, rel)
        lines = self.ws._lines(full)
        if lines is None:
            return None
        hidden = self.ws.hidden(rel, lines)
        return [("[withheld]" if i in hidden else l) for i, l in enumerate(lines, 1)]

    # -- engine facts ----------------------------------------------------------------------------

    def _symbols(self, name: str):
        """(symbols the engine knows by this name, why there are none)."""
        if not self.facts:
            return [], "no engine facts for this scan"
        syms = [s for s in self.facts.find(name) if self.ws.resolve(s.file)[0] is not None]
        if syms:
            return syms, ""
        langs = ", ".join(sorted(self.facts.languages)) or "none"
        return [], f"the engine has no function called {name!r} (engine facts cover: {langs})"

    def _site(self, rel: str, line: int, short: str) -> str:
        lines = self._lines(rel) or []
        text = lines[line - 1] if 0 < line <= len(lines) else ""
        m = re.search(rf"(?<![\w$]){re.escape(short)}\s*\(", text)
        arg = _args_at(text, m.end() - 1) if m else ""
        return f"{rel}:{line}: {text.strip()[:200]}" + (f"\n    argument: {arg}" if arg else "")

    @staticmethod
    def _where(s) -> str:
        return f"{s.qualname} ({s.language} {s.kind}, {s.file}:{s.line}-{s.end_line})"

    def callers(self, name: str) -> str:
        syms, why = self._symbols(name)
        if not syms:
            return self._callers_by_name(name, why)
        out, n = [], 0
        for s in syms[:3]:
            edges = [e for e in self.facts.callers(s) if self.ws.resolve(e.file)[0] is not None]
            out.append(f"{self._where(s)}: {len(edges)} call site(s) the engine resolved")
            for e in edges[:MAX_CALLERS]:
                caller = self.facts.symbols.get(e.caller) if e.caller else None
                note = f"in {caller.qualname}" if caller and caller.kind != "module" else "at the file's top level"
                if e.candidates > 1:
                    note += f"; dispatch is ambiguous: one of {e.candidates} implementations"
                out.append(self._site(e.file, e.line, s.name) + f"\n    {note}")
            if len(edges) > MAX_CALLERS:
                out.append(f"(stopped at {MAX_CALLERS} call sites)")
            n += len(edges)
        if len(syms) > 3:
            out.append(f"({len(syms) - 3} more functions share this name; qualify it, e.g. Class.method)")
        if n == 0:
            out.append("The engine resolved no call to it. Calls through reflection, callbacks, dependency injection, "
                       "framework routing or an untyped receiver are not in its graph; name search follows.")
            out.append(self._callers_by_name(name, "the engine resolved no call site"))
        return "\n".join(out)

    def callees(self, name: str) -> str:
        syms, why = self._symbols(name)
        if not syms:
            return f"{why}; read its body with read_file or find_definition instead"
        out = []
        for s in syms[:3]:
            edges = self.facts.callees(s)
            out.append(f"{self._where(s)} calls {len(edges)} project function(s) the engine resolved:")
            for e in edges[:20]:
                callee = self.facts.symbols.get(e.callee)
                if callee is None:
                    continue
                amb = f"  (one of {e.candidates} implementations)" if e.candidates > 1 else ""
                out.append(f"  line {e.line}: {callee.qualname} ({callee.file}:{callee.line}){amb}")
            if len(edges) > 20:
                out.append(f"  ({len(edges) - 20} more)")
        out.append("Library calls are not listed; only project code the engine resolved.")
        return "\n".join(out)

    def inspect_symbol(self, name: str, body: bool = False) -> str:
        syms, why = self._symbols(name)
        if not syms:
            return f"{why}; name search follows.\n" + self._definition_by_name(name)
        out = []
        for s in syms[:3]:
            part = [self._where(s), f"  parameters: {', '.join(s.params) or '(none)'}"]
            lines = self._lines(s.file) or []
            visible = "\n".join(lines[max(0, s.line - 12):s.line + 1])     # withheld secret lines stay withheld
            anns = [a for a in s.annotations if a and a in visible]
            if anns:
                part.append(f"  annotations: {'; '.join(anns)[:400]}")
            for r in s.returns:
                safe = ", ".join(r["safe_for"]) if r["safe_for"] else "no sink kind (returned unsanitised)"
                part.append(f"  {r['input']} reaches the return value; safe for: {safe}")
            for k in s.sinks:
                part.append(f"  {k['input']} reaches a {k['category']} sink {k['sink']} at {k['file']}:{k['line']}")
            if s.source_return:
                part.append(f"  returns untrusted data itself: {s.source_return}")
            if not (s.returns or s.sinks or s.source_return):
                part.append("  summary: no input reaches its return value or a sink (as far as the engine models)")
            part.append(f"  callers resolved: {len(self.facts.callers(s))}; callees resolved: {len(self.facts.callees(s))}")
            if body:
                part.append(self.ws.read_file(s.file, s.line, min(s.end_line, s.line + 39)))
            out.append("\n".join(part))
        if len(syms) > 3:
            out.append(f"({len(syms) - 3} more functions share this name; qualify it, e.g. Class.method)")
        return "\n\n".join(out)

    # -- name search (no facts) ------------------------------------------------------------------

    def _callers_by_name(self, name: str, why: str) -> str:
        found = self._callers_lexical(name)
        return found if found.startswith("error:") else \
            f"name match only ({why}): any call with this name, not resolved to this function\n{found}"

    def _definition_by_name(self, symbol: str) -> str:
        found = self._definition_lexical(symbol)
        return found if found.startswith(("error:", "no definition")) else \
            f"name match only, not resolved by the engine:\n{found}"

    def _callers_lexical(self, name: str) -> str:
        short = re.split(r"[.:#\\/]+", name.strip())[-1] if name.strip() else ""
        if not re.match(r"^[A-Za-z_$][\w$]*$", short):
            return "error: give a function or method name"
        call = re.compile(rf"(?<![\w$]){re.escape(short)}\s*\(")
        defs = _definition_patterns(short)
        hits = []
        for rel in self.code_files():
            lines = self._lines(rel)
            if not lines:
                continue
            for i, line in enumerate(lines, 1):
                m = call.search(line)
                if not m or any(d.search(line) for d in defs):
                    continue
                hits.append(f"{rel}:{i}: {line.strip()[:200]}\n    argument: {_args_at(line, m.end() - 1) or '(none)'}")
                if len(hits) >= MAX_CALLERS:
                    return "\n".join(hits) + f"\n(stopped at {MAX_CALLERS} call sites)"
        return "\n".join(hits) if hits else f"no call sites of {short}() found"

    def route_guards(self, route: str) -> str:
        inv = self.routes
        if inv is None or not inv.routes:
            return "no route inventory for this repository"
        q = route.strip().lower()
        rows = [r for r in inv.routes if q and (q in r.path.lower() or q == r.handler.lower()
                                                 or q in r.handler.lower().split(".")[-1:])]
        if not rows:
            return f"no route matches {route!r}"
        out = []
        for r in rows[:10]:
            guards = "; ".join(r.guards) if r.guards else (f"public: {r.public}" if r.public else "NO GUARD")
            out.append(f"{r.method} {r.path}  handler {r.handler or '?'} ({r.framework})  {r.file}:{r.line}\n"
                       f"    guards: {guards}")
        if inv.global_guards:
            out.append("global guards: " + "; ".join(f"{k}: {v}" for k, v in sorted(inv.global_guards.items())))
        out.append(f"rate limiter: {inv.limiter or 'none found'}")
        return "\n".join(out)

    def find_sanitiser(self, bundle: dict, var=None, hop=None) -> str:
        trace = bundle.get("trace") or []
        if not trace:
            return "error: no trace in this bundle"
        if hop is not None:
            try:
                h = trace[int(hop)]
            except (ValueError, IndexError, TypeError):
                return f"error: hop must be 0..{len(trace) - 1}"
            var = var or h.get("var")
        span: Dict[str, Tuple[int, int]] = {}
        for h in trace:
            a, b = span.get(h["file"], (h["line"], h["line"]))
            span[h["file"]] = (min(a, h["line"]), max(b, h["line"]))
        engine = self._engine_sanitisers(bundle, span)
        text = self._text_sanitisers(bundle, trace, span, var)
        return f"{engine}\n\n{text}" if engine else text

    def _engine_sanitisers(self, bundle: dict, span: Dict[str, Tuple[int, int]]) -> str:
        """What the engine itself applied: on this finding's path, and in flows it stopped nearby."""
        if not self.facts or not language_of(bundle["trace"][-1]["file"]) in self.facts.languages:
            return ""
        from ..rules import TAINT_RULE_FOR
        rid = (bundle.get("rule") or {}).get("id", "")
        cat = next((c for c, r in TAINT_RULE_FOR.items() if r == rid), "")
        loc = bundle.get("location") or {}
        ok = lambda f: bool(f) and self.ws.resolve(f)[0] is not None
        out = ["engine facts (what the taint engine applied, not a text search):"]
        on_path = self.facts.applied.get((loc.get("file"), loc.get("line"), cat), []) if cat else []
        for s in on_path:
            if ok(s["file"]):
                out.append(f"- on this finding's path: {s['sanitiser']} at {s['file']}:{s['line']}, safe for "
                           f"{', '.join(s['safe_for'])}; not for {cat}, so the engine still reported it")
        if cat and not on_path:
            out.append(f"- on this finding's path: no sanitiser the engine knows for {cat} or any other sink kind")
        wide = {f: (max(1, a - 15), b + 15) for f, (a, b) in span.items()}
        near = [s for s in self.facts.stopped_near(wide) if ok(s["file"])]
        for s in near[:10]:
            who = f"{s['sanitiser']} at {s['sanitiser_file']}:{s['sanitiser_line']}" if s["sanitiser"] and \
                ok(s["sanitiser_file"]) else "a sanitiser the engine did not record"
            out.append(f"- stopped flow: {s['source']} from {s['source_file']}:{s['source_line']} reached "
                       f"{s['sink']} ({s['category']}) at {s['file']}:{s['line']}, {s['how']} by {who}")
        if len(near) > 10:
            out.append(f"  ({len(near) - 10} more stopped flows nearby)")
        return "\n".join(out)

    def judge_evidence(self, bundle: dict, evidence: List[dict]) -> List[Tuple[Optional[str], bool]]:
        """For ``verdict.check``: per evidence item, what the engine's facts say about the cited
        line, and whether it is a sanitiser the engine applied on this path for other sink kinds."""
        if not self.facts:
            return [(None, False)] * len(evidence)
        from ..rules import TAINT_RULE_FOR
        rid = (bundle.get("rule") or {}).get("id", "")
        cat = next((c for c, r in TAINT_RULE_FOR.items() if r == rid), "")
        loc = bundle.get("location") or {}
        on_path = {(s["file"], s["line"]): s for s in self.facts.applied.get((loc.get("file"), loc.get("line"), cat), [])}
        stops = {(s["sanitiser_file"], s["sanitiser_line"]): s for s in self.facts.stopped
                 if s["sanitiser"] and s["category"] == cat}
        if not hasattr(self, "_sites"):
            self._sites = {(e.file, e.line): e for e in self.facts.edges}
            self._defs = {(s.file, s.line): s for s in self.facts.symbols.values()}
        out = []
        for e in evidence:
            key = (e.get("file"), e.get("line"))
            if key in on_path:
                s = on_path[key]
                out.append((f"the engine applied {s['sanitiser']} here; safe for {', '.join(s['safe_for'])}, "
                             f"not for {cat}", True))
            elif key in stops:
                s = stops[key]
                out.append((f"the engine treats {s['sanitiser']} here as making data safe for {cat} (it stopped a "
                             f"flow into {s['sink']} at {s['file']}:{s['line']})", False))
            elif key in self._defs:
                out.append((f"definition of {self._defs[key].qualname}", False))
            elif key in self._sites and self._sites[key].callee in self.facts.symbols:
                out.append((f"a call the engine resolved to {self.facts.symbols[self._sites[key].callee].qualname}",
                            False))
            else:
                out.append((None, False))
        return out

    def _text_sanitisers(self, bundle: dict, trace, span: Dict[str, Tuple[int, int]], var) -> str:
        names = _sanitiser_names(language_of(trace[-1]["file"]))
        name_rx = re.compile(r"(?<![\w$])(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")\s*\(") if names else None
        var_rx = re.compile(r"(?<![\w$])" + re.escape(str(var).split(".")[0].split("[")[0]) + r"(?![\w$])") if var else None
        out = []
        for rel, (a, b) in span.items():
            full, _ = self.ws.resolve(rel)
            if full is None:
                continue
            lines = self._lines(rel) or []
            lo, hi = max(1, a - 15), min(len(lines), b + 2, a + 150)
            for i in range(lo, hi + 1):
                line = lines[i - 1]
                if var_rx and not var_rx.search(line):
                    continue
                kinds = []
                if name_rx and name_rx.search(line):
                    kinds.append("pack sanitiser")
                if CASTS.search(line):
                    kinds.append("cast")
                if ESCAPES.search(line):
                    kinds.append("escape/normalise/parameter")
                if CHECKS.search(line):
                    kinds.append("comparison/guard")
                if kinds:
                    out.append(f"{rel}:{i}: {line.strip()[:200]}  [{', '.join(kinds)}]")
        head = f"text search: lines on the path that mention {var!r}" if var else "text search: lines on the path"
        if not out:
            return f"{head}: no sanitiser, cast, comparison or guard found (packs: {len(names)} sanitiser names)"
        return head + ":\n" + "\n".join(out[:40])

    def find_definition(self, symbol: str) -> str:
        if self._symbols(symbol)[0]:
            return self.inspect_symbol(symbol, body=True)
        return self._definition_by_name(symbol)

    def _definition_lexical(self, symbol: str) -> str:
        short = re.split(r"[.:#\\/]+", symbol.strip())[-1] if symbol.strip() else ""
        if not re.match(r"^[A-Za-z_$][\w$]*$", short):
            return "error: give a function, method or class name"
        defs = _definition_patterns(short)
        found = []
        for rel in self.code_files():
            lines = self._lines(rel)
            if not lines:
                continue
            for i, line in enumerate(lines, 1):
                if any(d.search(line) for d in defs):
                    body = self.ws.read_file(rel, i, min(len(lines), i + 39))
                    found.append(body)
                    if len(found) >= 3:
                        return "\n\n".join(found)
        return "\n\n".join(found) if found else f"no definition of {short} in the repository (library code?)"
