"""The agent's tools: read-only, answered by the engine's data, jailed to the repository root.

Every path goes through ``TriageWorkspace.resolve``: it must stay under the scan root after
symlinks are resolved (``../``, absolute paths and links out are refused), files that usually hold
credentials and the ``send_paths_exclude`` globs are refused, and lines where a secret was found
are withheld. Each tool's output is capped at about 1.5k tokens.

* ``read_file``: at most 120 lines, line-numbered.
* ``callers``: up to 10 call sites of a function, with the argument text at each.
* ``route_guards``: the route inventory's method, path, guards and global middleware.
* ``find_sanitiser``: on the trace's path, the pack sanitisers, casts, comparisons and guards
  that mention the variable.
* ``find_definition``: where a symbol is defined, with its body (code triage only).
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

    def __init__(self, ws: TriageWorkspace, routes=None):
        self.ws = ws
        self.routes = routes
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
             "argument text passed at each.",
             "inputSchema": {"json": {"type": "object", "properties": {"name": {"type": "string"}},
                                      "required": ["name"]}}},
            {"name": "route_guards", "description": "The HTTP routes matching a path or handler name, with method, "
             "decorators/middleware guards and global guards, from the engine's route inventory.",
             "inputSchema": {"json": {"type": "object", "properties": {"route": {"type": "string"}},
                                      "required": ["route"]}}},
            {"name": "find_sanitiser", "description": "Sanitisers (from the model packs), casts, comparisons, "
             "allow-list checks and guards on the trace's path, for a variable or a trace hop.",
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

    def _lines(self, rel: str) -> Optional[List[str]]:
        full = os.path.join(self.ws.root, rel)
        lines = self.ws._lines(full)
        if lines is None:
            return None
        hidden = self.ws.hidden(rel, lines)
        return [("[withheld]" if i in hidden else l) for i, l in enumerate(lines, 1)]

    def callers(self, name: str) -> str:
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
        head = f"lines on the path that mention {var!r}" if var else "lines on the path"
        if not out:
            return f"{head}: no sanitiser, cast, comparison or guard found (packs: {len(names)} sanitiser names)"
        return head + ":\n" + "\n".join(out[:40])

    def find_definition(self, symbol: str) -> str:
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
