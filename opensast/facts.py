"""What the engine already worked out about the code, kept for the triage agent's tools.

``ScanOptions.record_facts`` (on with ``--triage`` / ``--triage-code``) keeps, after the analysis:

* **symbols**: every analysed function and method, with its file, line span, parameters,
  annotations or decorators, and its summary (which inputs reach the return value, safe for which
  sink kinds, and which reach a sink);
* **call edges**: each call site the engine resolved to project code, with the number of
  candidates when dispatch is ambiguous (an interface call can run any implementation);
* **stopped flows**: untrusted data that reached a sink already made safe for it, with the
  source, the sanitiser that cleared it (``Taint.cleared``) and the sink;
* **applied sanitisers**: for a reported flow, the sanitisers on its path, all of them for other
  sink kinds (HTML-escaping before a SQL query).

The tree-sitter engines (Java, C#, PHP, JavaScript, Go, C) and Python engine v2 provide them.
Other languages have none, and the tools fall back to searching by name, saying so.

``save`` writes them beside a JSON report (``--save-facts``, or any triage run with ``-o``) with a
SHA-256 of every file they mention; ``load`` (``--triage-only``) drops the facts of files that
changed since.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

FORMAT = 1
SUFFIX = ".facts.json"            # written beside a JSON report: REPORT.json.facts.json
MAX_SYMBOLS = 200_000
MAX_EDGES = 500_000
TYPE_KINDS = ("class", "interface", "enum", "record", "struct", "trait", "abstract")


@dataclass
class Symbol:
    id: str
    name: str
    qualname: str
    kind: str                      # function, method, constructor, module (a file's top-level code)
    language: str
    file: str
    line: int
    end_line: int
    params: List[str] = field(default_factory=list)
    annotations: List[str] = field(default_factory=list)
    returns: List[dict] = field(default_factory=list)   # {"input", "safe_for"}: the input reaches the return value
    sinks: List[dict] = field(default_factory=list)     # {"input", "category", "sink", "file", "line"}
    source_return: str = ""        # untrusted data it returns whatever it is given


@dataclass
class CallEdge:
    caller: Optional[str]          # symbol id; None at module level
    callee: str                    # symbol id
    file: str
    line: int
    candidates: int = 1            # callees the engine resolved this call site to


class Facts:
    def __init__(self, symbols: Iterable[Symbol] = (), edges: Iterable[CallEdge] = (), languages: Iterable[str] = (),
                 stopped: Iterable[dict] = (), applied: Iterable[dict] = ()):
        self.symbols: Dict[str, Symbol] = {s.id: s for s in symbols}
        self.edges: List[CallEdge] = list(edges)
        self.stopped: List[dict] = list(stopped)
        self.applied: Dict[Tuple[str, int, str], List[dict]] = {(a["file"], a["line"], a["category"]): a["sanitisers"]
                                                                 for a in applied}
        self.languages = set(languages) | {s.language for s in self.symbols.values()}
        self._into: Dict[str, List[CallEdge]] = {}
        self._out: Dict[str, List[CallEdge]] = {}
        self._by_name: Dict[str, List[Symbol]] = {}
        for e in self.edges:
            self._into.setdefault(e.callee, []).append(e)
            if e.caller:
                self._out.setdefault(e.caller, []).append(e)
        for s in self.symbols.values():
            self._by_name.setdefault(s.name.lower(), []).append(s)

    def __bool__(self):
        return bool(self.symbols)

    def find(self, name: str) -> List[Symbol]:
        """Symbols a name refers to: ``find``, ``UserRepo.find`` or ``com.x.UserRepo.find``."""
        name = (name or "").strip().replace("::", ".").replace("#", ".").replace("->", ".").rstrip("()")
        if not name:
            return []
        short = name.rsplit(".", 1)[-1]
        found = self._by_name.get(short.lower(), [])
        if "." in name:
            tail = "." + name.lower()
            found = [s for s in found if ("." + s.qualname.lower()).endswith(tail)]
        else:
            found = [s for s in found if s.name == short] or found
        return sorted(found, key=lambda s: (s.file, s.line))

    def callers(self, sym: Symbol) -> List[CallEdge]:
        return sorted(self._into.get(sym.id, []), key=lambda e: (e.file, e.line))

    def callees(self, sym: Symbol) -> List[CallEdge]:
        return sorted(self._out.get(sym.id, []), key=lambda e: e.line)

    def covers(self, language: str) -> bool:
        return language in self.languages

    def stopped_near(self, spans: Dict[str, Tuple[int, int]]) -> List[dict]:
        """Stopped flows whose sink, source or sanitiser lies in one of ``spans`` (file -> lines)."""
        def inside(file, line):
            a, b = spans.get(file, (1, 0))
            return a <= line <= b
        return [s for s in self.stopped if inside(s["file"], s["line"]) or inside(s["source_file"], s["source_line"])
                or inside(s["sanitiser_file"], s["sanitiser_line"])]

    def to_dict(self) -> dict:
        return {"languages": sorted(self.languages), "symbols": [asdict(s) for s in self.symbols.values()],
                "edges": [asdict(e) for e in self.edges], "stopped": self.stopped,
                "applied": [{"file": f, "line": l, "category": c, "sanitisers": s} for (f, l, c), s in self.applied.items()]}

    @classmethod
    def from_dict(cls, d: dict) -> "Facts":
        return cls((Symbol(**s) for s in d.get("symbols", [])), (CallEdge(**e) for e in d.get("edges", [])),
                   d.get("languages", []), d.get("stopped", []), d.get("applied", []))


def _files(f: Facts) -> set:
    out = {s.file for s in f.symbols.values()} | {e.file for e in f.edges}
    for s in f.stopped:
        out |= {s["file"], s["source_file"], s["sanitiser_file"]}
    for (file, _l, _c), sans in f.applied.items():
        out |= {file} | {s["file"] for s in sans}
    return {x for x in out if x}


def _digest(base: str, rel: str) -> Optional[str]:
    try:
        with open(os.path.join(base, rel), "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


def _base(root: str) -> str:
    return root if os.path.isdir(root) else os.path.dirname(root)


def save(f: Facts, root: str, path: str):
    """Write the facts with a content hash of every file they mention."""
    base = _base(root)
    hashes = {rel: _digest(base, rel) for rel in sorted(_files(f))}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"opensast_facts": FORMAT, "files": hashes, "facts": f.to_dict()}, fh)


def load(path: str, root: str) -> Tuple[Optional[Facts], str]:
    """The facts saved beside a report, without those of files changed since: (facts, note)."""
    if not os.path.exists(path):
        return None, ""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("opensast_facts") != FORMAT:
        return None, "engine facts not loaded: written by another OpenSAST version"
    base = _base(root)
    changed = {rel for rel, h in data.get("files", {}).items() if h is None or _digest(base, rel) != h}
    d = data["facts"]
    if changed:
        keep = lambda *files: not any(x in changed for x in files if x)
        d["symbols"] = [s for s in d.get("symbols", []) if keep(s["file"])]
        ids = {s["id"] for s in d["symbols"]}
        d["edges"] = [e for e in d.get("edges", []) if keep(e["file"]) and e["callee"] in ids
                      and (e["caller"] is None or e["caller"] in ids)]
        d["stopped"] = [s for s in d.get("stopped", []) if keep(s["file"], s["source_file"], s["sanitiser_file"])]
        d["applied"] = [a for a in d.get("applied", []) if keep(a["file"], *[s["file"] for s in a["sanitisers"]])]
    note = f"engine facts of {len(changed)} file(s) changed since the scan were left out" if changed else ""
    return Facts.from_dict(d), note


def _span(node) -> Tuple[int, int]:
    if node is None:
        return 0, 0
    if hasattr(node, "start_point"):
        return node.start_point[0] + 1, node.end_point[0] + 1
    line = getattr(node, "lineno", 0)
    return line, getattr(node, "end_lineno", line) or line


def _input_name(key, params: List[str]) -> str:
    if isinstance(key, int) and key >= 0:
        return f"parameter {key} ({params[key]})" if key < len(params) else f"parameter {key}"
    return "the object itself (this/self)" if key in (-1, "this", "self") else f"field {key}"


def _summary_facts(summary, params: List[str]) -> Tuple[List[dict], List[dict], str]:
    if summary is None:
        return [], [], ""
    returns = [{"input": _input_name(k, params), "safe_for": sorted(c for c in v if isinstance(c, str))}
               for k, v in summary.returns.items()]
    sinks = [{"input": _input_name(k, params), "category": h.category, "sink": h.sink, "file": h.file, "line": h.line}
             for k, hits in summary.sinks.items() for h in hits[:5]]
    src = summary.source_return.origin if getattr(summary, "source_return", None) is not None else ""
    return returns, sinks, src


def _java_family(p) -> Tuple[List[Symbol], List[CallEdge]]:
    symbols: List[Symbol] = []
    ids: Dict[int, str] = {}
    lang = getattr(p, "LANG", "java")
    for m in p.methods():
        unit = p.unit_of.get(id(m.cls))
        if unit is None:
            continue
        line, end = _span(m.node)
        params = [n for n, _t in m.params]
        anns = []
        if lang == "java":
            from .analyzers.java_taint import _annotations
            anns = [v[:120] for v in _annotations(m.node).values()]
        ctor = m.is_ctor
        name = m.cls.name if ctor else m.name
        if ctor:
            kind = "constructor"
        elif m.name == "{main}":
            kind = "module"
        else:
            kind = "method" if m.cls.kind in TYPE_KINDS else "function"
        sid = f"{lang}:{m.qualname}@{unit.path}:{line}"
        ids[id(m)] = sid
        returns, sinks, src = _summary_facts(p.summaries.get(id(m)), params)
        symbols.append(Symbol(sid, name, m.qualname, kind, lang, unit.path, line, end, params, anns,
                              returns, sinks, src))
    by_name: Dict[Tuple[str, str], List[Symbol]] = {}
    for s in symbols:
        by_name.setdefault((s.file, s.name), []).append(s)
    edges: List[CallEdge] = []
    calls = getattr(p, "_calls", {})
    for m in p.methods():
        caller = ids.get(id(m))
        if caller is None or m._fn is None:
            continue
        unit = p.unit_of[id(m.cls)]
        seen = set()
        for ins in m.fn.instructions():
            callees = calls.get(id(ins))
            if not callees or ins.line <= 0:
                continue
            for c in callees:
                cid = ids.get(id(c))
                if cid is not None and (cid, ins.line) not in seen:
                    seen.add((cid, ins.line))
                    edges.append(CallEdge(caller, cid, unit.path, ins.line, len(callees)))
        # JavaScript: a function declared in the same scope is inlined at its call, leaving no call
        for line, name, def_line in getattr(m.fn, "inlined_calls", ()):
            cands = by_name.get((unit.path, name), [])
            target = [s for s in cands if s.line == def_line] or (cands if len(cands) == 1 else [])
            if target and (target[0].id, line) not in seen:
                seen.add((target[0].id, line))
                edges.append(CallEdge(caller, target[0].id, unit.path, line, 1))
    return symbols, edges


def _python(p) -> Tuple[List[Symbol], List[CallEdge]]:
    symbols: List[Symbol] = []
    ids: Dict[int, str] = {}
    for info in p.functions:
        node, m = info.node, info.module
        qual = ".".join(x for x in (m.name, info.cls, node.name) if x)
        line, end = _span(node)
        sid = f"python:{qual}@{m.path}:{line}"
        ids[id(node)] = sid
        decos = [m.lines[d.lineno - 1].strip()[:120] for d in getattr(node, "decorator_list", [])
                 if 0 < getattr(d, "lineno", 0) <= len(m.lines)]
        returns, sinks, src = _summary_facts(p.summaries.get(id(node)), list(info.params))
        kind = "constructor" if info.is_method and node.name == "__init__" else ("method" if info.is_method else "function")
        symbols.append(Symbol(sid, node.name, qual, kind, "python", m.path, line, end, list(info.params), decos,
                              returns, sinks, src))
    edges: List[CallEdge] = []
    cg = getattr(p, "cg", None)
    if cg is not None:
        from .ir import il
        for m, _cls, info, fn in cg.units():
            caller = ids.get(id(info.node)) if info is not None else None
            seen = set()
            for ins in fn.instructions():
                if not isinstance(ins, il.Call):
                    continue
                r = cg.calls.get(id(ins))
                cid = ids.get(id(r.callee.node)) if r is not None else None
                if cid is not None and ins.line > 0 and (cid, ins.line) not in seen:
                    seen.add((cid, ins.line))
                    edges.append(CallEdge(caller, cid, m.path, ins.line, 1))
    return symbols, edges


def _stopped(projects, findings) -> List[dict]:
    """The flows a sanitiser stopped, less any the engine reported anyway at the same sink (PHP:
    HTML-escaped data in a URL or script context)."""
    from .rules import TAINT_RULE_FOR
    reported = {(f.file, f.line, f.rule.id) for f in findings}
    out = []
    for p in projects:
        for rec in (getattr(p, "stopped", None) or {}).values():
            if (rec["file"], rec["line"], TAINT_RULE_FOR.get(rec["category"], "")) not in reported:
                out.append(rec)
    return sorted(out, key=lambda r: (r["file"], r["line"], r["category"]))


def _applied(projects) -> List[dict]:
    out = []
    for p in projects:
        for (file, line, cat), sans in (getattr(p, "applied", None) or {}).items():
            out.append({"file": file, "line": line, "category": cat, "sanitisers": sans})
    return out


def collect(python_project, typed_projects, findings=()) -> Facts:
    symbols: List[Symbol] = []
    edges: List[CallEdge] = []
    langs = []
    typed_projects = list(typed_projects)
    if python_project is not None and python_project.functions:
        s, e = _python(python_project)
        symbols += s
        edges += e
        langs.append("python")
    for p in typed_projects:
        s, e = _java_family(p)
        symbols += s
        edges += e
        langs.append(getattr(p, "LANG", "java"))
    projects = [python_project, *typed_projects]
    return Facts(symbols[:MAX_SYMBOLS], edges[:MAX_EDGES], langs, _stopped(projects, findings), _applied(projects))
