"""Code triage: the model reviews code where the engine was silent, chosen by the engine.

Candidates (no model involved in choosing them), de-duplicated by callee or handler and capped
at ``max_candidates``:

1. calls on a tainted path that no pack models (the engine's ``unmodelled`` records);
2. members of imported libraries that have no pack, ranked by call count (Python and JavaScript);
3. routes with no finding, ranked by how many request parameters they read;
4. auth and logic hotspots taint cannot see: a route whose guards differ from its siblings, a
   handler that looks a record up by an id from the request with no owner check, and a
   state-changing route with no visible CSRF protection (from the route inventory's data);
5. with ``--triage-diff BASE``: only candidates in changed files, plus the changed functions.

Types 1 and 2 go to the fast model in batches of about 10 (the callee's definition and two call
sites each); sink and sanitiser answers are confirmed by the strong model. Types 3-5 are reviewed
one at a time with the tools. Source and sink answers become entries in
``.opensast/packs/proposed.toml``; the engine re-runs with them on the touched files, and only a
new finding with a full trace confirms an entry. Everything else is an AI-only lead: its own
report section, ``needs_human``, never counted by ``--fail-on``.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Dict, List, Optional, Set, Tuple

from .. import progress, rules
from ..routes.model import BODY_AUTH, BODY_LOOKUP, BODY_OWNER
from .. import activity
from . import agent, cache as cache_mod, proposals, prompts
from .bedrock import BudgetStop, Client, TriageError
from .verdict import Corpus

BATCH = 10
TYPE1_SHARE = 0.6
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|testdata|test_data|fixtures?|e2e|mocks?)/|"
                       r"(?:_test\.go|Tests?\.(?:java|cs)|\.(?:test|spec)\.[jt]sx?|(?:^|/)test_[^/]*\.py|_test\.py|"
                       r"(?:^|/)tests?\.py|"
                       r"_spec\.rb)$", re.I)
SCHEMA_VERSION = 1
MAX_SPAN = 80
TRIVIAL = {"len", "str", "repr", "print", "isinstance", "issubclass", "getattr", "hasattr", "setattr", "list", "dict",
           "set", "tuple", "sorted", "reversed", "enumerate", "zip", "map", "filter", "min", "max", "sum", "any", "all",
           "type", "range", "iter", "next", "abs", "round", "hash", "id", "vars", "super", "bytes", "bytearray",
           "toString", "equals", "hashCode", "length", "size", "isEmpty", "trim", "toLowerCase", "toUpperCase",
           "strip", "lower", "upper", "split", "join", "format", "append", "extend", "get", "keys", "values", "items",
           "push", "concat", "slice", "substring", "replace", "includes", "indexOf", "startsWith", "endsWith",
           "log", "debug", "info", "warn", "warning", "error"}
PARAM_READ = re.compile(
    r"request\.(?:args|form|json|values|data|files|cookies|headers|GET|POST|query_params|get_json|query|params)\b|"
    r"req\.(?:query|body|params|cookies|headers|files)\b|ctx\.(?:query|params|request\.body)\b|@RequestParam|"
    r"@PathVariable|@RequestBody|getParameter\(|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$request->(?:input|get|query|"
    r"post|all)\(|\bparams\[|c\.(?:Query|Param|PostForm|FormValue|DefaultQuery)\(|r\.(?:URL\.Query|FormValue|"
    r"PostFormValue)\(|\[From(?:Query|Body|Route|Form)\]")
REQUEST_ID = re.compile(r"(?:request\.(?:args|form|json|GET|POST|data|values)|req\.(?:body|query|params)|"
                        r"\$_(?:GET|POST|REQUEST)|getParameter|params)\W{0,3}[\[.(]?\s*['\"]?\w*(?:id|Id|ID)\b")
TOKEN_GUARD = re.compile(r"jwt|bearer|token|api_?key|oauth", re.I)
CSRF_DEFAULT = {"django", "drf", "rails", "spring", "aspnet", "aspnetcore", "laravel", "symfony"}
NODE_BUILTINS = {"fs", "path", "os", "http", "https", "url", "util", "crypto", "child_process", "net", "dns", "zlib",
                 "stream", "events", "buffer", "querystring", "assert", "vm", "tls", "readline", "process", "cluster"}


@dataclass
class Candidate:
    cid: str
    ctype: int
    key: str
    language: str
    file: str
    line: int
    title: str
    detail: str = ""
    record: Optional[dict] = None              # the engine's identity of the callee (types 1 and 2)
    sites: List[Tuple[str, int]] = field(default_factory=list)
    steps: List[Tuple[str, int]] = field(default_factory=list)
    route: object = None
    span: Optional[Tuple[str, int, int]] = None
    score: float = 0.0

    def to_dict(self) -> dict:
        return {"id": self.cid, "type": self.ctype, "title": self.title, "file": self.file, "line": self.line,
                "detail": self.detail}


def _cid(*parts) -> str:
    return "c-" + hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:6]


def _display(rec: dict) -> str:
    if rec.get("language") == "python":
        return rec.get("name") or "." + rec.get("method", "")
    t, m = rec.get("type", ""), rec.get("method", "")
    return f"{t}.{m}" if t else (m or rec.get("name", "") or "call")


def _callee_identity(rec: dict) -> Optional[tuple]:
    e = proposals.from_engine(rec, "sinks")
    if e is None:
        return None
    return (e.language, e.name, e.method, tuple(e.types), tuple(e.methods), tuple(e.functions))


def _known_identities(root: str) -> Set[tuple]:
    prop, local = proposals.paths(root)
    out = set()
    for e in proposals.load(prop) + proposals.load(local):
        out.add((e.language, e.name, e.method, tuple(e.types), tuple(e.methods), tuple(e.functions)))
    return out


# -- candidates ----------------------------------------------------------------------------------

def unmodelled_candidates(result, known: Set[tuple]) -> List[Candidate]:
    groups: Dict[tuple, dict] = {}
    for rec in result.unmodelled:
        last = (rec.get("method") or rec.get("name", "")).rsplit(".", 1)[-1]
        if not last or last in TRIVIAL or last.startswith("__"):
            continue
        ident = _callee_identity(rec)
        if ident is None or ident in known:
            continue
        g = groups.setdefault(ident, {"rec": rec, "sites": [], "direct": False, "steps": []})
        site = (rec["file"], rec["line"])
        if site not in g["sites"]:
            g["sites"].append(site)
        direct = not rec.get("summary") and not str(rec.get("origin", "")).startswith("param:")
        if direct and not g["direct"]:
            g["direct"], g["rec"] = True, rec
        for s in rec.get("steps", []):
            if tuple(s) not in g["steps"]:
                g["steps"].append(tuple(s))
    out = []
    for ident, g in groups.items():
        rec = g["rec"]
        name = _display(rec)
        origin = rec.get("origin", "")
        out.append(Candidate(_cid("unmodelled", ident), 1, f"call:{ident}", rec["language"], g["sites"][0][0],
                             g["sites"][0][1], f"unmodelled call {name}",
                             f"tainted arguments {rec.get('args')} (from {origin}); no source, sink, sanitiser or "
                             f"summary models it", rec, g["sites"], g["steps"],
                             score=len(g["sites"]) * 10 + (50 if g["direct"] else 0)))
    return out


def _local_tops(files: List[str]) -> Set[str]:
    tops = set()
    for rel in files:
        parts = rel.split("/")
        for i, p in enumerate(parts):
            tops.add(os.path.splitext(p)[0])
    return tops


@lru_cache(maxsize=1)
def _python_pack_names() -> Tuple[frozenset, frozenset]:
    from .. import packs
    m = packs.default()
    names = [s.name for s in m.SINKS] + list(m.SANITIZERS) + list(m.SANITIZE_ALL) + list(m.SOURCE_CALLS) + \
        list(m.MODEL_CALLS) + list(m.KNOWN_PROPAGATORS) + list(m.SOURCE_ATTRS)
    return frozenset(n.split(".")[0] for n in names), frozenset(m.WEB_MODULES)


def _python_covered(top: str) -> bool:
    tops, web = _python_pack_names()
    return top in tops or top in web


@lru_cache(maxsize=1)
def _js_pack_types() -> Optional[frozenset]:
    from ..packs import js_model
    try:
        m = js_model.load([])
    except Exception:                                          # noqa: BLE001
        return None
    return frozenset(t for (t, _m) in list(m.sinks) + list(m.sources) + list(m.sanitizers) + list(m.propagators))


def _js_covered(module: str) -> bool:
    types = _js_pack_types()
    return types is None or any(t == module or t.startswith(module + ".") for t in types)


def library_candidates(ws, tools, known: Set[tuple], per_lib: int = 3) -> List[Candidate]:
    files = tools.code_files()
    local = _local_tops(files)
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    calls: Dict[tuple, List[Tuple[str, int]]] = {}
    for rel in files:
        low = rel.lower()
        if low.endswith(".py"):
            _py_library_calls(ws, rel, local, stdlib, calls)
        elif low.endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
            _js_library_calls(ws, rel, calls)
    by_lib: Dict[tuple, List[tuple]] = {}
    for (lang, lib, member), sites in calls.items():
        by_lib.setdefault((lang, lib), []).append((member, sites))
    ranked = sorted(by_lib.items(), key=lambda kv: (-sum(len(s) for _m, s in kv[1]), kv[0]))
    out = []
    for (lang, lib), members in ranked:
        if lang == "python" and (_python_covered(lib.split(".")[0])):
            continue
        if lang == "javascript" and _js_covered(lib):
            continue
        for member, sites in sorted(members, key=lambda ms: (-len(ms[1]), ms[0]))[:per_lib]:
            rec = ({"language": "python", "name": f"{lib}.{member}", "method": member.rsplit(".", 1)[-1], "type": ""}
                   if lang == "python" else
                   {"language": "javascript", "type": lib, "method": member, "name": "", "static": False})
            ident = _callee_identity(rec)
            if ident is None or ident in known or member.rsplit(".", 1)[-1] in TRIVIAL:
                continue
            total = sum(len(s) for _m, s in members)
            out.append(Candidate(_cid("library", ident), 2, f"call:{ident}", lang, sites[0][0], sites[0][1],
                                 f"library call {_display(rec)}",
                                 f"library {lib} has no model pack; {len(sites)} call site(s) of this member, "
                                 f"{total} calls into the library", rec, sites[:5], score=total + len(sites)))
    return out


def _py_library_calls(ws, rel, local, stdlib, calls):
    full = os.path.join(ws.root, rel)
    lines = ws._lines(full)
    if not lines:
        return
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError):
        return
    alias: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                alias[(a.asname or a.name).split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                alias[a.asname or a.name] = f"{node.module}.{a.name}"
    alias = {k: v for k, v in alias.items() if v.split(".")[0] not in stdlib and v.split(".")[0] not in local}
    if not alias:
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        parts, f = [], node.func
        while isinstance(f, ast.Attribute):
            parts.append(f.attr)
            f = f.value
        if not isinstance(f, ast.Name) or f.id not in alias:
            continue
        dotted = ".".join([alias[f.id]] + list(reversed(parts)))
        lib, _, member = dotted.rpartition(".")
        if not lib:
            continue
        top = dotted.split(".")[0]
        calls.setdefault(("python", top, dotted[len(top) + 1:]), []).append((rel, node.lineno))


_JS_IMPORT = re.compile(r"""(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)|"""
                        r"""import\s+(\{[^}]*\}|\*\s+as\s+[\w$]+|[\w$]+)(?:\s*,\s*\{[^}]*\})?\s+from\s+['"]([^'"]+)['"]""")


def _js_library_calls(ws, rel, calls):
    lines = ws._lines(os.path.join(ws.root, rel))
    if not lines:
        return
    text = "\n".join(lines)
    names: Dict[str, Tuple[str, str]] = {}            # local name -> (module, member or "")
    for m in _JS_IMPORT.finditer(text):
        what, mod = (m.group(1), m.group(2)) if m.group(2) else (m.group(3), m.group(4))
        if mod.startswith((".", "/")) or mod.split("/")[0].replace("node:", "") in NODE_BUILTINS:
            continue
        if what.startswith("{"):
            for part in what.strip("{} ").split(","):
                src, _, loc = part.strip().partition(" as ")
                if src.strip():
                    names[(loc or src).strip().split(":")[-1].strip()] = (mod, src.strip().split(":")[0].strip())
        else:
            names[what.replace("* as", "").strip()] = (mod, "")
    if not names:
        return
    rx = re.compile(r"(?<![\w$.])(" + "|".join(re.escape(n) for n in names) + r")(?:\.([\w$]+))?\s*\(")
    for i, line in enumerate(lines, 1):
        for m in rx.finditer(line):
            mod, member = names[m.group(1)]
            member = member or m.group(2) or "()"
            calls.setdefault(("javascript", mod, member), []).append((rel, i))


def _route_span(r) -> Optional[Tuple[str, int, int]]:
    if r.body is None or not r.body_file:
        return None
    start = r.body_line
    if r.file == r.body_file and 0 < r.line <= start and start - r.line <= 10:
        start = r.line                                # the decorator or registration and the signature
    return (r.body_file, start, r.body_line + r.body.count("\n"))


def route_candidates(result) -> List[Candidate]:
    inv = getattr(result, "routes", None)
    if inv is None:
        return []
    by_file: Dict[str, List] = {}
    for f in result.findings:
        if f.rule.category not in ("secrets", "dependencies"):
            by_file.setdefault(f.file, []).append(f.line)
    acl = {(f.file, f.line) for f in result.findings if f.rule.id.startswith(("SAST-ACL-", "SAST-RATE-"))}
    out = []
    has_csrf = None
    siblings: Dict[tuple, List] = {}
    for r in inv.routes:
        siblings.setdefault((r.app, r.file), []).append(r)
    for r in inv.routes:
        span = _route_span(r)
        if span is None or r.method in ("OPTIONS", "HEAD"):
            continue
        handler = f"{r.method} {r.path} ({r.handler or 'inline'})"
        quiet = not any(span[1] <= ln <= span[2] for ln in by_file.get(span[0], []))
        reads = len(PARAM_READ.findall(r.body))
        if quiet and reads:
            out.append(Candidate(_cid("route", r.file, r.line, r.method, r.path), 3, f"route:{r.file}:{r.line}",
                                 r.language, r.file, r.line, f"route with no finding: {handler}",
                                 f"reads {reads} request parameter(s) and the engine reported nothing in it",
                                 route=r, span=span, score=reads))
        if (r.file, r.line) in acl:
            continue
        sib = siblings.get((r.app, r.file), [])
        guarded = [s for s in sib if s.guards]
        authn = bool(r.guards) or bool(BODY_AUTH.search(r.body or ""))
        if len(sib) >= 3 and len(guarded) * 3 >= len(sib) * 2 and not authn and not r.public:
            out.append(Candidate(_cid("guards", r.file, r.line), 4, f"hotspot:guards:{r.file}:{r.line}", r.language,
                                 r.file, r.line, f"guards differ from sibling routes: {handler}",
                                 f"{len(guarded)} of {len(sib)} routes in {r.file} have a guard; this one has none",
                                 route=r, span=span, score=30))
        if REQUEST_ID.search(r.body or "") and BODY_LOOKUP.search(r.body or "") and not BODY_OWNER.search(r.body or ""):
            out.append(Candidate(_cid("idor", r.file, r.line), 4, f"hotspot:idor:{r.file}:{r.line}", r.language,
                                 r.file, r.line, f"record looked up by an id from the request: {handler}",
                                 "the handler reads an id from the request and looks a record up with no owner, "
                                 "tenant or permission check in sight", route=r, span=span, score=25))
        if r.state_changing() and r.framework not in CSRF_DEFAULT and not any(TOKEN_GUARD.search(g) for g in r.guards) \
                and "/api/" not in r.path:
            if has_csrf is None:
                has_csrf = _csrf_anywhere(result)
            if not has_csrf:
                out.append(Candidate(_cid("csrf", r.file, r.line), 4, f"hotspot:csrf:{r.file}:{r.line}", r.language,
                                     r.file, r.line, f"state-changing route without visible CSRF protection: {handler}",
                                     "no CSRF middleware or token check found anywhere in the project", route=r,
                                     span=span, score=10))
    return out


def _csrf_anywhere(result) -> bool:
    inv = result.routes
    texts = [r.body or "" for r in inv.routes]
    root = result.root if os.path.isdir(result.root) else os.path.dirname(result.root)
    for r in {r.file for r in inv.routes}:
        try:
            with open(os.path.join(root, r), encoding="utf-8", errors="replace") as fh:
                texts.append(fh.read(200_000))
        except OSError:
            pass
    return any(re.search(r"csrf|xsrf|forgery|antiforgery", t, re.I) for t in texts)


# -- --triage-diff -------------------------------------------------------------------------------

def changed_lines(root: str, base_ref: str) -> Dict[str, Set[int]]:
    """Added or changed lines since ``base_ref`` (working tree included), by path relative to root."""
    cwd = root if os.path.isdir(root) else os.path.dirname(root)
    if not re.match(r"^[\w./@^~{}:-]+$", base_ref) or base_ref.startswith("-"):
        raise ValueError(f"--triage-diff: {base_ref!r} does not look like a git ref")
    try:
        out = subprocess.run(["git", "-C", cwd, "diff", "--relative", "--unified=0", "--no-color", "--no-ext-diff",
                              base_ref, "--"], capture_output=True, text=True, timeout=120,
                             encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"--triage-diff: git failed: {exc}")
    if out.returncode != 0:
        raise ValueError(f"--triage-diff: git diff {base_ref} failed: {out.stderr.strip()[:200]}")
    changed: Dict[str, Set[int]] = {}
    current = None
    for line in out.stdout.splitlines():
        if line.startswith("+++ "):
            p = line[4:].strip()
            current = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
            if current:
                changed.setdefault(current, set())
        elif line.startswith("@@") and current:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                changed[current].update(range(start, start + max(n, 1)))
    return changed


def changed_function_candidates(ws, changed: Dict[str, Set[int]]) -> List[Candidate]:
    from ..scope import enclosing_scope
    from .tools import CODE_EXTS
    out = []
    for rel, lns in sorted(changed.items()):
        if not rel.lower().endswith(CODE_EXTS) or not lns or ws.resolve(rel)[0] is None:
            continue
        lines = ws._lines(os.path.join(ws.root, rel)) or []
        by_scope: Dict[str, List[int]] = {}
        for ln in sorted(lns):
            if 0 < ln <= len(lines):
                by_scope.setdefault(enclosing_scope(lines, ln) or "<module>", []).append(ln)
        for scope, ls in by_scope.items():
            a, b = max(1, ls[0] - 10), min(len(lines), ls[-1] + 10, ls[0] - 10 + MAX_SPAN)
            out.append(Candidate(_cid("changed", rel, scope), 5, f"changed:{rel}:{scope}", "", rel, ls[0],
                                 f"changed function {scope} in {rel}", f"{len(ls)} changed line(s)",
                                 span=(rel, a, b), score=len(ls)))
    return out


def select(result, ws, tools, opts, errors: List[str]) -> List[Candidate]:
    known = _known_identities(result.root)
    cands = unmodelled_candidates(result, known) + route_candidates(result) + library_candidates(ws, tools, known)
    if opts.diff:
        try:
            changed = changed_lines(result.root, opts.diff)
        except ValueError as exc:
            errors.append(str(exc))
            return []
        files = set(changed)
        cands = [c for c in cands if c.file in files or any(s[0] in files for s in c.sites)]
        cands += changed_function_candidates(ws, changed)
    cands = [c for c in cands if c.ctype == 5 or not TEST_PATH.search(c.file)]
    priority = {5: 0, 1: 1, 4: 2, 3: 3, 2: 4}
    seen, ranked = set(), []
    for c in sorted(cands, key=lambda c: (priority[c.ctype], -c.score, c.file, c.line)):
        if c.key in seen:
            continue
        seen.add(c.key)
        ranked.append(c)
    cap = max(0, opts.code_max_candidates)
    if len(ranked) <= cap:
        return ranked
    # unmodelled calls are plentiful; keep room for routes, hotspots and libraries
    type1_cap = int(cap * TYPE1_SHARE) if any(c.ctype != 1 for c in ranked) else cap
    out, n1 = [], 0
    for c in ranked:
        if c.ctype == 1:
            if n1 >= type1_cap:
                continue
            n1 += 1
        out.append(c)
    if len(out) < cap:
        chosen = {c.key for c in out}
        out += [c for c in ranked if c.key not in chosen][:cap - len(out)]
    return sorted(out[:cap], key=lambda c: (priority[c.ctype], -c.score, c.file, c.line))


# -- review --------------------------------------------------------------------------------------

def _excerpt(ws, file: str, line: int, pad: int = 2) -> str:
    text = ws.read_file(file, max(1, line - pad), line + pad)
    return re.sub(r"\n\(file has \d+ lines; read more with start=\d+\)$", "", text)


def item_text(c: Candidate, ws, tools) -> str:
    rec = c.record or {}
    name = _display(rec)
    short = (rec.get("method") or rec.get("name", "")).rsplit(".", 1)[-1]
    definition = tools.find_definition(short) if short and short != "()" else "not found"
    if definition.startswith("no definition") or definition.startswith("error"):
        definition = "not in the repository (library code)"
    parts = [f"Item {c.cid} ({c.language}): call {name}",
             f"Engine notes: {c.detail}",
             f"Definition:\n{definition[:2500]}",
             "Call sites:"]
    for f, ln in c.sites[:2]:
        parts.append(_excerpt(ws, f, ln))
    return "\n".join(parts)


def _evidence_ok(ev, corpus: Corpus) -> bool:
    return isinstance(ev, list) and bool(ev) and all(isinstance(e, dict) and corpus.contains(str(e.get("quote", "")))
                                                     for e in ev)


def _clean_model_item(raw: dict, ids: Set[str], corpus: Corpus) -> Optional[dict]:
    if not isinstance(raw, dict) or raw.get("id") not in ids:
        return None
    role = raw.get("role")
    if role not in ("source", "sink", "sanitiser", "passthrough", "not_security_relevant"):
        return None
    out = {"id": raw["id"], "role": role, "reason": str(raw.get("reason", ""))[:600]}
    if role in ("source", "sink", "sanitiser"):
        if not _evidence_ok(raw.get("evidence"), corpus):
            return {"id": raw["id"], "role": "unverified", "reason": out["reason"]}
        e = raw["evidence"][0]
        out["evidence"] = [{"file": str(x.get("file", ""))[:300], "line": int(x.get("line") or 0),
                            "quote": str(x.get("quote", ""))[:300]} for x in raw["evidence"][:3]]
        out["where"] = f"{e.get('file', '')}:{e.get('line', '')}"
    if role == "sink":
        if raw.get("kind") not in rules.TAINT_RULE_FOR:
            return None
        out["kind"] = raw["kind"]
        try:
            out["arg"] = max(0, int(raw.get("arg", 0)))
        except (TypeError, ValueError):
            out["arg"] = 0
    if role == "sanitiser":
        safe = raw.get("safe_for") or []
        safe = ["all"] if safe in ("all", ["all"]) else [k for k in safe if k in rules.TAINT_RULE_FOR]
        if not safe:
            return None
        out["safe_for"] = safe
    return out


def _parse_models(ids: Set[str], corpus: Corpus):
    def parse(raw):
        if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
            return None, "items must be a list with one entry per item id"
        items = {}
        for it in raw["items"]:
            c = _clean_model_item(it, ids, corpus)
            if c is not None:
                items[c["id"]] = c
        return {"items": items}, None
    return parse


def _parse_review(corpus: Corpus):
    def parse(raw):
        if not isinstance(raw, dict) or raw.get("result") not in ("nothing", "missing_model", "lead"):
            return None, "result must be nothing, missing_model or lead"
        if not isinstance(raw.get("reason"), str):
            return None, "reason must be a string"
        out = {"result": raw["result"], "reason": raw["reason"][:800], "evidence": []}
        if raw["result"] == "nothing":
            return out, None
        if not _evidence_ok(raw.get("evidence"), corpus):
            return {"result": "unverified", "reason": out["reason"], "evidence": []}, None
        out["evidence"] = [{"file": str(e.get("file", ""))[:300], "line": int(e.get("line") or 0),
                            "quote": str(e.get("quote", ""))[:300]} for e in raw["evidence"][:5]]
        if raw["result"] == "lead":
            lead = raw.get("lead") if isinstance(raw.get("lead"), dict) else {}
            out["lead"] = {"kind": lead.get("kind") if lead.get("kind") in ("logic", "authz", "other") else "other",
                           "title": str(lead.get("title") or "possible issue")[:160],
                           "file": str(lead.get("file") or out["evidence"][0]["file"])[:300],
                           "start_line": int(lead.get("start_line") or out["evidence"][0]["line"]),
                           "end_line": int(lead.get("end_line") or lead.get("start_line") or out["evidence"][0]["line"])}
        else:
            m = raw.get("model") if isinstance(raw.get("model"), dict) else {}
            if m.get("role") not in ("source", "sink", "sanitiser"):
                return None, "model.role must be source, sink or sanitiser"
            out["model"] = {"callee": str(m.get("callee", ""))[:200], "role": m["role"],
                            "kind": m.get("kind") if m.get("kind") in rules.TAINT_RULE_FOR else "",
                            "arg": int(m.get("arg") or 0) if str(m.get("arg", "0")).lstrip("-").isdigit() else 0,
                            "safe_for": [k for k in (m.get("safe_for") or []) if k in rules.TAINT_RULE_FOR or k == "all"]}
            if m["role"] == "sink" and not out["model"]["kind"]:
                return None, "a sink needs its kind"
        return out, None
    return parse


@dataclass
class CodeReport:
    candidates: List[Candidate] = field(default_factory=list)
    reviewed: int = 0
    cached: int = 0
    unverified: int = 0
    proposals: int = 0
    pending: int = 0
    confirmed: int = 0
    noisy: int = 0
    sanitisers: int = 0
    leads: int = 0
    new_findings: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"candidates": len(self.candidates), "reviewed": self.reviewed, "cached": self.cached,
                "unverified": self.unverified, "proposals": self.proposals, "pending": self.pending,
                "confirmed": self.confirmed,
                "noisy": self.noisy, "sanitiser_proposals": self.sanitisers, "leads": self.leads,
                "new_findings": self.new_findings}


class CodeTriage:
    def __init__(self, result, opts, client: Optional[Client], cache: cache_mod.Cache, ws, tools, summary_text: str):
        self.result, self.opts, self.client, self.cache = result, opts, client, cache
        self.ws, self.tools = ws, tools
        self.system = prompts.code_system(summary_text)
        self.rep = CodeReport()

    def _key(self, text: str) -> str:
        return cache_mod.key("code", text, prompts.PROMPT_VERSION, self.opts.model_fast, self.opts.model_strong,
                             ",".join(self.opts.escalate))

    # -- types 1 and 2 -------------------------------------------------------------------------

    def classify(self, cands: List[Candidate]) -> Dict[str, dict]:
        answers: Dict[str, dict] = {}
        texts = {c.cid: item_text(c, self.ws, self.tools) for c in cands}
        todo = []
        for c in cands:
            hit = self.cache.get_answer(self._key(texts[c.cid]))
            if hit is not None:
                answers[c.cid] = hit
                self.rep.cached += 1
            else:
                todo.append(c)
        prog = progress.current()
        if todo:
            prog.phase("AI code triage: classifying unmodelled calls", len(todo), "candidates")
        for i in range(0, len(todo), BATCH):
            batch = todo[i:i + BATCH]
            prog.step(f"${self.client.spent():.2f} spent", n=0)
            got = self._classify_batch(batch, texts, self.opts.model_fast)
            confirm = [c for c in batch if got.get(c.cid, {}).get("role") in ("sink", "sanitiser")]
            if confirm and "never" not in self.opts.escalate:
                strong = self._classify_batch(confirm, texts, self.opts.model_strong, first=got)
                for c in confirm:
                    got[c.cid] = strong.get(c.cid, {"id": c.cid, "role": "not_security_relevant",
                                                    "reason": "not confirmed by the strong model"})
            for c in batch:
                a = got.get(c.cid)
                if a is None:
                    continue
                self.rep.reviewed += 1
                activity.event("code_triage.classify", candidate=c.cid, title=c.title, role=a.get("role"),
                               kind=a.get("kind"))
                if a["role"] == "unverified":
                    self.rep.unverified += 1
                answers[c.cid] = a
                self.cache.put_answer(self._key(texts[c.cid]), a)
            prog.step(f"${self.client.spent():.2f} spent", n=len(batch))
        return answers

    def _classify_batch(self, batch: List[Candidate], texts: Dict[str, str], model: str,
                        first: Optional[Dict[str, dict]] = None) -> Dict[str, dict]:
        body = "\n\n---\n\n".join(texts[c.cid] for c in batch)
        corpus = Corpus(body)
        msg = ("Classify each item below: source, sink (with kind and argument index), sanitiser (with the sink kinds "
               "it makes safe), passthrough or not_security_relevant. Cite a line with an exact quote for source, "
               "sink and sanitiser. Call submit_models once with one entry per item id.\n\n" + body)
        if first:
            msg += ("\n\nA first reviewer answered as follows; confirm or correct each item, and say "
                    "not_security_relevant if the evidence does not hold:\n" +
                    json.dumps([first[c.cid] for c in batch if c.cid in first], indent=1))
        run = agent.converse(self.client, model, self.system, [prompts.SUBMIT_MODELS], msg, "submit_models",
                             _parse_models({c.cid for c in batch}, corpus), lambda n, a: ("error: no tools", True),
                             0, corpus, tag="code_triage models")
        if run.error == "budget":
            raise BudgetStop(run.detail)
        return (run.answer or {}).get("items", {})

    # -- types 3, 4 and 5 ----------------------------------------------------------------------

    def seed(self, c: Candidate) -> str:
        parts = [f"Candidate {c.cid}: {c.title}", f"Why the engine picked it: {c.detail}"]
        r = c.route
        if r is not None:
            guards = "; ".join(r.guards) if r.guards else (f"public: {r.public}" if r.public else "none")
            parts.append(f"Route: {r.method} {r.path} ({r.framework}), handler {r.handler or 'inline'} at "
                         f"{r.file}:{r.line}; guards: {guards}")
        if c.span:
            f, a, b = c.span
            parts.append("Code (line-numbered):\n" + self.ws.read_file(f, a, min(b, a + MAX_SPAN - 1)))
        parts.append(f"You may make at most {self.opts.max_tool_calls} tool call(s). Then call submit_review: "
                     "nothing, a missing model (a function the packs should know as a source, sink or sanitiser), or "
                     "a lead (logic, authz or other) with evidence.")
        return "\n\n".join(parts)

    def review(self, c: Candidate) -> Optional[dict]:
        text = self.seed(c)
        k = self._key(text)
        hit = self.cache.get_answer(k)
        if hit is not None:
            self.rep.cached += 1
            return hit
        corpus = Corpus(text)
        tools = self.tools.specs(code_mode=True) + [prompts.SUBMIT_REVIEW] if self.opts.max_tool_calls > 0 \
            else [prompts.SUBMIT_REVIEW]
        run = agent.converse(self.client, self.opts.model_fast, self.system, tools, text, "submit_review",
                             _parse_review(corpus), lambda n, a: self.tools.run(n, a, None, code_mode=True),
                             self.opts.max_tool_calls, corpus, tag=f"code_triage {c.cid}")
        if run.error == "budget":
            raise BudgetStop(run.detail)
        if run.answer is None:
            return None
        self.rep.reviewed += 1
        activity.event("code_triage.review", candidate=c.cid, title=c.title, result=run.answer.get("result"),
                       kind=(run.answer.get("lead") or {}).get("kind"), tool_calls=run.tool_calls)
        if run.answer["result"] == "unverified":
            self.rep.unverified += 1
        self.cache.put_answer(k, run.answer)
        return run.answer

    def _record_for(self, callee: str, c: Candidate) -> Optional[dict]:
        """An engine record whose call matches the callee the model named, near the candidate."""
        last = re.split(r"[.:#\\/]+", callee.strip())[-1] if callee else ""
        if not last:
            return None
        best = None
        for rec in self.result.unmodelled:
            name = (rec.get("method") or rec.get("name", "")).rsplit(".", 1)[-1]
            if name != last:
                continue
            if c.span and rec["file"] == c.span[0] and c.span[1] <= rec["line"] <= c.span[2]:
                return rec
            best = best or rec
        return best

    # -- the whole pass ------------------------------------------------------------------------

    def run(self, scan_opts) -> CodeReport:
        rep = self.rep
        cands = rep.candidates
        known_entries: List[proposals.Entry] = []
        cand_of_entry: Dict[str, Candidate] = {}
        leads: List[dict] = []
        taken: Set[str] = set()

        def entry(rec, answer, c):
            section = {"source": "sources", "sink": "sinks", "sanitiser": "sanitisers"}[answer["role"]]
            ev = (answer.get("evidence") or [{}])[0]
            e = proposals.from_engine(rec, section, answer.get("kind", ""), answer.get("arg", 0),
                                      answer.get("safe_for", []),
                                      f"{ev.get('file', '')}:{ev.get('line', '')} {answer.get('reason', '')}".strip(),
                                      taken)
            if e is not None:
                taken.add(e.id)
                known_entries.append(e)
                cand_of_entry[e.id] = c
            return e

        typed = [c for c in cands if c.ctype in (1, 2)]
        for cid, a in self.classify(typed).items():
            c = next(x for x in typed if x.cid == cid)
            if a["role"] in ("source", "sink", "sanitiser") and entry(c.record, a, c) is None and a["role"] != "sanitiser":
                ev = a["evidence"][0]
                leads.append(_lead("missing_model", f"{_display(c.record or {})} may be a {a['role']} the packs do not "
                                   "model (no pack entry can be written for it)", ev["file"], ev["line"], ev["line"],
                                   a["evidence"], a["reason"]))
        reviews = [c for c in cands if c.ctype in (3, 4, 5)]
        prog = progress.current()
        if reviews:
            prog.phase("AI code triage: reviewing routes, auth code and changed functions", len(reviews), "candidates")
        for c in reviews:
            a = self.review(c)
            prog.step(f"${self.client.spent():.2f} spent, last {c.file}:{c.line}")
            if not a or a["result"] in ("nothing", "unverified"):
                continue
            if a["result"] == "lead":
                ld = a["lead"]
                leads.append(_lead(ld["kind"], ld["title"], ld["file"], ld["start_line"], ld["end_line"],
                                   a["evidence"], a["reason"]))
                continue
            m = a["model"]
            rec = self._record_for(m["callee"], c)
            answer = {"role": m["role"], "kind": m["kind"], "arg": m["arg"], "safe_for": m["safe_for"],
                      "evidence": a["evidence"], "reason": a["reason"]}
            if rec is not None and m["role"] in ("sink", "sanitiser") and "never" not in self.opts.escalate:
                probe = Candidate(_cid("confirm", c.cid), 1, "", rec["language"], rec["file"], rec["line"],
                                  f"call {_display(rec)}", c.detail, rec, [(rec["file"], rec["line"])])
                texts = {probe.cid: item_text(probe, self.ws, self.tools)}
                first = {probe.cid: dict(answer, id=probe.cid)}
                strong = self._classify_batch([probe], texts, self.opts.model_strong, first=first).get(probe.cid)
                if not strong or strong["role"] not in ("sink", "sanitiser", "source"):
                    continue
                answer = strong
            if rec is None or entry(rec, answer, c) is None:
                ev = a["evidence"][0]
                leads.append(_lead("missing_model", f"{m['callee'] or 'a call'} may be a {m['role']} the packs do not "
                                   "model", ev["file"], ev["line"], ev["line"], a["evidence"], a["reason"]))

        rep.sanitisers = sum(1 for e in known_entries if e.section == "sanitisers")
        merged = proposals.merge(self.result.root, known_entries) if known_entries else \
            proposals.load(proposals.paths(self.result.root)[0])
        new_ids = {e.id for e in known_entries}
        rep.proposals = len(new_ids)
        rep.pending = sum(1 for e in merged if e.id not in new_ids and e.status == "proposed")
        confirmed_ids: Set[str] = set()
        if self.opts.code_auto_rerun and scan_opts is not None:
            confirmed_ids = self.rerun(merged, cand_of_entry, scan_opts)
        for e in merged:
            if e.section not in ("sources", "sinks") or e.id in confirmed_ids:
                continue
            if not (e.id in new_ids and e.status != "noisy") and e.status != "proposed":
                continue
            c = cand_of_entry.get(e.id)
            ev_file, _, ev_line = e.evidence.partition(" ")[0].rpartition(":")
            ev_no = int(ev_line) if ev_line.isdigit() else 0
            if c is not None:
                where = c.sites[0] if c.sites else (c.file, c.line)
            else:
                where = (ev_file, ev_no)
            if where[0]:
                evidence = [{"file": ev_file, "line": ev_no, "quote": e.evidence.partition(" ")[2][:200]}]
                leads.append(_lead("missing_model", f"{e.call} may be a {e.kind or e.section[:-1]} the packs do not "
                                   "model (the engine found no trace with it)", where[0], where[1], where[1],
                                   evidence, e.evidence, e.id))
        seen = set()
        for ld in leads:
            k = (ld["kind"], ld["location"]["file"], ld["location"]["lines"][0], ld["title"])
            if k not in seen:
                seen.add(k)
                self.result.triage_leads.append(ld)
        rep.leads = len(self.result.triage_leads)
        return rep

    def rerun(self, entries: List[proposals.Entry], cand_of_entry: Dict[str, Candidate], scan_opts) -> Set[str]:
        """Re-run the engine with the source and sink proposals on the files they touch; an entry is
        confirmed only by a new finding with a full trace."""
        from ..engine import scan
        active = [e for e in entries if e.section in ("sources", "sinks") and e.status in ("proposed", "confirmed")]
        files: Set[str] = set()
        for e in active:
            c = cand_of_entry.get(e.id)
            if c is not None:
                files.update(f for f, _ in c.sites)
                files.update(f for f, _ in c.steps)
            for rec in self.result.unmodelled:
                if _callee_identity(rec) == (e.language, e.name, e.method, tuple(e.types), tuple(e.methods),
                                             tuple(e.functions)):
                    files.add(rec["file"])
                    files.update(s[0] for s in rec.get("steps", []))
        if not active or not files:
            return set()
        tmp = tempfile.mkdtemp(prefix="opensast-proposed-")
        try:
            packs = proposals.write_pack_files(active, tmp, marked=True, include_sanitisers=False)
            if not packs:
                return set()
            opts2 = replace(scan_opts, models=list(scan_opts.models) + packs, only_files=files,
                            record_unmodelled=False, baseline=None, show_suppressed=False)
            progress.current().phase(f"AI code triage: engine re-run with {len(active)} proposal(s) on "
                                     f"{len(files)} file(s)")
            with progress.muted():
                res2 = scan(self.result.root, opts2)
        except Exception as exc:                               # noqa: BLE001 - a proposal must not break the scan
            self.rep.errors.append(f"code triage re-run failed: {type(exc).__name__}: {exc}")
            return set()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        known = {f.fingerprint() for f in self.result.findings}
        by_entry: Dict[str, list] = {}
        for f in res2.findings:
            if len(f.trace) < 2 or f.fingerprint() in known:
                continue
            eid = proposals.marked_id(f.message) or next(
                (proposals.marked_id(s.message) for s in f.trace if proposals.marked_id(s.message)), None)
            if eid:
                by_entry.setdefault(eid, []).append(f)
        confirmed = set()
        for e in active:
            fs = by_entry.get(e.id, [])
            if not fs:
                continue
            if e.section == "sinks" and len(fs) > self.opts.code_noise_cap:
                e.status, e.note = "noisy", f"{len(fs)} new findings (over noise_cap {self.opts.code_noise_cap}); held"
                self.rep.noisy += 1
                continue
            e.status = "confirmed"
            e.confirmed_findings = sorted({f.fingerprint() for f in fs})
            confirmed.add(e.id)
            self.rep.confirmed += 1
            for f in fs:
                f.message = _unmark(f.message)
                for s in f.trace:
                    s.message = _unmark(s.message)
                f.triage = {"found_via": e.id}
                self.result.findings.append(f)
                self.rep.new_findings += 1
        prop_path, _ = proposals.paths(self.result.root)
        current = {e.id: e for e in proposals.load(prop_path)}
        for e in active:
            if e.id in current:
                current[e.id] = e
        proposals.save(prop_path, current.values(), proposals.PROPOSED_HEADER)
        return confirmed


def _unmark(text: str) -> str:
    return re.sub(r"\s*\[proposed [\w.\-]+\]", "", text or "")


def _lead(kind: str, title: str, file: str, start: int, end: int, evidence: list, reason: str,
          suggested: Optional[str] = None) -> dict:
    lid = "l-" + hashlib.sha256(f"{kind}|{file}|{start}|{title}".encode()).hexdigest()[:4]
    return {"schema_version": SCHEMA_VERSION, "lead_id": lid, "kind": kind, "title": title[:160],
            "location": {"file": file, "lines": [int(start), int(max(start, end))]},
            "evidence": evidence[:5], "reason": str(reason)[:800], "suggested_rule": suggested,
            "status": "needs_human"}


def estimate(cands: List[Candidate], opts) -> dict:
    """A rough cost estimate for --ai-dry-run."""
    from .config import CACHE_READ_FACTOR
    typed = sum(1 for c in cands if c.ctype in (1, 2))
    single = len(cands) - typed
    batches = -(-typed // BATCH)
    fin, fout = opts.price(opts.model_fast)
    sin, sout = opts.price(opts.model_strong)
    fast = batches * (6000 * fin + 1500 * fout) / 1e6
    calls = 1 + min(opts.max_tool_calls, 2)
    fast += single * calls * (2500 * fin + 2000 * fin * CACHE_READ_FACTOR + 400 * fout) / 1e6
    strong = (-(-max(1, typed // 5) // BATCH)) * (6000 * sin + 1500 * sout) / 1e6 if typed else 0.0
    return {"candidates": len(cands), "batched": typed, "one_at_a_time": single,
            "fast_usd": round(fast, 4), "strong_usd": round(strong, 4), "total_usd": round(fast + strong, 4)}


def run(result, opts, client, cache, ws, tools, summary_text, scan_opts, dry_run=False) -> CodeReport:
    ct = CodeTriage(result, opts, client, cache, ws, tools, summary_text)
    ct.rep.candidates = select(result, ws, tools, opts, ct.rep.errors)
    if dry_run:
        return ct.rep
    if not ct.rep.candidates and not any(e.status == "proposed" and e.section in ("sources", "sinks")
                                         for e in proposals.load(proposals.paths(result.root)[0])):
        return ct.rep
    try:
        ct.run(scan_opts)
    except BudgetStop as exc:
        ct.rep.errors.append(f"code triage stopped: {exc}")
    except TriageError as exc:
        ct.rep.errors.append(str(exc))
    return ct.rep
