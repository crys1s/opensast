"""Proposed model-pack entries from code triage, and the project's approved ones.

``.opensast/packs/proposed.toml`` holds what code triage proposes; ``.opensast/packs/local.toml``
holds what a human approved with ``opensast packs approve``, and the engine loads it on every scan.
The shipped packs are never written. Both files use one format for every language (the existing
pack fields plus the proposal fields):

    [[sinks]]
    id = "proj.db.rawExec"
    language = "python"
    kind = "sql"
    call = "mylib.db.Client.rawExec"
    arg = 0
    name = "mylib.db.Client.rawExec"      # how the engine names the call (from the engine, not the model)
    proposed_by = "ai-code-triage"
    evidence = "mylib/db.py:88 passes its argument to cursor.execute unchanged"
    status = "proposed"                   # proposed | confirmed | noisy | approved | rejected
    confirmed_findings = []

``write_pack_files`` turns entries into real packs for each engine (Python's dotted names, the
type-and-method format of the tree-sitter engines) in a temporary folder the scan loads with
``--models``. Sanitiser proposals are never loaded until a human approves them.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from .. import rules

PROPOSED = os.path.join(".opensast", "packs", "proposed.toml")
LOCAL = os.path.join(".opensast", "packs", "local.toml")
SECTIONS = ("sources", "sinks", "sanitisers")
STATUSES = ("proposed", "confirmed", "noisy", "approved", "rejected")
_FIELDS = ("id", "language", "kind", "call", "arg", "safe_for", "label", "name", "method", "types", "methods",
           "functions", "proposed_by", "evidence", "status", "confirmed_findings", "note")
MARK = "[proposed {id}]"
_MARK_RX = re.compile(r"\[proposed ([\w.\-]+)\]")


@dataclass
class Entry:
    section: str                      # sources | sinks | sanitisers
    id: str
    language: str
    call: str                         # display name of the callee
    kind: str = ""                    # sink kind; "source" or "sanitiser" for the others
    arg: int = 0
    safe_for: List[str] = field(default_factory=list)
    label: str = ""
    name: str = ""                    # Python: the dotted name the engine resolves
    method: str = ""                  # Python: a method name on any object
    types: List[str] = field(default_factory=list)       # tree-sitter engines: receiver types
    methods: List[str] = field(default_factory=list)
    functions: List[str] = field(default_factory=list)   # PHP and JavaScript global functions
    proposed_by: str = "ai-code-triage"
    evidence: str = ""
    status: str = "proposed"
    confirmed_findings: List[str] = field(default_factory=list)
    note: str = ""

    def identity(self) -> tuple:
        return (self.section, self.language, self.name, self.method, tuple(self.types), tuple(self.methods),
                tuple(self.functions), self.arg if self.section == "sinks" else 0)

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in _FIELDS}


# -- TOML in and out ---------------------------------------------------------------------------

def load(path: str) -> List[Entry]:
    if not os.path.isfile(path):
        return []
    from ..packs import toml_lite
    try:
        data, _ = toml_lite.load_file(path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: {exc}")
    out = []
    for section in SECTIONS:
        for i, raw in enumerate(data.get(section, []), 1):
            if not isinstance(raw, dict) or not raw.get("id") or not raw.get("language"):
                raise ValueError(f"{path}: [[{section}]] #{i}: id and language are required")
            unknown = set(raw) - set(_FIELDS)
            if unknown:
                raise ValueError(f"{path}: [[{section}]] #{i}: unknown key(s) {', '.join(sorted(unknown))}")
            e = Entry(section=section, id=str(raw["id"]), language=str(raw["language"]), call=str(raw.get("call", "")))
            for k in _FIELDS:
                if k in raw and k not in ("id", "language", "call"):
                    setattr(e, k, raw[k])
            if e.status not in STATUSES:
                raise ValueError(f"{path}: [[{section}]] {e.id}: status must be one of {', '.join(STATUSES)}")
            out.append(e)
    return out


def _q(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_q(x) for x in v) + "]"
    s = str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "").replace("\t", " ")
    return f'"{s}"'


def save(path: str, entries: Iterable[Entry], header: str) -> None:
    lines = [f"# {line}" if line else "#" for line in header.splitlines()]
    for e in sorted(entries, key=lambda e: (SECTIONS.index(e.section), e.id)):
        lines += ["", f"[[{e.section}]]"]
        for k in _FIELDS:
            v = getattr(e, k)
            if v in ("", [], None) and k not in ("status", "confirmed_findings"):
                continue
            if k == "arg" and e.section != "sinks":
                continue
            lines.append(f"{k} = {_q(v)}")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


PROPOSED_HEADER = ("Model entries proposed by OpenSAST code triage (an AI model). They are NOT used by normal\n"
                   "scans. Review them with `opensast packs proposals`, then `opensast packs approve <id>` or\n"
                   "`opensast packs reject <id>`. Approved entries move to local.toml.")
LOCAL_HEADER = ("Model entries approved by a human for this project; the engine loads them on every scan.\n"
                "Written by `opensast packs approve`; edit or delete entries freely.")


# -- ids and construction ----------------------------------------------------------------------

def make_id(call: str, section: str, taken: Iterable[str]) -> str:
    parts = [p for p in re.split(r"[^\w]+", call) if p]
    base = "proj." + ".".join(parts[-2:] if len(parts) >= 2 else parts or ["call"])
    if section != "sinks":
        base += "." + ("source" if section == "sources" else "sanitiser")
    taken = set(taken)
    out, n = base, 2
    while out in taken:
        out, n = f"{base}-{n}", n + 1
    return out


def from_engine(rec: dict, section: str, kind: str = "", arg: int = 0, safe_for=(), evidence: str = "",
                taken: Iterable[str] = ()) -> Optional[Entry]:
    """An entry whose identity is the engine's record of the call (``result.unmodelled``) or of an
    imported library member, never the model's spelling of it."""
    lang = rec.get("language", "")
    name, method, typ = rec.get("name", ""), rec.get("method", ""), rec.get("type", "")
    e = Entry(section=section, id="", language=lang, call="", kind=kind, arg=int(arg), safe_for=list(safe_for),
              evidence=evidence[:400])
    if lang == "python":
        if name:
            e.name = name
            e.call = name
        elif method:
            e.method = method
            e.call = "." + method
        else:
            return None
    elif lang in ("java", "csharp", "go"):
        if not typ or not method:
            return None
        e.types, e.methods, e.call = [typ], [method], f"{typ}.{method}"
    elif lang in ("javascript", "php"):
        if typ and method:
            e.types, e.methods, e.call = [typ], [method], f"{typ}.{method}"
        elif rec.get("static") and (method or name):
            fn = method or name
            e.functions, e.call = [fn], fn
        elif lang == "javascript" and method:
            e.types, e.methods, e.call = ["<any>"], [method], f".{method}"
        else:
            return None
    else:
        return None
    e.id = make_id(e.call, section, taken)
    e.label = e.call
    return e


# -- packs for the engines ---------------------------------------------------------------------

def _label(e: Entry, marked: bool) -> str:
    return f"{e.label or e.call} {MARK.format(id=e.id)}" if marked else (e.label or e.call)


def _python_pack(entries: List[Entry], marked: bool) -> List[str]:
    lines = ['[pack]', 'name = "project-local"', 'language = "python"']
    for e in entries:
        if e.section == "sinks" and e.kind in rules.TAINT_RULE_FOR:
            lines += ["", "[[sink]]", (f"name = {_q(e.name)}" if e.name else f"method = {_q(e.method)}"),
                      f"category = {_q(e.kind)}", f"args = [{int(e.arg)}]", f"label = {_q(_label(e, marked))}"]
        elif e.section == "sources" and e.name:
            # a project or library call that returns untrusted data: "model" threat counts on every scan
            lines += ["", "[[source]]", f"call = {_q(e.name)}", f"label = {_q(_label(e, marked))}",
                      'threat = "model"']
        elif e.section == "sanitisers" and e.name:
            safe = "all" if e.safe_for == ["all"] else [k for k in e.safe_for if k in rules.TAINT_RULE_FOR]
            if safe:
                lines += ["", "[[sanitizer]]", f"name = {_q(e.name)}", f"safe_for = {_q(safe)}"]
    return lines


def _typed_pack(lang: str, entries: List[Entry], marked: bool) -> List[str]:
    lines = ['[pack]', f'name = "project-local-{lang}"', f'language = "{lang}"']
    for e in entries:
        where = ([f"types = {_q(e.types)}", f"methods = {_q(e.methods)}"] if e.types
                 else [f"functions = {_q(e.functions)}"])
        if e.section == "sinks" and e.kind in rules.TAINT_RULE_FOR:
            lines += ["", "[[sink]]", *where, f"args = [{int(e.arg)}]", f"category = {_q(e.kind)}",
                      f"label = {_q(_label(e, marked))}"]
        elif e.section == "sources":
            lines += ["", "[[source]]", *where, f"label = {_q(_label(e, marked))}"]
        elif e.section == "sanitisers":
            safe = "all" if e.safe_for == ["all"] else [k for k in e.safe_for if k in rules.TAINT_RULE_FOR]
            if safe:
                lines += ["", "[[sanitizer]]", *where, f"safe_for = {_q(safe)}"]
    return lines


def write_pack_files(entries: Iterable[Entry], folder: str, marked: bool = False,
                     include_sanitisers: bool = True) -> List[str]:
    """Real pack files, one per language, for the engines to load; returns their paths."""
    by_lang: Dict[str, List[Entry]] = {}
    for e in entries:
        if e.status == "rejected" or (e.section == "sanitisers" and not include_sanitisers):
            continue
        by_lang.setdefault(e.language, []).append(e)
    paths = []
    for lang, es in sorted(by_lang.items()):
        if lang == "python":
            lines = _python_pack(es, marked)
        elif lang in ("java", "csharp", "go", "javascript", "php"):
            lines = _typed_pack(lang, [e for e in es if e.types or e.functions], marked)
        else:
            continue
        if not any(l.startswith("[[") for l in lines):
            continue
        p = os.path.join(folder, f"project-local-{lang}.toml")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        paths.append(p)
    return paths


def marked_id(text: str) -> Optional[str]:
    m = _MARK_RX.search(text or "")
    return m.group(1) if m else None


# -- the files of a project --------------------------------------------------------------------

def paths(root: str):
    base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    return os.path.join(base, PROPOSED), os.path.join(base, LOCAL)


def merge(root: str, new: List[Entry]) -> List[Entry]:
    """Add new proposals to proposed.toml (an identity already proposed, approved or rejected is not
    proposed again); returns every entry now in the file."""
    prop_path, local_path = paths(root)
    current = load(prop_path)
    known = {e.identity() for e in current} | {e.identity() for e in load(local_path)}
    taken = {e.id for e in current} | {e.id for e in load(local_path)}
    for e in new:
        if e.identity() in known:
            continue
        if e.id in taken:
            e.id = make_id(e.call, e.section, taken)
        taken.add(e.id)
        known.add(e.identity())
        current.append(e)
    save(prop_path, current, PROPOSED_HEADER)
    return current


def approve(root: str, entry_id: str) -> Entry:
    prop_path, local_path = paths(root)
    current = load(prop_path)
    e = next((x for x in current if x.id == entry_id), None)
    if e is None:
        raise ValueError(f"no proposal {entry_id!r} in {prop_path}")
    if e.status == "rejected":
        raise ValueError(f"{entry_id} was rejected; edit {prop_path} to set status = \"proposed\" first")
    local = [x for x in load(local_path) if x.id != entry_id]
    e.status = "approved"
    local.append(e)
    save(local_path, local, LOCAL_HEADER)
    save(prop_path, [x for x in current if x.id != entry_id], PROPOSED_HEADER)
    return e


def would_hide(root: str, entry: Entry, opts=None) -> list:
    """The findings of a scan of ``root`` that approving ``entry`` (a sanitiser) would make disappear."""
    import shutil
    import tempfile
    from dataclasses import replace
    from ..engine import ScanOptions, scan
    opts = opts or ScanOptions()
    before = scan(root, opts)
    tmp = tempfile.mkdtemp(prefix="opensast-approve-")
    try:
        extra = write_pack_files([replace(entry, status="approved")], tmp)
        after = scan(root, replace(opts, models=list(opts.models) + extra)) if extra else before
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    still = {f.fingerprint() for f in after.findings}
    return [f for f in before.findings if f.fingerprint() not in still]


def reject(root: str, entry_id: str) -> Entry:
    prop_path, _ = paths(root)
    current = load(prop_path)
    e = next((x for x in current if x.id == entry_id), None)
    if e is None:
        raise ValueError(f"no proposal {entry_id!r} in {prop_path}")
    e.status = "rejected"
    save(prop_path, current, PROPOSED_HEADER)
    return e
