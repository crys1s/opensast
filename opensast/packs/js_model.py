"""JavaScript/TypeScript model packs: the Java/C# pack format (``packs.java_model``) with
JavaScript's shape.

Types in a JavaScript pack are of three kinds:

* **modules**, named as you ``require`` or ``import`` them: ``child_process``, ``fs``,
  ``express``. ``exec`` on ``child_process`` is ``require("child_process").exec(...)``, and
  also ``exec(...)`` after ``const {exec} = require("child_process")``. A module that is
  called itself (``express()``, ``axios(url)``) has the method ``()``.
* **values** the modules hand out, named ``module.Type`` by convention: ``express.Request``
  (``[[returns]]`` says where they come from: ``express`` ``()`` returns
  ``express.Application``).
* ``<any>``: any receiver whose type is unknown, for method names distinctive enough to
  be a sink whatever they are called on (``.query(sql)``, ``.innerHTML = x``).

Global functions (``eval``, ``fetch``, ``setTimeout``) are named with ``functions = [...]``
(the pseudo-type ``<js>``). Two sections are JavaScript's own:

    [[param_type]]               # a parameter with this name and no type is one of these
    names = ["req", "request"]
    type = "express.Request"

    [[global]]                   # a free variable with this name (not declared in the file)
    names = ["document"]
    type = "Document"

The built-in packs are in ``opensast/packs/javascript``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, Optional, Sequence

from . import ModelError, _read, pack_files
from .java_model import JavaModel, add_pack

PACK_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "javascript")
FUNCTIONS = "<js>"                     # the pseudo-type of global functions
ANY = "<any>"                          # any receiver of unknown type


@dataclass
class JSModel(JavaModel):
    param_types: Dict[str, str] = field(default_factory=dict)     # parameter name -> type
    globals: Dict[str, str] = field(default_factory=dict)         # free variable name -> type


def _prepare(path: str, data: dict) -> dict:
    out = {}
    for section, value in data.items():
        if section in ("pack", "param_type", "global"):
            continue
        if not isinstance(value, list):
            out[section] = value
            continue
        entries = []
        for i, e in enumerate(value, 1):
            if not isinstance(e, dict):
                raise ModelError(f"{path}: [[{section}]] #{i}: expected a table")
            e = dict(e)
            if "functions" in e:
                if "types" in e or "methods" in e:
                    raise ModelError(f"{path}: [[{section}]] #{i}: use either 'functions' or 'types' and 'methods'")
                fns = e.pop("functions")
                e["types"] = [FUNCTIONS]
                e["methods"] = fns if isinstance(fns, list) else [fns]
            entries.append(e)
        out[section] = entries
    out["pack"] = data["pack"]
    return out


def _named_types(model: JSModel, path: str, data: dict, section: str, table: Dict[str, str]):
    for i, e in enumerate(data.get(section, []), 1):
        where = f"{path}: [[{section}]] #{i}"
        if not isinstance(e, dict) or not e.get("names") or not isinstance(e.get("type"), str):
            raise ModelError(f"{where}: needs 'names' and 'type'")
        bad = set(e) - {"names", "type"}
        if bad:
            raise ModelError(f"{where}: unknown key(s) {', '.join(sorted(bad))}")
        for n in (e["names"] if isinstance(e["names"], list) else [e["names"]]):
            table[n] = e["type"]
        model.known_types.add(e["type"])


def load(extra: Sequence[str] = (), builtin: bool = True, codeql: bool = True, codeql_sources: bool = False) -> JSModel:
    from .. import rules
    from .java_model import CODEQL_DIR
    model = JSModel()
    files = []
    if builtin:
        files = pack_files([PACK_DIR])
        d = os.path.join(CODEQL_DIR, "javascript")             # CodeQL models (MIT; THIRD_PARTY.md)
        if codeql and os.path.isdir(d):
            files += [f for f in pack_files([d]) if codeql_sources or not f.endswith("-sources.toml")]
    files += pack_files(extra)
    for path in files:
        data = _read(path)
        pack = data.get("pack")
        if not isinstance(pack, dict) or not isinstance(pack.get("name"), str):
            raise ModelError(f"{path}: [pack]: every pack needs a [pack] table with a name")
        if pack.get("language", "python") != "javascript":
            continue
        _named_types(model, path, data, "param_type", model.param_types)
        _named_types(model, path, data, "global", model.globals)
        add_pack(model, path, _prepare(path, data), rules.TAINT_RULE_FOR)
    model.known_types.update({FUNCTIONS, ANY})
    return model


_DEFAULT: Optional[JSModel] = None


def default() -> JSModel:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = load()
    return _DEFAULT
