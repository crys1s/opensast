"""PHP model packs: the Java/C# pack format (``packs.java_model``) with PHP's shape.

PHP code mostly calls global functions, so a PHP pack names them with ``functions = [...]``
(stored as members of the pseudo-type ``<php>``); class methods are named with
``types``/``methods`` as for Java (``mysqli`` ``query``). PHP names are case-insensitive,
so every name is lowercased. Superglobals get their own section:

    [[superglobal]]
    names = ["_GET", "_POST"]
    label = "HTTP request data ($_{name})"
    keys = ["REQUEST_URI"]      # optional: only these keys are untrusted ($_SERVER)
    local = true                # optional: only with --local-sources

The built-in packs are in ``opensast/packs/php``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, Optional, Sequence

from . import ModelError, _read, pack_files
from .java_model import JavaModel, add_pack

PACK_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "php")
FUNCTIONS = "<php>"                    # the pseudo-type of global functions


@dataclass
class Superglobal:
    name: str
    label: str
    keys: Optional[frozenset] = None
    local: bool = False


@dataclass
class PHPModel(JavaModel):
    superglobals: Dict[str, Superglobal] = field(default_factory=dict)


def _norm_type(t: str) -> str:
    return t.lstrip("\\").lower()


def _prepare(path: str, data: dict) -> dict:
    """``functions`` -> ``types = ["<php>"]``; every name lowercased."""
    out = {}
    for section, value in data.items():
        if section in ("pack", "superglobal"):
            continue
        if section == "subtypes":
            out[section] = {_norm_type(k): [_norm_type(x) for x in (v if isinstance(v, list) else [v])]
                            for k, v in value.items()}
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
                e["methods"] = [f.lower() for f in (fns if isinstance(fns, list) else [fns])]
            else:
                if "types" in e:
                    e["types"] = [_norm_type(t) for t in (e["types"] if isinstance(e["types"], list) else [e["types"]])]
                for k in ("methods", "method"):
                    if k in e:
                        e[k] = [m.lower() for m in e[k]] if isinstance(e[k], list) else e[k].lower()
            if section == "returns" and isinstance(e.get("returns"), str):
                e["returns"] = _norm_type(e["returns"])
            entries.append(e)
        out[section] = entries
    out["pack"] = data["pack"]
    return out


def load(extra: Sequence[str] = (), builtin: bool = True) -> PHPModel:
    from .. import rules
    model = PHPModel()
    files = (pack_files([PACK_DIR]) if builtin else []) + pack_files(extra)
    for path in files:
        data = _read(path)
        pack = data.get("pack")
        if not isinstance(pack, dict) or not isinstance(pack.get("name"), str):
            raise ModelError(f"{path}: [pack]: every pack needs a [pack] table with a name")
        if pack.get("language", "python") != "php":
            continue
        for i, sg in enumerate(data.get("superglobal", []), 1):
            where = f"{path}: [[superglobal]] #{i}"
            if not isinstance(sg, dict) or not sg.get("names") or not sg.get("label"):
                raise ModelError(f"{where}: needs 'names' and 'label'")
            bad = set(sg) - {"names", "label", "keys", "local"}
            if bad:
                raise ModelError(f"{where}: unknown key(s) {', '.join(sorted(bad))}")
            for n in (sg["names"] if isinstance(sg["names"], list) else [sg["names"]]):
                keys = frozenset(sg["keys"]) if sg.get("keys") else None
                model.superglobals[n] = Superglobal(n, sg["label"].replace("{name}", n), keys, bool(sg.get("local")))
        add_pack(model, path, _prepare(path, data), rules.TAINT_RULE_FOR)
    model.known_types.add(FUNCTIONS)
    return model


_DEFAULT: Optional[PHPModel] = None


def default() -> PHPModel:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = load()
    return _DEFAULT
