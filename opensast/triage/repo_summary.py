"""The once-per-scan repository summary (about 2k tokens) the model sees before every finding.

Languages, frameworks, authentication middleware, the route inventory with guards, the project's
own approved sanitisers, and the model packs in use. It is built from the engine's data only, is
deterministic (no timestamps, no absolute paths) so it can sit before a prompt-cache breakpoint,
and never includes code.
"""
from __future__ import annotations

import glob
import os
from collections import Counter
from typing import List

MAX_CHARS = 8000
MAX_ROUTES = 40


def _pack_names(result, languages) -> List[str]:
    from ..packs import PACK_DIR
    base = os.path.dirname(PACK_DIR)
    names = []
    for lang in sorted(languages):
        d = os.path.join(base, lang)
        if os.path.isdir(d):
            files = sorted(os.path.splitext(os.path.basename(p))[0] for p in glob.glob(os.path.join(d, "*.toml")))
            if files:
                names.append(f"{lang}: {', '.join(files)}")
    return names


def build(result, extra_models=()) -> str:
    langs = {k: v for k, v in sorted(result.files_by_language.items()) if k not in ("config", "other", "backup")}
    out = ["Languages: " + (", ".join(f"{k} ({v} files)" for k, v in langs.items()) or "none detected")]
    inv = getattr(result, "routes", None)
    routes = list(inv.routes) if inv is not None else []
    if routes:
        fws = Counter(r.framework for r in routes)
        out.append("Frameworks (from routes): " + ", ".join(f"{k} ({v} routes)" for k, v in sorted(fws.items())))
        guards = Counter(g for r in routes for g in r.guards)
        if guards:
            out.append("Authentication/authorisation guards in use: " +
                       ", ".join(f"{g} ({n})" for g, n in sorted(guards.items(), key=lambda kv: (-kv[1], kv[0]))[:10]))
        if inv.global_guards:
            out.append("Global guards: " + "; ".join(f"{k}: {v}" for k, v in sorted(inv.global_guards.items())))
        out.append(f"Rate limiter: {inv.limiter or 'none found'}")
        open_n = sum(1 for r in routes if not r.guards and not r.public)
        out.append(f"Routes ({len(routes)}, {open_n} with no guard; first {min(len(routes), MAX_ROUTES)}):")
        for r in sorted(routes, key=lambda r: (r.file, r.line, r.method))[:MAX_ROUTES]:
            g = "; ".join(r.guards) if r.guards else (f"public: {r.public}" if r.public else "NO GUARD")
            out.append(f"  {r.method} {r.path} -> {g} ({r.file}:{r.line})")
    else:
        out.append("Routes: none found by the route inventory")
    local = os.path.join(result.root if os.path.isdir(result.root) else os.path.dirname(result.root),
                         ".opensast", "packs", "local.toml")
    if os.path.isfile(local):
        from . import proposals
        try:
            entries = proposals.load(local)
        except ValueError:
            entries = []
        sans = [e for e in entries if e.section == "sanitisers"]
        if sans:
            out.append("Project sanitisers (approved): " + ", ".join(f"{e.call} (safe for {', '.join(e.safe_for)})"
                                                                     for e in sans[:15]))
        if entries:
            out.append(f"Project model entries approved by a human: {len(entries)}")
    packs = _pack_names(result, {"javascript" if k in ("typescript",) else k for k in langs})
    if packs:
        out.append("Model packs: " + " | ".join(packs))
    if extra_models:
        out.append("Extra packs (--models): " + ", ".join(sorted(os.path.basename(m) for m in extra_models)))
    text = "\n".join(out)
    return text if len(text) <= MAX_CHARS else text[:MAX_CHARS] + "\n(summary truncated)"
