"""Compare the route inventory with an OpenAPI (3.x) or Swagger (2.0) file (plan G6.1, API9:2023).

``opensast routes PATH --openapi spec.yaml`` lists the routes the code serves that the spec does not
document (shadow or forgotten endpoints) and the operations the spec documents that no route in the
code serves (removed, renamed, or served by something OpenSAST does not parse). JSON is read with the
standard library; YAML with PyYAML when it is installed, else with a small reader that understands
the ``paths:`` block, ``servers: - url:`` and ``basePath:``.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _norm(path: str) -> str:
    p = re.sub(r":\w+\??|\{[^}]*\}|<[^>]*>|\[[^\]]*\]|\(\?P<\w+>[^)]*\)|\*\w*", "{}", path.strip() or "/")
    p = re.sub(r"/{2,}", "/", p).rstrip("/") or "/"
    return p.lower()


def _mini_yaml(text: str) -> dict:
    """Enough YAML for an OpenAPI file's paths, methods, servers and basePath."""
    spec: dict = {"paths": {}}
    lines = text.split("\n")
    in_paths, path_indent, cur = False, None, None
    for raw in lines:
        line = raw.split(" #", 1)[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        if indent == 0:
            in_paths = stripped.startswith("paths:")
            m = re.match(r"basePath:\s*['\"]?([^'\"]+)", stripped)
            if m:
                spec["basePath"] = m.group(1).strip()
            continue
        m = re.match(r"-\s*url:\s*['\"]?([^'\"\s]+)", stripped)
        if m and "servers" not in spec:
            spec["servers"] = [{"url": m.group(1)}]
        if not in_paths:
            continue
        key = re.match(r"""^['"]?(/[^'":]*|/)['"]?\s*:\s*$""", stripped)
        if key and (path_indent is None or indent == path_indent):
            path_indent, cur = indent, key.group(1)
            spec["paths"][cur] = {}
            continue
        mm = re.match(r"^(\w+)\s*:", stripped)
        if cur and path_indent is not None and indent > path_indent and mm and mm.group(1).lower() in METHODS:
            spec["paths"][cur][mm.group(1).lower()] = {}
    return spec


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if text.lstrip().startswith("{"):
        return json.loads(text)
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text) or {}
    except ImportError:
        return _mini_yaml(text)


def base_path(spec: dict) -> str:
    if spec.get("basePath"):
        return str(spec["basePath"]).rstrip("/")
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        url = str(servers[0]["url"])
        return (urlparse(url).path if "://" in url else url).rstrip("/")
    return ""


def operations(spec: dict) -> List[Tuple[str, str]]:
    """(METHOD, path as written, with the base path) for every operation in the spec."""
    base = base_path(spec)
    out = []
    for p, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        methods = [m for m in item if str(m).lower() in METHODS] or ["any"]
        for m in methods:
            out.append((str(m).upper(), base + str(p)))
    return out


def diff(routes, spec: dict) -> Dict[str, list]:
    """``undocumented``: routes in the code with no operation in the spec; ``missing``: operations in
    the spec that no route serves. A path matches with or without the spec's base path."""
    base = _norm(base_path(spec)) if base_path(spec) else ""
    ops = operations(spec)
    by_path: Dict[str, Set[str]] = {}
    for m, p in ops:
        np = _norm(p)
        by_path.setdefault(np, set()).add(m)
        if base and np.startswith(base):
            by_path.setdefault(_norm(np[len(base):] or "/"), set()).add(m)

    def documented(method: str, path: str) -> Optional[Set[str]]:
        return by_path.get(_norm(path))

    undocumented, served = [], set()
    for r in routes:
        if r.method in ("OPTIONS", "HEAD"):
            continue
        ms = documented(r.method, r.path)
        if ms is None or not (r.method == "ANY" or "ANY" in ms or r.method in ms):
            undocumented.append(r)
        else:
            served.add((_norm(r.path), r.method))
    code: Dict[str, Set[str]] = {}
    for r in routes:
        code.setdefault(_norm(r.path), set()).add(r.method)
    missing = []
    for m, p in ops:
        np = _norm(p)
        cands = [np] + ([_norm(np[len(base):] or "/")] if base and np.startswith(base) else [])
        if not any(c in code and (m == "ANY" or m in code[c] or "ANY" in code[c]) for c in cands):
            missing.append((m, p))
    return {"undocumented": undocumented, "missing": missing}
