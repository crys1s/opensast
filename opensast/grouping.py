"""One problem, one entry: findings of the same rule for the same reason are shown once, with a list of places.

The scan result itself keeps every finding, and so do JSON and SARIF, each with the ``cause`` it shares with others: a
baseline, or a code-scanning page, has to notice a *new* place of a known problem.
"""
from __future__ import annotations

import hashlib
import re
from typing import Dict, Iterable, List, Tuple

# Rules about one route or handler: their message names it
_PER_ROUTE = ("SAST-ACL-", "SAST-AUTHZ-", "SAST-RATE-", "SAST-CSRF-")
_NAMED = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`|\b(?:GET|POST|PUT|PATCH|DELETE|ANY|ALL|HEAD|OPTIONS)\s+/?\S*|\d+")


def cause(f) -> str:
    """An id shared by the findings with one reason and one kind of fix."""
    if f.extra.get("secret_hash"):
        reason = f.extra["secret_hash"]                               # one credential, wherever it is written
    elif f.rule.id.startswith(_PER_ROUTE):
        reason = f"{f.file}|{_NAMED.sub('_', f.message)}"             # the routes of one file, set up together
    elif len(f.trace) > 1:
        first = f.trace[0]
        reason = f"{f.message}|{first.file}:{first.line}|{' '.join(f.snippet.split())}"   # one value, the same call
    else:
        reason = f.message                                            # "Empty catch block."
    raw = f"{f.rule.id}|{f.severity.name}|{f.potential.name}|{f.confidence.name}|{reason}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def entries(findings: Iterable, notes: Dict[int, str] = None) -> Tuple[List, Dict[int, List]]:
    """(the first finding of each entry in the given order, id(first) -> every finding of that entry). A finding with a
    review or an explanation of its own is not folded into another."""
    first: Dict[tuple, object] = {}
    places: Dict[int, List] = {}
    for f in findings:
        t = f.triage or {}
        own = id(f) if f.review or f.ai or t.get("found_via") else ""
        key = (cause(f), f.suppressed, f.extra.get("tier", ""), t.get("verdict", ""), t.get("reason", ""), (notes or {}).get(id(f), ""), own)
        lead = first.setdefault(key, f)
        places.setdefault(id(lead), []).append(f)
    return list(first.values()), places
