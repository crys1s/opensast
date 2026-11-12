"""What the human-readable reports (HTML, Markdown) share: ordering and labels."""
from __future__ import annotations

import datetime
from typing import Dict, List

from .. import rules
from ..models import Severity

SEVERITY_ORDER = [s for s in sorted(Severity, reverse=True)]
VERDICT_LABEL = {"true_positive": "Likely real", "false_positive": "Likely false positive", "uncertain": "Uncertain",
                 "agent_reported": "Reported by the review agent"}


def ordered(findings) -> List:
    """Most severe first, then by file and line; suppressed findings last."""
    return sorted(findings, key=lambda f: (f.suppressed, -int(f.severity), -int(f.confidence), f.file, f.line,
                                           f.rule.id))


def by_file(findings) -> Dict[str, list]:
    out: Dict[str, list] = {}
    for f in ordered(findings):
        out.setdefault(f.file, []).append(f)
    return out


def generated_at() -> str:
    return datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z").strip()


def owasp_label(code: str, year: int = 2021) -> str:
    return (rules.OWASP_TOP10_2025 if year == 2025 else rules.OWASP_TOP10).get(code, code)


def location(f) -> str:
    return f"{f.file}:{f.line}"
