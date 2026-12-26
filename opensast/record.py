"""What each rule has proved on projects it was never tuned on, and the severity it may report.

HIGH is earned. ``rule_record.toml`` holds, per rule, how its HIGH and CRITICAL findings were judged on
unseen projects (docs/PRECISION.md). Until a rule has enough of them, and enough are real, its findings
are rated MEDIUM at most; ``Finding.impact`` keeps what the rule would rate, for sorting and reading.

``python -m bench.rule_record`` rebuilds the file from the verdicts.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, Optional

from .models import Finding, Rule, Severity

PATH = os.path.join(os.path.dirname(__file__), "rule_record.toml")
MIN_JUDGED, MIN_SHARE, MIN_PROJECTS = 10, 0.8, 3
CAP = Severity.MEDIUM


@dataclass(frozen=True)
class Record:
    judged: int = 0          # HIGH and CRITICAL findings somebody judged by reading the code
    real: int = 0            # ... that were worth acting on
    projects: int = 0        # unseen projects with a judged finding
    projects_real: int = 0   # ... with a real one

    @property
    def proven(self) -> bool:
        return self.judged >= MIN_JUDGED and self.real >= MIN_SHARE * self.judged and self.projects_real >= MIN_PROJECTS

    def __str__(self) -> str:
        return f"{self.real} of {self.judged} judged findings real" if self.judged else "no judged findings yet"


def parse(data: dict) -> Dict[str, Record]:
    """Add up a rule's sets. ``counts_from = 4`` starts a rule over at set 4: sets before its checks were
    rewritten say nothing about it any more, for or against."""
    out = {}
    for rule_id, sets in data.get("rules", {}).items():
        first = int(sets.get("counts_from", 1))
        rows = [v for k, v in sets.items() if k.startswith("set") and int(k[3:]) >= first]
        out[rule_id] = Record(*(sum(col) for col in zip(*rows))) if rows else Record()
    return out


@lru_cache(maxsize=1)
def records() -> Dict[str, Record]:
    from .packs import toml_lite
    return parse(toml_lite.load_file(PATH)[0])


def of(rule_id: str) -> Record:
    return records().get(rule_id, Record())


def rated(rule: Rule, severity: Optional[Severity] = None) -> Severity:
    """The severity ``rule`` may report: its own (or ``severity``), at most MEDIUM until it is proven."""
    severity = rule.severity if severity is None else severity
    return severity if of(rule.id).proven else min(severity, CAP)


# ---------------------------------------------------------------- what the engine did not understand

TESTED = "tested by "                      # the trace step python_taint_v2 leaves where it could not read a check
_UNSURE = " without sanitisation."
_OWN_HELPER = re.compile(r"returned from (\S*(?:escap|saniti[sz]|clean|encod|purif|valid|safe|filter|strip)\w*\(\))", re.I)


def not_understood(f: Finding) -> str:
    """One sentence on the first check or helper in the trace that the engine could not read, or ''."""
    for s in f.trace:
        at = f"line {s.line}" if s.file == f.file else f"{s.file}:{s.line}"
        if s.message.startswith(TESTED):
            return f"On the way {s.message[len(TESTED):]} ({at}) tests it; the engine could not tell what that test allows."
        m = _OWN_HELPER.search(s.message)
        if m:
            return f"On the way it goes through {m.group(1)} ({at}); the engine could not confirm that this makes it safe."
    return ""


def settle(f: Finding) -> None:
    """The last word on a finding's severity, and an honest message: a credential its provider accepted
    is proof in itself, and a detector the team wrote keeps the severity they gave it; anything else is HIGH only
    from a proven rule, on a path the engine understood."""
    unread = not_understood(f)
    if f.message.endswith(_UNSURE):
        f.message = f.message[:-len(_UNSURE)] + (f". {unread}" if unread else
                                                 "; the engine recognised no check or sanitiser on the way.")
    f.impact = f.severity
    if f.extra.get("verification") != "verified" and not f.extra.get("custom_detector"):
        f.severity = min(rated(f.rule, f.severity), CAP if unread else f.severity)


def why(f: Finding) -> str:
    """Why a finding is rated below its impact, for the reports; '' when it is not."""
    if f.impact is None or f.impact <= f.severity:
        return ""
    reason = "a check on the way was not understood" if of(f.rule.id).proven else f"rule not proven: {of(f.rule.id)}"
    return f"impact {f.impact.name.lower()}, {reason}"
