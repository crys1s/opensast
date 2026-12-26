"""Which findings go to the model, and in which groups.

* Never sent: suppressed (``sast-ignore``/``nosec``) and baselined findings, hard-coded secrets
  and dependency advisories (version lookups, not reasoning), and the old review agent's own
  ``SAST-AI-001`` leads.
* Duplicates share one verdict: same rule, same sink file and normalised sink code, and the same
  trace once line numbers are removed. The first finding of a group (most severe) is the one sent.
* Severity here is the impact (``Finding.potential``): what the finding is if it is true, not what its rule has earned.
* Highest severity first; ``--triage-max-findings`` caps the groups after de-duplication. When
  there are more groups than the cap, a quarter of it (``COVERAGE_SHARE``) is kept for
  coverage-tier findings, which are all low confidence and would otherwise never be reached.
* ``--triage-min-severity`` leaves out findings below a severity before grouping; they stay in
  the report without a verdict and are counted apart (``below_severity``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set, Tuple

from ..models import Finding, Severity

SKIP_CATEGORIES = {"secrets", "dependencies", "review"}
COVERAGE_SHARE = 0.25
_DIGITS = re.compile(r"\d+")


@dataclass
class Group:
    key: tuple
    findings: List[Finding] = field(default_factory=list)

    @property
    def rep(self) -> Finding:
        return self.findings[0]


def eligible(f: Finding, baseline: Optional[Set[str]] = None) -> bool:
    if f.suppressed or f.extra.get("detector") or f.rule.category in SKIP_CATEGORIES:
        return False
    if baseline and (f.fingerprint() in baseline or f.legacy_fingerprint() in baseline):
        return False
    return True


def group_key(f: Finding) -> tuple:
    trace = tuple((s.file, _DIGITS.sub("#", s.message)) for s in f.trace)
    return (f.rule.id, f.file, " ".join(f.snippet.split()), trace)


def order(f: Finding):
    return (-int(f.potential), -int(f.confidence), f.file, f.line, f.rule.id)


def below_severity(findings: Iterable[Finding], min_severity: str = "INFO",
                   baseline: Optional[Set[str]] = None) -> int:
    """Findings that would be triaged but are below ``min_severity``."""
    floor = Severity[min_severity.upper()]
    return sum(1 for f in findings if eligible(f, baseline) and f.potential < floor)


def prefilter(findings: Iterable[Finding], max_groups: int,
              baseline: Optional[Set[str]] = None,
              min_severity: str = "INFO") -> Tuple[List[Group], List[Group], int]:
    """(groups to triage, groups over the limit, findings never sent). Findings below
    ``min_severity`` are left out and not counted here (see ``below_severity``)."""
    groups: dict = {}
    dropped = 0
    floor = Severity[min_severity.upper()]
    for f in sorted(findings, key=order):
        if not eligible(f, baseline):
            dropped += 1
            continue
        if f.potential < floor:
            continue
        k = group_key(f)
        groups.setdefault(k, Group(k)).findings.append(f)
    ordered = list(groups.values())
    limit = max(0, max_groups)
    if len(ordered) <= limit:
        return ordered, [], dropped
    # over the limit: coverage-tier findings (all low confidence) would never be reached, though that tier
    # exists to be triaged, so they keep a share of the slots
    cov = [g for g in ordered if g.rep.extra.get("tier") == "coverage"]
    strict = [g for g in ordered if g.rep.extra.get("tier") != "coverage"]
    reserve = min(len(cov), int(limit * COVERAGE_SHARE))
    take = strict[:limit - reserve]
    take += cov[:limit - len(take)]
    chosen = {id(g) for g in take}
    take.sort(key=lambda g: order(g.rep))
    return take, [g for g in ordered if id(g) not in chosen], dropped
