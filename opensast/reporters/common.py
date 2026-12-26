"""What the human-readable reports (HTML, Markdown) share: ordering and labels."""
from __future__ import annotations

import datetime
from typing import Dict, List

from .. import record, rules
from ..models import Severity

SEVERITY_ORDER = [s for s in sorted(Severity, reverse=True)]
VERDICT_LABEL = {"true_positive": "Likely real", "false_positive": "Likely false positive", "uncertain": "Uncertain",
                 "agent_reported": "Reported by the review agent"}
TRIAGE_LABEL = {"true_positive": "true positive", "false_positive": "likely false positive",
                "needs_human": "needs human review"}
LEADS_TITLE = "AI-only leads"
LEADS_NOTE = ("Reported by the AI code triage, not by the engine: unverified, always need a human, and never "
              "counted by --fail-on.")


def triage_head(t: dict) -> str:
    """'AI triage: true positive (confidence 0.92; model; escalated; from cache)'."""
    bits = [f"confidence {t.get('confidence', 0):.2f}"]
    if t.get("model"):
        bits.append(t["model"])
    if t.get("escalated"):
        bits.append("escalated")
    if t.get("cache_hit"):
        bits.append("from cache")
    if t.get("group_size", 1) > 1:
        bits.append(f"shared by {t['group_size']} findings")
    return f"AI triage: {TRIAGE_LABEL.get(t['verdict'], t['verdict'])} ({'; '.join(bits)})"


def found_via_note(t: dict) -> str:
    return (f"Found via proposed rule {t['found_via']} (an AI proposal the engine confirmed with this trace); "
            "not counted by --fail-on until `opensast packs approve` makes it a project rule.")


def ordered(findings) -> List:
    """Most severe first, then by file and line; suppressed findings last."""
    return sorted(findings, key=lambda f: (f.suppressed, -int(f.severity), -int(f.potential), -int(f.confidence), f.file, f.line,
                                           f.rule.id))


RATING_NOTE = (f"HIGH and CRITICAL are earned: a rule reports them once {record.MIN_JUDGED} or more of its findings on unseen "
               f"projects were judged and {record.MIN_SHARE:.0%} or more were real. The others are MEDIUM at most, "
               "with their impact beside them.")


def capped(findings) -> bool:
    return any(record.why(f) for f in findings)


def by_file(findings) -> Dict[str, list]:
    out: Dict[str, list] = {}
    for f in ordered(findings):
        out.setdefault(f.file, []).append(f)
    return out


COVERAGE_TITLE = "Coverage tier"
COVERAGE_NOTE = ("Found only by the broader --profile coverage pass (local and CodeQL sources, coverage packs "
                 "and rules). Low confidence: listed here until AI triage confirms them.")


def split_tier(findings):
    """(findings, coverage-tier findings that triage has not confirmed)."""
    main, extra = [], []
    for f in findings:
        confirmed = (getattr(f, "triage", None) or {}).get("verdict") == "true_positive"
        (extra if f.extra.get("tier") == "coverage" and not confirmed else main).append(f)
    return main, extra


def generated_at() -> str:
    return datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z").strip()


def owasp_label(code: str, year: int = 2021) -> str:
    return (rules.OWASP_TOP10_2025 if year == 2025 else rules.OWASP_TOP10).get(code, code)


def also_at(f, places, limit: int = 0) -> List[str]:
    """The other places of an entry: "app/a.py: lines 3, 9", one string per file."""
    files: Dict[str, list] = {}
    for p in places:
        if p is not f:
            files.setdefault(p.file, []).append(p.line)
    out = [f"{path}: line{'s' if len(lines) > 1 else ''} {', '.join(map(str, sorted(lines)))}" for path, lines in files.items()]
    if limit and len(out) > limit:
        out = out[:limit] + [f"and {len(out) - limit} more file(s); the JSON report lists every place"]
    return out


def location(f) -> str:
    return f"{f.file}:{f.line}"
