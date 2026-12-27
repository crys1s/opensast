"""TruffleHog-style secret scanning: detectors, decoders, git history and live verification.

Entry points:

* :func:`scan_text` finds secrets in one file's text (used by every ``opensast scan``).
* :func:`scan_git` finds secrets in every commit of a repository (``opensast secrets --git``).
* :func:`finalize` verifies hits if requested and turns them into :class:`~sast.models.Finding`.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .. import rules
from ..models import Confidence, Finding, Severity
from . import detectors, git as gitsrc
from .detectors import DETECTORS, FILL_IN, NON_PRODUCTION_PATH, Detector, load_custom, select
from .scanner import SecretHit, find_secrets, mask

VERIFICATION_STATES = ("verified", "invalid", "unknown", "not_checked")
detectors_mod = detectors
_LOCALE_PATH = re.compile(r"(?:^|/)(?:locales?|i18n|l10n|lang|langs|languages|translations?)/", re.I)


# translation files: data under a locale directory, or named for one (messages_fr.properties, fi.po)
_LOCALE_FILE = re.compile(
    r"(?:^|/)(?:locales?|i18n|l10n|lang|langs|languages|translations?)/(?:[^/]+/)*[^/]+\.(?:ini|json|ya?ml|properties|toml|php|[jt]sx?|xml)$|"
    r"(?:^|/)(?:i18n|l10n|lang|locales?|translations?)(?:[_.\-][\w\-]+)?\.(?:php|[jt]sx?)$|"
    r"(?:^|/)(?:locales?|messages|strings|translations?|i18n|l10n|lang|languages?|labels)(?:[_.-][a-z]{2,3}(?:[_-][a-z0-9]{2,4})?)?"
    r"\.(?:ini|json|ya?ml|properties|toml)$|"
    r"\.(?:po|pot|arb|strings|xliff|xlf)$", re.I)


def _ui_text(path: str, h: SecretHit) -> bool:
    """``password=Salasana`` in a translation file: a label, not a credential. A long value of
    letters and digits without spaces is still reported, and so is every provider's token."""
    if h.detector.name != "Generic secret" or not _LOCALE_FILE.search(path.replace("\\", "/")):
        return False
    # a .properties file writes other alphabets as \\u escapes: a word in Russian is not a mix of letters and digits
    v = re.sub(r"\\u[0-9a-fA-F]{4}", "\u00fc", h.secret)
    return not (len(v) >= 16 and " " not in v and re.search(r"\d", v) and re.search(r"[A-Za-z]", v))


@dataclass
class Located:
    """A hit plus where it was found."""
    hit: SecretHit
    file: str
    line: int
    column: int
    snippet: str
    commit: Optional[gitsrc.Commit] = None
    occurrences: int = 1
    commits: List[str] = field(default_factory=list)


def scan_text(path: str, text: str, detectors: Optional[List[Detector]] = None, generic: bool = True,
              bare_values: bool = False) -> List[Located]:
    detectors = DETECTORS if detectors is None else detectors
    out = []
    unix = path.replace("\\", "/")
    for h in find_secrets(text, detectors, generic=generic, bare_values=bare_values):
        if h.detector.rule_id == detectors_mod.DEFAULT and (NON_PRODUCTION_PATH.search(unix) or
                                                            _LOCALE_PATH.search(unix) or _LOCALE_FILE.search(unix)):
            continue   # documentation, tests and translations name defaults without using them
        if _ui_text(path, h):
            continue
        line = text.count("\n", 0, h.offset) + 1
        start = text.rfind("\n", 0, h.offset) + 1
        end = text.find("\n", h.offset)
        out.append(Located(h, path, line, h.offset - start + 1, text[start:end if end != -1 else None].strip()))
    return out


def scan_git(target: str, detectors: Optional[List[Detector]] = None, branch: Optional[str] = None,
             since_commit: Optional[str] = None, max_depth: Optional[int] = None,
             generic: bool = True) -> Tuple[List[Located], dict]:
    """Scan every added line in history. One result per (detector, secret, file), carrying
    the oldest commit that introduced it and how many commits contain it."""
    detectors = DETECTORS if detectors is None else detectors
    repo, tmp = gitsrc.open_repo(target)
    seen: Dict[tuple, Located] = {}
    stats = {"commits": set(), "chunks": 0}
    try:
        for chunk in gitsrc.iter_chunks(repo, branch, since_commit, max_depth):
            stats["chunks"] += 1
            stats["commits"].add(chunk.commit.sha)
            bare = chunk.path.rsplit("/", 1)[-1].lower().startswith(".env") or \
                chunk.path.lower().endswith((".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".yml", ".yaml"))
            for h in find_secrets(chunk.text, detectors, generic=generic, bare_values=bare):
                if _ui_text(chunk.path, h):
                    continue
                key = (h.detector.name, h.secret, chunk.path)
                if key in seen:
                    # git log lists newest first: keep walking back to the commit that introduced it
                    loc = seen[key]
                    loc.occurrences += 1
                    loc.commits.append(chunk.commit.sha)
                    loc.commit = chunk.commit
                    loc.line = chunk.line_of(h.offset)
                    loc.snippet = chunk.line_text(h.offset).strip()
                    continue
                seen[key] = Located(h, chunk.path, chunk.line_of(h.offset), 1, chunk.line_text(h.offset).strip(),
                                    chunk.commit, 1, [chunk.commit.sha])
        total = gitsrc.count_commits(repo, branch, since_commit)
    finally:
        gitsrc.cleanup(tmp)
    commits = min(total, max_depth) if max_depth else total
    return list(seen.values()), {"commits": commits or len(stats["commits"]), "chunks": stats["chunks"]}


def finalize(found: List[Located], verify: bool = False) -> List[Finding]:
    if verify:
        from .verify import verify_all
        verify_all([loc.hit for loc in found])
    return [to_finding(loc) for loc in found]


def to_finding(loc: Located) -> Finding:
    h, det = loc.hit, loc.hit.detector
    rule = rules.get(det.rule_id)
    severity = det.severity or rule.severity
    confidence = h.confidence
    if det.rule_id == detectors.GENERIC and NON_PRODUCTION_PATH.search(loc.file):
        confidence = Confidence.LOW   # e.g. SECRET_KEY = 'dev' in docs/ or tests/
    if det.rule_id == detectors.DEFAULT:
        what = f"'{h.key_name}' is set to a well-known default password"
    elif det is not None and det.name == "Generic secret":
        what = f"Hard-coded value for '{h.key_name}'"
    else:
        what = f"{det.name} found"
    if h.decoder != "plain":
        what += f" ({h.decoder}-encoded)"
    status = h.verification
    if status == "verified":
        severity, confidence = Severity.CRITICAL, Confidence.HIGH
        msg = f"{what}. VERIFIED: the provider accepted this credential, so it is live. Rotate it now."
    elif status == "invalid":
        severity, confidence = Severity.LOW, Confidence.LOW
        msg = f"{what}. The provider rejected it (revoked, rotated or not real)."
    else:
        msg = f"{what} in source." if loc.commit is None else f"{what} in git history."
    if loc.commit is not None:
        msg += f" Introduced in commit {loc.commit.sha[:10]}" + \
               (f" and present in {loc.occurrences} commits." if loc.occurrences > 1 else ".")

    snippet = loc.snippet
    if len(h.secret) >= 4:
        snippet = snippet.replace(h.secret, mask(h.secret))
    extra = {
        "detector": det.name,
        "masked": mask(h.secret),
        "secret_hash": hashlib.sha256(h.secret.encode()).hexdigest()[:16],
        "verification": status,
        "verifiable": "yes" if det.verifier else "no",
    }
    if h.commented:
        extra["commented"] = True
    if FILL_IN.search(h.secret):
        extra["fill_in"] = True
    if h.own_machine:
        extra["own_machine"] = True
    if h.verification_detail:
        extra["verification_detail"] = h.verification_detail
    if h.decoder != "plain":
        extra["decoder"] = h.decoder
    if det.custom:
        extra["custom_detector"] = "true"
    if loc.commit is not None:
        extra.update({"commit": loc.commit.sha, "author": loc.commit.author, "email": loc.commit.email,
                      "date": loc.commit.date, "commit_message": loc.commit.subject[:120],
                      "occurrences": str(loc.occurrences)})
    return Finding(rule, loc.file, loc.line, loc.column, msg, snippet[:200], severity, confidence, extra=extra)


__all__ = ["DETECTORS", "Detector", "Located", "SecretHit", "finalize", "load_custom", "mask", "scan_git",
           "scan_text", "select", "to_finding", "VERIFICATION_STATES"]
