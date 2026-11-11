"""Core data types shared by every analyzer and reporter."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.strip().upper()]

    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    def security_score(self) -> str:
        # GitHub code scanning reads `security-severity` (0.0-10.0) from rule properties.
        return {0: "0.0", 1: "3.0", 2: "5.5", 3: "8.0", 4: "9.5"}[int(self)]


class Confidence(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2

    @classmethod
    def parse(cls, value: str) -> "Confidence":
        return cls[value.strip().upper()]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    cwe: int
    severity: Severity
    category: str
    remediation: str
    languages: tuple = ("*",)
    owasp: str = ""
    cwes: tuple = ()          # related CWEs this rule also detects (e.g. path traversal -> CWE-73)

    @property
    def cwe_id(self) -> str:
        return f"CWE-{self.cwe}"

    @property
    def all_cwes(self) -> tuple:
        return (self.cwe,) + tuple(c for c in self.cwes if c != self.cwe)


@dataclass
class TraceStep:
    """One hop in a source-to-sink data flow."""
    file: str
    line: int
    column: int
    message: str


@dataclass
class Finding:
    rule: Rule
    file: str
    line: int
    column: int
    message: str
    snippet: str
    severity: Severity
    confidence: Confidence
    end_line: Optional[int] = None
    trace: List[TraceStep] = field(default_factory=list)
    suppressed: bool = False
    extra: Dict[str, str] = field(default_factory=dict)   # e.g. detector, verification, commit
    scope: str = ""          # enclosing function or method, set by the engine
    occurrence: int = 0      # n-th finding with the same rule, scope and code, set by the engine

    def fingerprint(self) -> str:
        """Stable id used for baselines and SARIF.

        Built from the rule, the enclosing function, the whitespace-normalised code and an
        occurrence counter, but not the file path or line number: moving code within a file,
        moving a function to another file or renaming a file keeps the same id.
        """
        if self.extra.get("secret_hash"):
            raw = f"v2|{self.rule.id}|{self.extra['secret_hash']}|{self.occurrence}"
        else:
            normalised = " ".join(self.snippet.split())
            raw = f"v2|{self.rule.id}|{self.scope}|{normalised}|{self.occurrence}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def legacy_fingerprint(self) -> str:
        """The 0.3.0 fingerprint (rule, file, normalised line); baselines written by 0.3.0 still match it.

        It is built from the rule, the file and the whitespace-normalised source line,
        so moving code up or down does not create a "new" finding.
        """
        normalised = " ".join(self.snippet.split())
        raw = f"{self.rule.id}|{self.file}|{normalised}"
        if self.extra.get("secret_hash"):
            # secrets are identified by the credential itself, so the same key found in ten
            # commits or moved to another line is still one known (baselined) finding
            raw = f"{self.rule.id}|{self.file}|{self.extra['secret_hash']}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule.id,
            "rule_name": self.rule.name,
            "category": self.rule.category,
            "cwe": self.rule.cwe_id,
            "cwes": [f"CWE-{c}" for c in self.rule.all_cwes],
            "owasp": self.rule.owasp,
            "severity": self.severity.name,
            "confidence": self.confidence.name,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line or self.line,
            "message": self.message,
            "snippet": self.snippet,
            "remediation": self.rule.remediation,
            "fingerprint": self.fingerprint(),
            "legacy_fingerprint": self.legacy_fingerprint(),
            **({"secret": {k: v for k, v in self.extra.items() if not k.startswith("_")}} if self.extra else {}),
            "trace": [
                {"file": s.file, "line": s.line, "column": s.column, "message": s.message}
                for s in self.trace
            ],
        }
