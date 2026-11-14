"""Verdict validation and the downgrade rules.

After the model answers, ``check`` applies, in order:

* every evidence quote must appear verbatim (whitespace aside) in the seed bundle or in a tool
  result of this conversation, or the verdict becomes ``needs_human`` (``unverified_evidence``);
* true and false positives must cite at least one line (``no_evidence``);
* a ``false_positive`` must cite code (a sanitiser, guard, cast or dead-code line); if every quote
  is only a comment or a string it becomes ``needs_human`` (``comment_only_evidence``), which is
  also what stops a prompt injection planted in a comment from clearing a finding;
* engine facts are a separate evidence category: an item citing a line the engine knows about
  (a sanitiser it applied, a flow it stopped, a resolved call, a definition) gets an ``engine``
  note. A ``false_positive`` whose only code evidence is a sanitiser the engine applied on this
  very path, and found safe only for other sink kinds, becomes ``needs_human``
  (``contradicts_engine``): HTML-escaping does not make SQL safe;
* a confidence below ``min_confidence`` becomes ``needs_human`` (``low_confidence``).

A refusal, malformed output after one retry, or a budget stop is ``needs_human`` with the reason
``model_refused``, ``invalid_output`` or ``budget``.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .prompts import ANSWERS

SCHEMA_VERSION = 1
VERDICTS = ("true_positive", "false_positive", "needs_human")
DOWNGRADES = ("unverified_evidence", "no_evidence", "comment_only_evidence", "contradicts_engine", "low_confidence",
              "model_refused", "invalid_output", "budget", "provider_error")
MAX_TEXT = 2000
_WS = re.compile(r"\s+")
_LINE_PREFIX = re.compile(r"^\s*\d+\s+(?=\S)")
_STRINGS = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')
_COMMENTS = re.compile(r"/\*[\s\S]*?\*/|<!--[\s\S]*?-->|(?:^|\s)(?:#|//).*$|^\s*\*.*$|^\s*(?:/\*|\*/).*$", re.M)
_CODE_MARK = re.compile(r"[(){}\[\]=<>!&|+*/%;]|\b(?:if|return|raise|throw|assert|def|function|try|except|catch|"
                        r"else|elif|for|while|import|new|await|yield)\b")


def norm(text: str) -> str:
    return _WS.sub(" ", text or "").strip()


def parse(raw) -> Tuple[Optional[dict], Optional[str]]:
    """(clean verdict, None) or (None, what is wrong) for the model's submit_verdict input."""
    if not isinstance(raw, dict):
        return None, "the answer must be an object"
    v = raw.get("verdict")
    if v not in VERDICTS:
        return None, f"verdict must be one of {', '.join(VERDICTS)}"
    try:
        conf = float(raw.get("confidence"))
    except (TypeError, ValueError):
        return None, "confidence must be a number from 0 to 1"
    if not 0.0 <= conf <= 1.0:
        return None, "confidence must be a number from 0 to 1"
    ev = raw.get("evidence", [])
    if isinstance(ev, dict):
        ev = [ev]
    if not isinstance(ev, list):
        return None, "evidence must be a list of {file, line, quote}"
    evidence = []
    for e in ev:
        if not isinstance(e, dict) or not isinstance(e.get("quote"), str) or not e.get("quote").strip():
            return None, "every evidence item needs a non-empty quote"
        try:
            line = int(e.get("line"))
        except (TypeError, ValueError):
            return None, "every evidence item needs a line number"
        item = {"file": str(e.get("file", ""))[:300], "line": line, "quote": e["quote"][:500]}
        if e.get("hop") is not None:
            try:
                item["hop"] = int(e["hop"])
            except (TypeError, ValueError):
                pass
        evidence.append(item)
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None, "reason must be a non-empty string"
    checklist = {}
    if isinstance(raw.get("checklist"), dict):
        for k, a in raw["checklist"].items():
            a = str(a).strip().lower()
            checklist[str(k)[:60]] = a if a in ANSWERS else "unknown"
    out = {"verdict": v, "confidence": round(conf, 3), "evidence": evidence, "checklist": checklist,
           "reason": reason.strip()[:MAX_TEXT]}
    for k in ("fix", "exploitability"):
        if isinstance(raw.get(k), str) and raw[k].strip():
            out[k] = raw[k].strip()[:MAX_TEXT]
    return out, None


def code_only(quote: str) -> bool:
    """True when the quote is code, not only a comment or a string literal."""
    lines = [_LINE_PREFIX.sub("", l) for l in (quote or "").splitlines()]
    text = _STRINGS.sub(" ", "\n".join(lines))
    text = _COMMENTS.sub(" ", text)
    return bool(re.search(r"[A-Za-z_]", text)) and bool(_CODE_MARK.search(text))


class Corpus:
    """What the model was shown in one conversation: quotes must come from here."""

    def __init__(self, *texts: str):
        self._raw: List[str] = []
        self._flat = ""
        for t in texts:
            self.add(t)

    def add(self, text: str):
        if not text:
            return
        self._raw.append(text)
        plain = "\n".join(_LINE_PREFIX.sub("", l) for l in text.splitlines())
        self._flat += "\n" + norm(text) + "\n" + norm(plain)

    def contains(self, quote: str) -> bool:
        q = norm("\n".join(_LINE_PREFIX.sub("", l) for l in (quote or "").splitlines()))
        return bool(q) and (q in self._flat)

    def texts(self) -> List[str]:
        return list(self._raw)


def needs_human(code: str, reason: str = "", base: Optional[dict] = None) -> dict:
    out = dict(base or {"evidence": [], "checklist": {}})
    out.update({"verdict": "needs_human", "downgrade": code,
                "reason": (f"{code}: {reason}" if reason else code)[:MAX_TEXT]})
    out.setdefault("confidence", 0.0)
    return out


def check(v: dict, corpus: Corpus, min_confidence: float, engine=None) -> dict:
    """Apply the downgrade rules to a parsed verdict. ``engine(evidence)``: per item, (what the
    engine's facts say about the cited line or None, whether it is a wrong-context sanitiser)."""
    if engine is not None and v["evidence"]:
        judged = engine(v["evidence"])
        v = dict(v, evidence=[dict(e, engine=note) if note else e for e, (note, _w) in zip(v["evidence"], judged)])
        code = [(e, wrong) for e, (_n, wrong) in zip(v["evidence"], judged) if code_only(e["quote"])]
        if v["verdict"] == "false_positive" and code and all(wrong for _e, wrong in code) and \
                all(corpus.contains(e["quote"]) for e in v["evidence"]):
            return needs_human("contradicts_engine", "was false_positive, but the cited sanitiser is one the engine "
                               f"applied on this path and found safe for other sink kinds only "
                               f"({code[0][0]['engine']}). Model reason: {v['reason']}", v)
    missing = [e for e in v["evidence"] if not corpus.contains(e["quote"])]
    if missing:
        return needs_human("unverified_evidence", f"was {v['verdict']}; quote not found in what the model was shown: "
                           f"{missing[0]['quote'][:120]!r}. Model reason: {v['reason']}", v)
    if v["verdict"] in ("true_positive", "false_positive") and not v["evidence"]:
        return needs_human("no_evidence", f"was {v['verdict']} without a cited line. Model reason: {v['reason']}", v)
    if v["verdict"] == "false_positive" and not any(code_only(e["quote"]) for e in v["evidence"]):
        return needs_human("comment_only_evidence", "was false_positive, but the only evidence is comments or "
                           f"strings, which never make code safe. Model reason: {v['reason']}", v)
    if v["verdict"] != "needs_human" and v["confidence"] < min_confidence:
        return needs_human("low_confidence", f"was {v['verdict']} at confidence {v['confidence']:.2f} "
                           f"(below {min_confidence:.2f}). Model reason: {v['reason']}", v)
    return v
