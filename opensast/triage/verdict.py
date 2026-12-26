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
* every quote must also sit at the file and line it is cited at, in the file as scanned
  (``misplaced_evidence``): a real quote attached to the wrong line proves nothing about that line;
* a true or false positive whose deciding checklist questions (``critical = true`` in the
  checklist) are unknown or unanswered becomes ``needs_human`` (``critical_unknown``);
* a false positive that lists another outside value in the same call, not shown to be safe, becomes
  ``needs_human`` (``other_input_open``): the reported flow is harmless, the line may not be;
* a confidence below ``min_confidence`` becomes ``needs_human`` (``low_confidence``).

After escalation, ``reconcile`` keeps both assessments; a strong model reversing true/false
positive below ``DISAGREE_CONFIDENCE`` becomes ``needs_human`` (``model_disagreement``).

A refusal or malformed output after one retry is ``needs_human`` (``model_refused``,
``invalid_output``). A budget stop or provider failure is ``needs_human`` with ``status:
not_investigated``: the finding was not reviewed, which the report must not hide.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .prompts import ANSWERS

SCHEMA_VERSION = 1
VERDICTS = ("true_positive", "false_positive", "needs_human")
DOWNGRADES = ("unverified_evidence", "misplaced_evidence", "no_evidence", "comment_only_evidence",
              "contradicts_engine", "critical_unknown", "other_input_open", "low_confidence", "model_disagreement", "model_refused",
              "invalid_output", "budget", "provider_error")
NOT_INVESTIGATED = ("budget", "provider_error")   # these downgrades mean nobody looked at the finding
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
    others = raw.get("open_inputs")
    if isinstance(others, str):
        others = [others]
    if isinstance(others, list):
        others = [str(o).strip()[:200] for o in others if str(o).strip().lower() not in ("", "none", "n/a")][:10]
        if others:
            out["open_inputs"] = others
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


LINE_TOLERANCE = 3          # a quote may sit this many lines from the line it is cited at


def located(quote: str, lines: Optional[List[str]], line: int, tolerance: int = LINE_TOLERANCE) -> bool:
    """True when ``quote`` (whitespace aside) is in ``lines`` (the file as scanned) at ``line``, give or take
    ``tolerance`` lines. A quote that exists somewhere the model was shown, but not where it says, does not
    support a claim about that line."""
    if lines is None:
        return False
    q = norm("\n".join(_LINE_PREFIX.sub("", l) for l in (quote or "").splitlines()))
    if not q:
        return False
    span = (quote or "").count("\n") + 1
    lo = max(0, line - 1 - tolerance)
    hi = min(len(lines), line - 1 + span + tolerance)
    return q in norm("\n".join(lines[lo:hi]))


def check(v: dict, corpus: Corpus, min_confidence: float, engine=None, lines_of=None, critical=()) -> dict:
    """Apply the downgrade rules to a parsed verdict. ``engine(evidence)``: per item, (what the
    engine's facts say about the cited line or None, whether it is a wrong-context sanitiser).
    ``lines_of(path)``: the scanned file's lines, or None; every quote must be at the line it is cited
    at (``misplaced_evidence``). ``critical``: the checklist question ids that decide this CWE; a true
    or false positive with one of them unknown or unanswered is not an unqualified verdict
    (``critical_unknown``)."""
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
    if lines_of is not None:
        wrong = [e for e in v["evidence"] if e.get("file") and not located(e["quote"], lines_of(e["file"]), e["line"])]
        if wrong:
            e = wrong[0]
            return needs_human("misplaced_evidence", f"was {v['verdict']}; the quote {e['quote'][:80]!r} is not at "
                               f"{e['file']}:{e['line']}. Model reason: {v['reason']}", v)
    if v["verdict"] in ("true_positive", "false_positive") and not v["evidence"]:
        return needs_human("no_evidence", f"was {v['verdict']} without a cited line. Model reason: {v['reason']}", v)
    if v["verdict"] == "false_positive" and not any(code_only(e["quote"]) for e in v["evidence"]):
        return needs_human("comment_only_evidence", "was false_positive, but the only evidence is comments or "
                           f"strings, which never make code safe. Model reason: {v['reason']}", v)
    if v["verdict"] == "false_positive" and v.get("open_inputs"):
        return needs_human("other_input_open", "was false_positive for the reported flow, but another value in the same "
                           f"call was not shown to be safe: {'; '.join(v['open_inputs'])[:300]}. "
                           f"Model reason: {v['reason']}", v)
    if v["verdict"] in ("true_positive", "false_positive"):
        open_ = [q for q in critical if v["checklist"].get(q, "unknown") == "unknown"]
        if open_:
            return needs_human("critical_unknown", f"was {v['verdict']}, but the deciding checklist question(s) "
                               f"{', '.join(open_)} are unknown. Model reason: {v['reason']}", v)
    if v["verdict"] != "needs_human" and v["confidence"] < min_confidence:
        return needs_human("low_confidence", f"was {v['verdict']} at confidence {v['confidence']:.2f} "
                           f"(below {min_confidence:.2f}). Model reason: {v['reason']}", v)
    return v


DISAGREE_CONFIDENCE = 0.85  # a strong model reversing the fast one must be at least this sure


def reconcile(fast: dict, strong: dict) -> dict:
    """The final verdict after escalation. Both assessments are kept (``first_pass``). When the strong model
    turns a true positive into a false positive or back, the reversal stands only if the strong verdict
    passed every check and is confident; otherwise the disagreement goes to a human."""
    out = dict(strong)
    out["first_pass"] = {k: fast.get(k) for k in ("verdict", "confidence", "downgrade", "reason")
                         if fast.get(k) is not None}
    if {fast.get("verdict"), strong.get("verdict")} == {"true_positive", "false_positive"}:
        out["reversed"] = True
        if strong.get("confidence", 0.0) < DISAGREE_CONFIDENCE:
            kept = {k: x for k, x in out.items() if k not in ("verdict", "downgrade", "reason")}
            return needs_human("model_disagreement", f"the fast model said {fast['verdict']}, the strong model "
                               f"{strong['verdict']} at confidence {strong.get('confidence', 0):.2f}. Strong model "
                               f"reason: {strong.get('reason', '')}", kept)
    return out
