"""An audit log of what the scanner and the AI agent did, as JSON Lines (``--activity-log FILE``).

One object per line, each with ``ts`` (UTC, ISO 8601), ``event`` and the event's fields:

* ``scan.start`` / ``scan.end``: target, options that change results, finding counts, seconds;
* ``phase``: each scan phase as it starts (discovery, each engine, secrets, routes, AI triage...);
* ``file.error``: a file that failed to parse or read, with the reason;
* ``triage.group``: a finding group sent to the model (finding id, rule, file:line, group size,
  checklist), or ``triage.cache_hit`` when a cached verdict was reused;
* ``model.call``: one model request (model, role, input/output tokens, cache tokens, cost, stop
  reason, seconds, how many tool calls it asked for, refused);
* ``tool.call``: one tool the agent ran (tool, its input, output size, error, seconds); the tool's
  output itself is not logged, since it is repository code;
* ``triage.verdict``: the final annotation (verdict, confidence, downgrade, status, escalated,
  reversed, first-pass verdict, tool calls, cost);
* ``code_triage.*``: candidates reviewed, proposals and leads.

What is never logged: model prompts and answers in full, tool outputs, code, and the lines where
the scan found a secret. The log answers "what did the agent look at, what did it cost and why did
it decide this", which is what an audit needs, without becoming a copy of the repository.

With no log open every call is a no-op, so the library and the tests pay nothing.
"""
from __future__ import annotations

import datetime
import json
import threading
from typing import Optional, TextIO

_lock = threading.Lock()
_out: Optional[TextIO] = None
MAX_FIELD = 500           # strings longer than this are cut: the log stays small and holds no code blocks


def open_log(path: str):
    """Start appending events to ``path`` (raises OSError when it cannot be opened)."""
    global _out
    close()
    _out = open(path, "a", encoding="utf-8")


def close():
    global _out
    with _lock:
        if _out is not None:
            _out.close()
            _out = None


def enabled() -> bool:
    return _out is not None


def _clean(v):
    if isinstance(v, str):
        return v if len(v) <= MAX_FIELD else v[:MAX_FIELD] + "..."
    if isinstance(v, dict):
        return {str(k): _clean(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in list(v)[:50]]
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    return _clean(str(v))


def event(event_name: str, /, **fields):
    """Write one event (fields may use any name, ``name`` and ``kind`` included). Never raises:
    logging must not break a scan."""
    if _out is None:
        return
    rec = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"), "event": event_name}
    rec.update({k: _clean(v) for k, v in fields.items()})
    try:
        line = json.dumps(rec, ensure_ascii=False, sort_keys=False)
        with _lock:
            if _out is not None:
                _out.write(line + "\n")
                _out.flush()
    except (OSError, TypeError, ValueError):
        pass
