"""The bounded agent loop: one conversation per finding group (or code-triage candidate).

The model may call the read-only tools at most ``max_tool_calls`` times; after that every tool
call is answered with an error and the model is told to submit. The final answer comes through a
submit tool with ``tool_choice`` left on auto (a forced tool choice is rejected by current
models) plus the prompt's instruction; a JSON object in plain text is accepted as well. Malformed
output gets one retry. A refusal ends the conversation.

Every call resends the conversation so far, so it is cached: a breakpoint sits at the end of the
newest user message while another call may follow, and the next call reads up to it at the cached
price. The last call leaves it where it was, as nothing would read a newer entry.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .. import activity
from .bedrock import CACHE_POINT, BudgetStop, Client, Reply
from .verdict import Corpus

_JSON = re.compile(r"\{[\s\S]*\}")


@dataclass
class Run:
    model: str
    answer: Optional[dict] = None          # the parsed final answer
    error: Optional[str] = None            # model_refused | invalid_output | budget
    detail: str = ""
    tool_calls: int = 0
    tool_log: List[Tuple[str, dict, str]] = field(default_factory=list)   # (tool, input, output)
    cost: float = 0.0
    calls: int = 0
    corpus: Corpus = field(default_factory=Corpus)


def _json_in(text: str) -> Optional[dict]:
    m = _JSON.search(text or "")
    if not m:
        return None
    try:
        v = json.loads(m.group(0))
        return v if isinstance(v, dict) else None
    except ValueError:
        return None


def prior_text(log: List[Tuple[str, dict, str]], first: Optional[dict] = None) -> str:
    """For an escalated run: the first-pass verdict, to be challenged rather than endorsed, and that model's
    tool results, so the calls are not repeated."""
    parts = []
    if first is not None:
        parts.append(f"A first-pass reviewer answered {first.get('verdict')} (confidence {first.get('confidence', 0):.2f}"
                     + (f", downgraded: {first['downgrade']}" if first.get("downgrade") else "") + "). Its reason: "
                     f"{str(first.get('reason', ''))[:600]}\nDo not adopt this answer: check the code and its evidence "
                     "yourself, and say where you disagree.")
    if log:
        parts.append("Tool results already gathered by the first-pass reviewer (do not repeat these calls; quote from "
                     "them as from any tool result):")
        for name, args, out in log:
            parts.append(f"[{name} {json.dumps(args, sort_keys=True)}]\n{out}")
    return "\n\n".join(parts)


def _cached_to(messages: List[dict], at: Optional[int]) -> List[dict]:
    """``messages`` with a cache breakpoint at the end of message ``at``; the originals stay unmarked, so there
    is only ever one (a request may carry four, and the system prompt uses two)."""
    if at is None:
        return messages
    marked = dict(messages[at], content=[*messages[at]["content"], CACHE_POINT])
    return [*messages[:at], marked, *messages[at + 1:]]


def converse(client: Client, model: str, system: List[object], tools: List[dict], first_message: str,
             submit: str, parse: Callable[[object], Tuple[Optional[dict], Optional[str]]],
             run_tool: Callable[[str, dict], Tuple[str, bool]], max_tool_calls: int,
             corpus: Optional[Corpus] = None, tag: str = "") -> Run:
    """``tag`` names the conversation in the activity log (a finding id and the model's role)."""
    run = Run(model=model, corpus=corpus or Corpus())
    messages: List[dict] = [{"role": "user", "content": [{"text": first_message}]}]
    retried = False
    mark: Optional[int] = None
    for _turn in range(max_tool_calls + 4):
        if run.tool_calls < max_tool_calls:
            mark = len(messages) - 1
        t0 = time.monotonic()
        try:
            reply: Reply = client.call(model, system, tools, _cached_to(messages, mark))
        except BudgetStop as exc:
            run.error, run.detail = "budget", str(exc)
            activity.event("model.budget_stop", tag=tag, model=model, detail=str(exc))
            return run
        run.calls += 1
        run.cost += reply.cost
        activity.event("model.call", tag=tag, model=model, turn=run.calls, seconds=round(time.monotonic() - t0, 3),
                       input_tokens=reply.input_tokens, output_tokens=reply.output_tokens,
                       cache_read=reply.cache_read, cache_write=reply.cache_write, cost_usd=round(reply.cost, 6),
                       stop_reason=reply.stop_reason, refused=reply.refused,
                       tool_requests=[c.name for c in reply.tool_calls])
        if reply.refused:
            run.error, run.detail = "model_refused", reply.stop_reason
            return run
        messages.append({"role": "assistant", "content": reply.content or [{"text": reply.text or "(no answer)"}]})
        final = [c for c in reply.tool_calls if c.name == submit]
        if final or not reply.tool_calls:
            raw = final[0].input if final else _json_in(reply.text)
            answer, err = parse(raw) if raw is not None else (None, f"no {submit} call and no JSON answer")
            if answer is not None:
                run.answer = answer
                return run
            if retried:
                run.error, run.detail = "invalid_output", err or ""
                return run
            retried = True
            fix = f"Your answer was not valid: {err}. Call {submit} again with every required field."
            if final:
                results = [{"toolResult": {"toolUseId": c.id, "content": [{"text": "error: " + fix if c is final[0]
                                                                            else "error: not run"}],
                                           "status": "error"}} for c in reply.tool_calls]
                messages.append({"role": "user", "content": results})
            else:
                messages.append({"role": "user", "content": [{"text": fix}]})
            continue
        results = []
        for c in reply.tool_calls:
            if run.tool_calls >= max_tool_calls:
                out, err = f"error: the limit of {max_tool_calls} tool call(s) is reached; call {submit} now", True
                activity.event("tool.refused", tag=tag, model=model, tool=c.name, reason="tool-call limit reached")
            else:
                run.tool_calls += 1
                t1 = time.monotonic()
                out, err = run_tool(c.name, c.input)
                activity.event("tool.call", tag=tag, model=model, tool=c.name, input=c.input,
                               output_chars=len(out or ""), error=(out or "")[:200] if err else None,
                               seconds=round(time.monotonic() - t1, 3))
                run.tool_log.append((c.name, c.input, out))
                if not err:
                    run.corpus.add(out)
            results.append({"toolResult": {"toolUseId": c.id, "content": [{"text": out or "(empty)"}],
                                           "status": "error" if err else "success"}})
        content = list(results)
        if run.tool_calls >= max_tool_calls:
            content.append({"text": f"You have used all {max_tool_calls} tool call(s). Call {submit} now."})
        messages.append({"role": "user", "content": content})
    run.error, run.detail = "invalid_output", "the model did not finish"
    return run
