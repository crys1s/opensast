"""The bounded agent loop: one conversation per finding group (or code-triage candidate).

The model may call the read-only tools at most ``max_tool_calls`` times; after that every tool
call is answered with an error and the model is told to submit. The final answer comes through a
submit tool with ``tool_choice`` left on auto (a forced tool choice is rejected by current
models) plus the prompt's instruction; a JSON object in plain text is accepted as well. Malformed
output gets one retry. A refusal ends the conversation.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .bedrock import BudgetStop, Client, Reply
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


def prior_text(log: List[Tuple[str, dict, str]]) -> str:
    """Another model's tool results, so an escalated run does not repeat the calls."""
    if not log:
        return ""
    parts = ["Tool results already gathered by a first-pass reviewer (do not repeat these calls; quote from them "
             "as from any tool result):"]
    for name, args, out in log:
        parts.append(f"[{name} {json.dumps(args, sort_keys=True)}]\n{out}")
    return "\n\n".join(parts)


def converse(client: Client, model: str, system: List[object], tools: List[dict], first_message: str,
             submit: str, parse: Callable[[object], Tuple[Optional[dict], Optional[str]]],
             run_tool: Callable[[str, dict], Tuple[str, bool]], max_tool_calls: int,
             corpus: Optional[Corpus] = None) -> Run:
    run = Run(model=model, corpus=corpus or Corpus())
    messages: List[dict] = [{"role": "user", "content": [{"text": first_message}]}]
    retried = False
    for _turn in range(max_tool_calls + 4):
        try:
            reply: Reply = client.call(model, system, tools, messages)
        except BudgetStop as exc:
            run.error, run.detail = "budget", str(exc)
            return run
        run.calls += 1
        run.cost += reply.cost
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
            else:
                run.tool_calls += 1
                out, err = run_tool(c.name, c.input)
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
