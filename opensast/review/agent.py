"""A small tool-use loop: the model reads code with the workspace tools until it calls one of
the tools that ends the task (a verdict, or ``finish`` after reporting issues)."""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from .providers import Provider, ProviderError, Reply, Tool
from .workspace import Workspace

READ_TOOLS = [
    Tool("read_file", "Read lines of a file in the repository under review (line-numbered, at most 400 lines "
         "per call). Paths are relative to the repository root.",
         {"type": "object", "properties": {
             "path": {"type": "string"},
             "start": {"type": "integer", "description": "first line, 1-based (default 1)"},
             "end": {"type": "integer", "description": "last line (default start + 399)"}},
          "required": ["path"]}),
    Tool("search", "Search the repository for a regular expression (Python syntax). Returns file:line: text "
         "for up to 60 matches. Use it to find a function's definition, its callers, or where a value is "
         "checked.",
         {"type": "object", "properties": {
             "pattern": {"type": "string"},
             "glob": {"type": "string", "description": "only files matching this glob, e.g. '*.py' or 'src/**'"}},
          "required": ["pattern"]}),
    Tool("list_dir", "List a directory of the repository.",
         {"type": "object", "properties": {"path": {"type": "string"}}, "required": []}),
]


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class Budget:
    """Caps for the whole review: model calls and tokens (input + output)."""
    max_calls: int = 300
    max_tokens: int = 3_000_000
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def charge(self, reply: Reply):
        with self._lock:
            self.calls += 1
            self.input_tokens += reply.input_tokens
            self.output_tokens += reply.output_tokens

    def check(self):
        with self._lock:
            if self.calls >= self.max_calls:
                raise BudgetExceeded(f"model-call budget ({self.max_calls}) used up")
            if self.input_tokens + self.output_tokens >= self.max_tokens:
                raise BudgetExceeded(f"token budget ({self.max_tokens:,}) used up")


@dataclass
class AgentResult:
    done: Optional[dict] = None                 # the input of the tool that ended the task
    reported: List[dict] = field(default_factory=list)   # report_issue calls (hunt mode)
    turns: int = 0
    error: Optional[str] = None


def run_agent(provider: Provider, workspace: Workspace, budget: Budget, system: str, task: str,
              finish_tools: Sequence[Tool], collect_tools: Sequence[Tool] = (), max_turns: int = 14) -> AgentResult:
    tools = list(READ_TOOLS) + list(collect_tools) + list(finish_tools)
    finish_names = {t.name for t in finish_tools}
    collect_names = {t.name for t in collect_tools}
    messages: List[dict] = [{"role": "user", "content": [{"type": "text", "text": task}]}]
    out = AgentResult()
    for turn in range(max_turns):
        budget.check()
        last = turn == max_turns - 1
        if last:                                         # out of turns: ask for the answer now
            messages[-1]["content"].append({"type": "text", "text":
                                            "You are out of tool calls. Call one of: "
                                            + ", ".join(sorted(finish_names)) + " now."})
        try:
            reply = provider.complete(system, messages, tools)
        except ProviderError:
            raise
        budget.charge(reply)
        out.turns = turn + 1
        messages.append(reply.as_message())
        if not reply.tool_calls:
            messages.append({"role": "user", "content": [{"type": "text", "text":
                             "Use the tools to inspect the code, then call one of: "
                             + ", ".join(sorted(finish_names)) + "."}]})
            continue
        results = []
        for call in reply.tool_calls:
            if call.name in finish_names:
                out.done = dict(call.input, _tool=call.name)
                return out
            if call.name in collect_names:
                out.reported.append(dict(call.input))
                content, err = "recorded", False
            else:
                content, err = _run_tool(workspace, call.name, call.input)
            results.append({"type": "tool_result", "tool_use_id": call.id, "content": content, "is_error": err})
        messages.append({"role": "user", "content": results})
    out.error = "the model did not finish within the turn limit"
    return out


def _run_tool(ws: Workspace, name: str, args: dict):
    try:
        if name == "read_file":
            r = ws.read_file(str(args.get("path", "")), args.get("start") or 1, args.get("end"))
        elif name == "search":
            r = ws.search(str(args.get("pattern", "")), args.get("glob"))
        elif name == "list_dir":
            r = ws.list_dir(str(args.get("path") or "."))
        else:
            return f"error: unknown tool {name}", True
    except (TypeError, ValueError) as exc:
        return f"error: bad arguments: {exc}", True
    return r, r.startswith("error:")


def parse_json_arg(v):
    """Some models send nested objects as JSON strings."""
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v
