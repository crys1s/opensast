"""``opensast mcp``: the scanner as a Model Context Protocol server, for any coding agent that speaks MCP.

* ``protocol``: JSON-RPC over standard input and output, both generations of the protocol, no dependency.
* ``server``: the tools (scan, read a finding and its data flow, ask the engine about code, record a verdict).
* ``verdicts``: what an agent decided, kept in ``.opensast/agent-verdicts.jsonl``.

Nothing here calls a model or the network: the judging is done by the agent that is connected.
"""
