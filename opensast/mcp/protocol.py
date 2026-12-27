"""Model Context Protocol over standard input and output, without a library.

Two generations are in use and a server cannot choose its clients, so both are spoken:

* 2024-11-05 to 2025-11-25: ``initialize`` opens the session, and what was agreed holds until the end;
* 2026-07-28: no opening; every request names its version in ``params._meta``, ``server/discover`` describes the server.

One message per line, UTF-8. Nothing else may reach standard output, so ``Server.run`` takes the real stream for itself
and sends whatever else prints there to standard error. Calls run on threads: a ``ping`` or a cancellation is handled while
a scan is running.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from typing import Callable, Dict, List, Optional

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")       # newest first
_META = "io.modelcontextprotocol/"
PARSE_ERROR, INVALID_REQUEST, NO_METHOD, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
BAD_VERSION = -32022
MAX_CALLS = 8                 # at the same time; further ones are refused, not queued without end
LIST_TTL_MS = 3_600_000


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Optional[dict] = None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


class ToolError(Exception):
    """The call was understood but cannot be done; the text goes to the agent, which can correct itself."""


class Call:
    """What a running tool may use: whether it was cancelled, and how to report progress."""

    def __init__(self, notify: Callable[[str, dict], None], token=None):
        self.cancelled = threading.Event()
        self._notify, self._token, self._last = notify, token, 0.0

    def progress(self, value: float, message: str) -> None:
        if self._token is not None and value > self._last and not self.cancelled.is_set():
            self._last = value
            self._notify("notifications/progress", {"progressToken": self._token, "progress": value, "message": message})


class Server:
    """``tools``: name -> (description of the tool as sent to clients, function(arguments, Call) -> text)."""

    def __init__(self, name: str, version: str, instructions: str, tools: Dict[str, tuple], prompts: Dict[str, tuple] = None):
        self.info = {"name": name, "version": version}
        self.instructions, self.tools, self.prompts = instructions, tools, prompts or {}
        self.client = ""                      # who is connected, by its own account: for the record only
        self.legacy: Optional[str] = None
        self._out = None
        self._write_lock = threading.Lock()
        self._running: Dict[object, Call] = {}
        self._running_lock = threading.Lock()

    # -- the loop --------------------------------------------------------------------------------

    def run(self, stdin=None, stdout=None) -> int:
        """Serve until the client closes our input."""
        if stdin is None:
            stdin, stdout = _own_streams()
        self._out = stdout
        for raw in iter(stdin.readline, b""):
            if raw.strip():
                self._line(raw)
        for c in list(self._running.values()):
            c.cancelled.set()
        return 0

    def _line(self, raw: bytes) -> None:
        try:
            msg = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return self._send(_error(None, RpcError(PARSE_ERROR, "Parse error: one JSON message per line, UTF-8")))
        if isinstance(msg, list) and msg and self.legacy == "2025-03-26":        # the one version that has batches
            replies = [r for r in (self._answer(m, None) for m in msg[:50]) if r is not None]
            return self._send(replies) if replies else None
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return self._send(_error(None, RpcError(INVALID_REQUEST, "Invalid request: not a JSON-RPC 2.0 message")))
        if "method" not in msg:
            return None                                       # an answer to a question we never ask
        if msg["method"] != "tools/call" or "id" not in msg:
            reply = self._answer(msg, None)
            return self._send(reply) if reply is not None else None
        with self._running_lock:
            if msg["id"] in self._running or len(self._running) >= MAX_CALLS:
                return self._send(_error(msg["id"], RpcError(INVALID_REQUEST, "Too many calls at once, or an id already in use")))
            params = msg.get("params")
            meta = params.get("_meta") if isinstance(params, dict) else None
            call = Call(self._notify, meta.get("progressToken") if isinstance(meta, dict) else None)
            self._running[msg["id"]] = call
        threading.Thread(target=self._call, args=(msg, call), daemon=True).start()
        return None

    def _call(self, msg: dict, call: Call) -> None:
        reply = self._answer(msg, call)
        with self._running_lock:
            self._running.pop(msg["id"], None)
        if not call.cancelled.is_set():
            self._send(reply)

    def _notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _send(self, msg) -> None:
        data = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace") + b"\n"
        with self._write_lock:
            try:
                self._out.write(data)
                self._out.flush()
            except (OSError, ValueError):
                pass                                          # the client is gone; the read loop ends next

    # -- one message -----------------------------------------------------------------------------

    def _answer(self, msg, call: Optional[Call]) -> Optional[dict]:
        if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
            return _error(None, RpcError(INVALID_REQUEST, "Invalid request"))
        params = msg.get("params")
        if "id" not in msg:
            if msg["method"] == "notifications/cancelled" and isinstance(params, dict):
                with self._running_lock:
                    c = self._running.get(params.get("requestId")) if isinstance(params.get("requestId"), (str, int)) else None
                if c is not None:
                    c.cancelled.set()
            return None
        rid = msg["id"]
        if not isinstance(rid, (str, int, float)) or isinstance(rid, bool):
            return _error(None, RpcError(INVALID_REQUEST, "Invalid request: the id must be a string or a number"))
        try:
            if params is not None and not isinstance(params, dict):
                raise RpcError(INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": rid, "result": self._dispatch(msg["method"], params or {}, call)}
        except RpcError as exc:
            return _error(rid, exc)
        except Exception as exc:                              # noqa: BLE001 - one bad call must not end the server
            print(f"opensast mcp: {msg['method']}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return _error(rid, RpcError(INTERNAL, f"Internal error: {type(exc).__name__}"))

    def _dispatch(self, method: str, params: dict, call: Optional[Call]) -> dict:
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        modern = self._version(params)
        if method == "server/discover":
            out = {"supportedVersions": [MODERN, *LEGACY], "capabilities": self._capabilities(), "instructions": self.instructions}
            return self._result(out, True, cached=True)
        if method == "tools/list":
            return self._result({"tools": [t[0] for t in self.tools.values()]}, modern, cached=True)
        if method == "tools/call":
            return self._result(self._run_tool(params, call or Call(self._notify)), modern)
        if method == "prompts/list" and self.prompts:
            return self._result({"prompts": [p[0] for p in self.prompts.values()]}, modern, cached=True)
        if method == "prompts/get" and self.prompts:
            return self._result(self._prompt(params), modern)
        raise RpcError(NO_METHOD, f"Method not found: {method}")

    def _initialize(self, params: dict) -> dict:
        asked = params.get("protocolVersion")
        self.legacy = asked if asked in LEGACY else LEGACY[0]
        self._named(params.get("clientInfo"))
        return {"protocolVersion": self.legacy, "capabilities": self._capabilities(), "serverInfo": self.info,
                "instructions": self.instructions}

    def _version(self, params: dict) -> bool:
        """True for a request of the newer generation; raises when neither generation's rules are kept."""
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        asked = meta.get(_META + "protocolVersion")
        if asked is None:
            if self.legacy is None:
                raise RpcError(INVALID_PARAMS, f"Send 'initialize' first, or name the version in params._meta['{_META}protocolVersion']",
                               {"supported": [MODERN, *LEGACY]})
            return False
        if asked != MODERN:
            raise RpcError(BAD_VERSION, "Unsupported protocol version", {"supported": [MODERN, *LEGACY], "requested": asked})
        if not isinstance(meta.get(_META + "clientCapabilities"), dict):
            raise RpcError(INVALID_PARAMS, f"params._meta['{_META}clientCapabilities'] is required")
        self._named(meta.get(_META + "clientInfo"))
        return True

    def _named(self, info) -> None:
        if isinstance(info, dict) and isinstance(info.get("name"), str):
            self.client = info["name"][:60]

    def _capabilities(self) -> dict:
        return {"tools": {}, **({"prompts": {}} if self.prompts else {})}

    def _result(self, body: dict, modern: bool, cached: bool = False) -> dict:
        if modern:
            body = dict(body, resultType="complete", _meta={_META + "serverInfo": self.info})
            if cached:
                body.update(ttlMs=LIST_TTL_MS, cacheScope="public")
        return body

    def _run_tool(self, params: dict, call: Call) -> dict:
        tool = self.tools.get(params.get("name")) if isinstance(params.get("name"), str) else None
        if tool is None:
            raise RpcError(INVALID_PARAMS, f"Unknown tool: {str(params.get('name'))[:80]}")
        try:
            text, failed = tool[1](arguments(tool[0]["inputSchema"], params.get("arguments")), call), False
        except ToolError as exc:
            text, failed = str(exc), True
        except Exception as exc:                              # noqa: BLE001 - see _answer
            print(f"opensast mcp: {params['name']}: {type(exc).__name__}: {exc}", file=sys.stderr)
            text, failed = f"{params['name']} failed: {type(exc).__name__}: {exc}"[:500], True
        return {"content": [{"type": "text", "text": text}], "isError": failed}

    def _prompt(self, params: dict) -> dict:
        p = self.prompts.get(params.get("name")) if isinstance(params.get("name"), str) else None
        if p is None:
            raise RpcError(INVALID_PARAMS, f"Unknown prompt: {str(params.get('name'))[:80]}")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        return {"description": p[0]["description"], "messages": [{"role": "user", "content": {"type": "text", "text": p[1](args)}}]}


def arguments(schema: dict, given) -> dict:
    """The arguments of a call, checked against the tool's schema. Models often send "20" for 20 and null for "not given":
    both are accepted. An unknown name is refused, because a misspelt filter would silently show everything."""
    if given is None:
        given = {}
    if not isinstance(given, dict):
        raise ToolError("arguments must be an object")
    known, out = schema.get("properties", {}), {}
    unknown = [k for k in given if k not in known]
    if unknown:
        raise ToolError(f"unknown argument {str(unknown[0])[:60]!r}; known: {', '.join(known) or 'none'}")
    for name, value in given.items():
        if value is None:
            continue
        kind = known[name].get("type")
        if kind in ("integer", "number") and isinstance(value, (str, int, float)) and not isinstance(value, bool):
            try:
                value = int(float(value)) if kind == "integer" else float(value)
            except (ValueError, OverflowError):
                raise ToolError(f"{name} must be a number")
        elif kind == "boolean" and isinstance(value, str) and value.lower() in ("true", "false"):
            value = value.lower() == "true"
        elif kind == "array" and isinstance(value, (str, dict)):
            value = [value]
        right = {"integer": int, "number": float, "boolean": bool, "string": str, "array": list, "object": dict}.get(kind, object)
        if not isinstance(value, right):
            raise ToolError(f"{name} must be of type {kind}")
        if "enum" in known[name] and value not in known[name]["enum"]:
            raise ToolError(f"{name} must be one of {', '.join(known[name]['enum'])}")
        out[name] = value
    missing = [k for k in schema.get("required", []) if k not in out]
    if missing:
        raise ToolError(f"missing argument: {', '.join(missing)}")
    return out


def _error(rid, exc: RpcError) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": exc.code, "message": exc.message, **({"data": exc.data} if exc.data else {})}}


def _own_streams():
    """The real input and output for the protocol alone. Everything else that writes to standard output (a print, a program we
    start) goes to standard error, and a program we start cannot read, or wait on, the client's messages."""
    sys.stdout.flush()
    rfd, wfd = os.dup(0), os.dup(1)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    if os.name == "nt":
        import msvcrt
        for fd in (rfd, wfd):
            msvcrt.setmode(fd, os.O_BINARY)
    return os.fdopen(rfd, "rb"), os.fdopen(wfd, "wb")


__all__: List[str] = ["Server", "Call", "ToolError", "RpcError", "arguments", "MODERN", "LEGACY"]
