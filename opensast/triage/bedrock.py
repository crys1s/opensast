"""The model client for triage: Amazon Bedrock's Converse API through boto3 (the default), or the
Anthropic Messages API with ``ANTHROPIC_API_KEY``.

Everything above this module speaks one request shape, Converse's: ``system`` and ``toolConfig``
blocks with ``cachePoint`` markers, ``messages`` with ``text``/``toolUse``/``toolResult`` blocks.
The Anthropic transport converts it. Tests replace ``transport`` with a fake (the same pattern as
``opensast.secrets.verify.transport``), so nothing here needs a network to be tested.

What the client adds: model routing is the caller's; this module does prompt-cache breakpoints,
retries with backoff on throttling, a concurrency limit, refusal detection, token and cost
metering, and the budget stop. Credentials come only from boto3's default chain and are never
read, logged or stored here. Setup and permission problems become one ``TriageError`` line with
the fix; no stack trace reaches the user.
"""
from __future__ import annotations

import json
import os
import random
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .config import CACHE_WRITE_FACTOR, TriageOptions

MAX_OUTPUT_TOKENS = 8192          # thinking counts towards it; a cut-off answer is paid for and lost
CACHE_POINT = {"cachePoint": {"type": "default"}}
REFUSALS = ("refusal", "content_filtered", "guardrail_intervened")
RETRYABLE = ("ThrottlingException", "ServiceUnavailableException", "ModelNotReadyException",
             "InternalServerException", "ModelErrorException", "ServiceQuotaExceededException")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b")


class TriageError(RuntimeError):
    """A setup or permission problem: one line, with the fix. Stops the triage, not the scan."""


class BudgetStop(RuntimeError):
    """The metered cost reached --triage-budget-usd: no more model calls."""


class _DropTemperature(Exception):
    """The model refused ``temperature``: resend the call without it."""


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class Reply:
    model: str
    content: List[dict] = field(default_factory=list)    # the assistant message's Converse blocks
    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    stop_reason: str = ""
    refused: bool = False
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    cost: float = 0.0


@dataclass
class Meter:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read: int = 0
    cache_write: int = 0
    cost: float = 0.0
    by_model: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"calls": self.calls, "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cache_read_tokens": self.cache_read, "cache_write_tokens": self.cache_write,
                "cost_usd": round(self.cost, 4), "calls_by_model": dict(self.by_model)}


# -- transports ----------------------------------------------------------------------------------

_clients: Dict[tuple, object] = {}
_clients_lock = threading.Lock()


def _boto_client(service: str, region: Optional[str], profile: Optional[str]):
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise TriageError('the Bedrock provider needs boto3: pip install "opensast[bedrock]" (or pip install boto3)')
    key = (service, region, profile)
    with _clients_lock:
        if key not in _clients:
            session = boto3.Session(profile_name=profile) if profile else boto3.Session()
            reg = region or session.region_name or os.environ.get("AWS_REGION") or "us-east-1"
            _clients[key] = session.client(service, region_name=reg,
                                           config=Config(retries={"max_attempts": 1}, read_timeout=300))
        return _clients[key]


def _bedrock(request: dict, region: Optional[str] = None, profile: Optional[str] = None) -> dict:
    return _boto_client("bedrock-runtime", region, profile).converse(**request)


def _anthropic(request: dict, region: Optional[str] = None, profile: Optional[str] = None) -> dict:
    """Converse request in, Converse-shaped response out, over the Anthropic Messages API."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise TriageError("the Anthropic provider needs an API key in ANTHROPIC_API_KEY")
    body = to_anthropic(request)
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps(body).encode("utf-8"),
                                 method="POST", headers={"x-api-key": key, "anthropic-version": "2023-06-01",
                                                         "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return from_anthropic(json.loads(resp.read().decode("utf-8")))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300] if hasattr(exc, "read") else ""
        raise _HTTPFailure(exc.code, detail) from None


class _HTTPFailure(RuntimeError):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status} {detail}")
        self.status = status


def to_anthropic(request: dict) -> dict:
    def mark(blocks):
        out = []
        for b in blocks:
            if "cachePoint" in b:
                if out:
                    out[-1]["cache_control"] = {"type": "ephemeral"}
            else:
                out.append(b)
        return out

    system = mark([{"type": "text", "text": b["text"]} if "text" in b else b for b in request.get("system", [])])
    tools = mark([{"name": t["toolSpec"]["name"], "description": t["toolSpec"]["description"],
                   "input_schema": t["toolSpec"]["inputSchema"]["json"]} if "toolSpec" in t else t
                  for t in request.get("toolConfig", {}).get("tools", [])])
    messages = []
    for m in request["messages"]:
        content = []
        for b in m["content"]:
            if "text" in b:
                content.append({"type": "text", "text": b["text"]})
            elif "reasoningContent" in b:
                content.append(b["reasoningContent"]["anthropic"])
            elif "toolUse" in b:
                t = b["toolUse"]
                content.append({"type": "tool_use", "id": t["toolUseId"], "name": t["name"], "input": t["input"]})
            elif "toolResult" in b:
                t = b["toolResult"]
                content.append({"type": "tool_result", "tool_use_id": t["toolUseId"],
                                "content": "\n".join(c.get("text", "") for c in t["content"]) or "(empty)",
                                "is_error": t.get("status") == "error"})
            elif "cachePoint" in b and content:
                content[-1]["cache_control"] = {"type": "ephemeral"}
        messages.append({"role": m["role"], "content": content})
    cfg = request.get("inferenceConfig", {})
    body = {"model": request["modelId"], "max_tokens": cfg.get("maxTokens", 4096), "system": system,
            "messages": messages}
    if "temperature" in cfg:
        body["temperature"] = cfg["temperature"]
    if tools:
        body["tools"] = tools
    return body


def from_anthropic(data: dict) -> dict:
    content = []
    for b in data.get("content", []):
        if b.get("type") == "text":
            content.append({"text": b.get("text", "")})
        elif b.get("type") == "tool_use":
            content.append({"toolUse": {"toolUseId": b["id"], "name": b["name"], "input": b.get("input") or {}}})
        elif b.get("type") in ("thinking", "redacted_thinking"):
            content.append({"reasoningContent": {"anthropic": b}})       # sent back unchanged on the next turn
    u = data.get("usage", {})
    return {"output": {"message": {"role": "assistant", "content": content}}, "stopReason": data.get("stop_reason", ""),
            "usage": {"inputTokens": u.get("input_tokens", 0), "outputTokens": u.get("output_tokens", 0),
                      "cacheReadInputTokens": u.get("cache_read_input_tokens", 0),
                      "cacheWriteInputTokens": u.get("cache_creation_input_tokens", 0)}}


TRANSPORTS: Dict[str, Callable[..., dict]] = {"bedrock": _bedrock, "anthropic": _anthropic}
# Tests replace this with a fake: transport(request, provider=..., region=..., profile=...) -> response.
transport: Optional[Callable[..., dict]] = None


def _send(provider: str, request: dict, region, profile) -> dict:
    if transport is not None:
        return transport(request, provider=provider, region=region, profile=profile)
    if provider not in TRANSPORTS:
        raise TriageError(f"unknown AI provider {provider!r}; use bedrock or anthropic")
    return TRANSPORTS[provider](request, region=region, profile=profile)


def check_setup(provider: str, flag: str):
    """Raise ValueError when ``provider`` cannot work on this machine, so a scan fails before it starts."""
    if transport is not None:
        return
    if provider == "bedrock":
        from importlib import util
        if util.find_spec("boto3") is None:
            raise ValueError(f"{flag}: Amazon Bedrock needs boto3: pip install boto3 (or use --ai-provider anthropic)")
    elif not os.environ.get("ANTHROPIC_API_KEY"):
        raise ValueError(f"{flag}: --ai-provider anthropic needs the ANTHROPIC_API_KEY environment variable")


# -- errors --------------------------------------------------------------------------------------

def _code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        return resp.get("Error", {}).get("Code", "")
    return ""


def _retryable(exc: Exception) -> bool:
    if isinstance(exc, _HTTPFailure):
        return exc.status in (429, 500, 502, 503, 529)
    if isinstance(exc, urllib.error.URLError):
        return True
    return _code(exc) in RETRYABLE or type(exc).__name__ in ("ReadTimeoutError", "EndpointConnectionError",
                                                              "ConnectTimeoutError")


def rejects_temperature(exc: Exception) -> bool:
    """Newer models refuse the ``temperature`` parameter; the call is then resent without it."""
    bad_request = _code(exc) == "ValidationException" or (isinstance(exc, _HTTPFailure) and exc.status == 400)
    return bad_request and "temperature" in str(exc).lower()


def explain(exc: Exception, provider: str, model: str, region: Optional[str]) -> TriageError:
    """One line with the fix; credentials and stack traces never appear in it."""
    if isinstance(exc, TriageError):
        return exc
    name, code = type(exc).__name__, _code(exc)
    where = f" in {region}" if region else ""
    if name in ("NoCredentialsError", "PartialCredentialsError", "NoRegionError", "ProfileNotFound"):
        return TriageError("no usable AWS credentials: set AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and "
                           "AWS_DEFAULT_REGION (or run `aws configure`) and try again")
    if code in ("AccessDeniedException", "UnrecognizedClientException", "ExpiredTokenException"):
        return TriageError(f"Bedrock refused {model}{where} ({code}): grant bedrock:InvokeModel and "
                           "bedrock:InvokeModelWithResponseStream on the model and its inference profile, and enable "
                           "model access for it in the Bedrock console")
    if code in ("ValidationException", "ResourceNotFoundException"):
        msg = _AWS_KEY.sub("[redacted]", str(exc))[:200]
        low = msg.lower()
        if code == "ResourceNotFoundException" or "model identifier" in low or "inference profile" in low \
                or "on-demand throughput" in low:
            return TriageError(f"Bedrock rejected the model id {model}{where} ({code}: {msg}): use an inference "
                               "profile id with a us., eu. or global. prefix that exists in your Region (see "
                               "`aws bedrock list-inference-profiles --region <region>`), or set "
                               "--triage-model")
        return TriageError(f"Bedrock rejected the request to {model}{where} ({code}: {msg})")
    if isinstance(exc, _HTTPFailure):
        hint = " (check ANTHROPIC_API_KEY)" if exc.status in (401, 403) else ""
        return TriageError(f"Anthropic API call failed: {_AWS_KEY.sub('[redacted]', str(exc))[:200]}{hint}")
    return TriageError(f"{provider} call failed ({name}{': ' + code if code else ''}); triage stopped")


# -- the client ----------------------------------------------------------------------------------

class Client:
    def __init__(self, opts: TriageOptions, sleep: Callable[[float], None] = time.sleep):
        self.opts = opts
        self.meter = Meter()
        self._lock = threading.Lock()
        self._sem = threading.BoundedSemaphore(max(1, opts.concurrency))
        self._sleep = sleep
        self.stopped: Optional[TriageError] = None          # a fatal error: no more calls
        self.no_temperature: set = set()                     # models that refuse the parameter

    def spent(self) -> float:
        with self._lock:
            return self.meter.cost

    def request(self, model: str, system: List[object], tools: List[dict], messages: List[dict]) -> dict:
        """The Converse request. ``system`` is a list of strings and ``CACHE_POINT`` markers."""
        sys_blocks = [b if isinstance(b, dict) else {"text": b} for b in system]
        config = {"maxTokens": MAX_OUTPUT_TOKENS}
        if model not in self.no_temperature:
            config["temperature"] = 0
        req = {"modelId": model, "system": sys_blocks, "messages": messages, "inferenceConfig": config}
        if tools:
            req["toolConfig"] = {"tools": [{"toolSpec": t} for t in tools]}   # tool_choice stays auto
        return req

    def call(self, model: str, system: List[object], tools: List[dict], messages: List[dict]) -> Reply:
        if self.stopped is not None:
            raise self.stopped
        if self.spent() >= self.opts.budget_usd:
            raise BudgetStop(f"budget of ${self.opts.budget_usd:.2f} reached")
        while True:
            req = self.request(model, system, tools, messages)
            try:
                with self._sem:
                    resp = self._retrying(lambda: _send(self.opts.provider, req, self.opts.region,
                                                        self.opts.aws_profile), model,
                                          "temperature" in req["inferenceConfig"])
                return self._meter(model, resp)
            except _DropTemperature:
                with self._lock:
                    self.no_temperature.add(model)

    def _retrying(self, fn, model, has_temperature=False):
        delay = 2.0
        for attempt in range(6):
            try:
                return fn()
            except Exception as exc:                           # noqa: BLE001 - classified below
                if has_temperature and rejects_temperature(exc):
                    raise _DropTemperature() from None
                if attempt < 5 and _retryable(exc):
                    self._sleep(delay + random.random())
                    delay = min(delay * 2, 60)
                    continue
                err = explain(exc, self.opts.provider, model, self.opts.region)
                self.stopped = err
                raise err from None
        raise TriageError("unreachable")

    def _meter(self, model: str, resp: dict) -> Reply:
        r = Reply(model=model, stop_reason=str(resp.get("stopReason", "")))
        r.content = list(resp.get("output", {}).get("message", {}).get("content", []) or [])
        texts = []
        for b in r.content:
            if "text" in b:
                texts.append(b["text"])
            elif "toolUse" in b:
                t = b["toolUse"]
                inp = t.get("input")
                if isinstance(inp, str):
                    try:
                        inp = json.loads(inp)
                    except ValueError:
                        inp = {"_raw": inp}
                r.tool_calls.append(ToolCall(t.get("toolUseId", ""), t.get("name", ""), inp if isinstance(inp, dict)
                                             else {"_raw": inp}))
        r.text = "\n".join(texts)
        r.refused = r.stop_reason in REFUSALS
        u = resp.get("usage", {}) or {}
        r.input_tokens, r.output_tokens = int(u.get("inputTokens", 0)), int(u.get("outputTokens", 0))
        r.cache_read, r.cache_write = int(u.get("cacheReadInputTokens", 0)), int(u.get("cacheWriteInputTokens", 0))
        pin, pout = self.opts.price(model)
        r.cost = (r.input_tokens * pin + r.output_tokens * pout + r.cache_read * pin * self.opts.cache_read_factor(model)
                  + r.cache_write * pin * CACHE_WRITE_FACTOR) / 1_000_000
        with self._lock:
            m = self.meter
            m.calls += 1
            m.input_tokens += r.input_tokens
            m.output_tokens += r.output_tokens
            m.cache_read += r.cache_read
            m.cache_write += r.cache_write
            m.cost += r.cost
            m.by_model[model] = m.by_model.get(model, 0) + 1
        return r


# -- model id check (dry runs) -------------------------------------------------------------------

# Tests replace this: lookup(model_id, region, profile) -> "ok" | "missing" | "unknown: why".
model_lookup: Optional[Callable[..., str]] = None


def _lookup(model: str, region: Optional[str], profile: Optional[str]) -> str:
    try:
        import boto3  # noqa: F401
    except ImportError:
        return "unknown: boto3 is not installed"
    try:
        client = _boto_client("bedrock", region, profile)
        if "." in model.split(":")[0] and model.split(".")[0] in ("us", "eu", "apac", "global", "jp", "au", "ca"):
            client.get_inference_profile(inferenceProfileIdentifier=model)
        else:
            client.get_foundation_model(modelIdentifier=model)
        return "ok"
    except TriageError as exc:
        return f"unknown: {exc}"
    except Exception as exc:                                   # noqa: BLE001
        code = _code(exc)
        if code in ("ResourceNotFoundException", "ValidationException"):
            return "missing"
        if type(exc).__name__ in ("NoCredentialsError", "PartialCredentialsError", "NoRegionError"):
            return "unknown: no AWS credentials"
        if code == "AccessDeniedException":
            return "unknown: no permission to look it up (bedrock:GetInferenceProfile); this is optional"
        return f"unknown: {type(exc).__name__}"


def check_models(opts: TriageOptions) -> List[str]:
    """Lines for --ai-dry-run: do the configured model ids exist in the Region?"""
    if opts.provider != "bedrock":
        return [f"model ids not checked against Bedrock (provider {opts.provider})"]
    out = []
    roles = (("model fast", "--triage-model-fast", opts.model_fast),
             ("model strong", "--triage-model-strong", opts.model_strong)) if opts.two_pass else \
        (("model", "--triage-model", opts.model_fast),)
    for role, flag, model in roles:
        state = (model_lookup or _lookup)(model, opts.region, opts.aws_profile)
        where = opts.region or "your default Region"
        if state == "ok":
            out.append(f"{role} {model}: available in {where}")
        elif state == "missing":
            out.append(f"{role} {model}: NOT FOUND in {where}; pick an id from "
                       f"`aws bedrock list-inference-profiles` and set it with {flag}")
        else:
            out.append(f"{role} {model}: not checked ({state[len('unknown: '):] if state.startswith('unknown: ') else state})")
    return out
