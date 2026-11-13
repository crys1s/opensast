"""Language-model providers for the agentic review: Amazon Bedrock (Converse API) and the
Anthropic API, behind one small interface.

Messages use one neutral shape, converted to each provider's format:

    {"role": "user" | "assistant", "content": [block, ...]}
    block = {"type": "text", "text": str}
          | {"type": "tool_use", "id": str, "name": str, "input": dict}
          | {"type": "tool_result", "tool_use_id": str, "content": str, "is_error": bool}

Neither provider is a hard dependency: Bedrock needs ``boto3`` (``pip install
"opensast[bedrock]"``), the Anthropic API needs only the standard library and an
``ANTHROPIC_API_KEY``.
"""
from __future__ import annotations

import json
import os
import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

DEFAULT_MODELS = {
    "bedrock": "us.anthropic.claude-sonnet-5-5",     # a cross-Region inference profile
    "anthropic": "claude-sonnet-5-5",
}
MAX_OUTPUT_TOKENS = 4096


class ProviderError(RuntimeError):
    """A provider could not be set up or a call failed for good (not a retryable throttle)."""


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class Reply:
    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str = ""

    def as_message(self) -> dict:
        content = [{"type": "text", "text": self.text}] if self.text else []
        content += [{"type": "tool_use", "id": c.id, "name": c.name, "input": c.input} for c in self.tool_calls]
        return {"role": "assistant", "content": content}


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    schema: dict


class Provider:
    name = "?"

    def __init__(self, model: str):
        self.model = model

    def complete(self, system: str, messages: List[dict], tools: Sequence[Tool]) -> Reply:
        raise NotImplementedError

    def describe(self) -> str:
        return f"{self.name} {self.model}"


def _retrying(call: Callable[[], Reply], retryable: Callable[[Exception], bool], attempts: int = 6) -> Reply:
    """Retry throttling and transient errors with exponential backoff and jitter."""
    delay = 2.0
    for i in range(attempts):
        try:
            return call()
        except Exception as exc:                          # noqa: BLE001 - the predicate decides
            if i == attempts - 1 or not retryable(exc):
                raise
            time.sleep(delay + random.random())
            delay = min(delay * 2, 60)
    raise ProviderError("unreachable")


# -- Amazon Bedrock ------------------------------------------------------------------------------

class BedrockProvider(Provider):
    """Bedrock's Converse API through boto3, with the standard AWS credential chain
    (environment, ``~/.aws`` profiles, SSO, instance roles). Needs ``bedrock:InvokeModel``
    on the model or inference profile, and model access enabled in the Bedrock console."""
    name = "bedrock"

    def __init__(self, model: str, region: Optional[str] = None, profile: Optional[str] = None):
        super().__init__(model)
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:
            raise ProviderError('the Bedrock provider needs boto3: pip install "opensast[bedrock]" '
                                "(or pip install boto3)") from exc
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        region = region or session.region_name or os.environ.get("AWS_REGION") or "us-east-1"
        self.region = region
        self.client = session.client("bedrock-runtime", region_name=region,
                                     config=Config(retries={"max_attempts": 2, "mode": "adaptive"},
                                                   read_timeout=300))

    def describe(self) -> str:
        return f"bedrock {self.model} ({self.region})"

    @staticmethod
    def to_converse(messages: List[dict]) -> List[dict]:
        out = []
        for m in messages:
            content = []
            for b in m["content"]:
                if b["type"] == "text":
                    content.append({"text": b["text"]})
                elif b["type"] == "tool_use":
                    content.append({"toolUse": {"toolUseId": b["id"], "name": b["name"], "input": b["input"]}})
                elif b["type"] == "tool_result":
                    content.append({"toolResult": {"toolUseId": b["tool_use_id"],
                                                   "content": [{"text": b["content"] or "(empty)"}],
                                                   "status": "error" if b.get("is_error") else "success"}})
            out.append({"role": m["role"], "content": content})
        return out

    @staticmethod
    def from_converse(resp: dict) -> Reply:
        r = Reply(stop_reason=resp.get("stopReason", ""))
        usage = resp.get("usage", {})
        r.input_tokens, r.output_tokens = usage.get("inputTokens", 0), usage.get("outputTokens", 0)
        texts = []
        for b in resp.get("output", {}).get("message", {}).get("content", []):
            if "text" in b:
                texts.append(b["text"])
            elif "toolUse" in b:
                t = b["toolUse"]
                r.tool_calls.append(ToolCall(t["toolUseId"], t["name"], t.get("input") or {}))
        r.text = "\n".join(texts)
        return r

    def complete(self, system: str, messages: List[dict], tools: Sequence[Tool]) -> Reply:
        req = {
            "modelId": self.model,
            "system": [{"text": system}],
            "messages": self.to_converse(messages),
            "inferenceConfig": {"maxTokens": MAX_OUTPUT_TOKENS, "temperature": 0},
        }
        if tools:
            req["toolConfig"] = {"tools": [{"toolSpec": {"name": t.name, "description": t.description,
                                                         "inputSchema": {"json": t.schema}}} for t in tools]}

        def retryable(exc):
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
            return code in ("ThrottlingException", "ServiceUnavailableException", "ModelNotReadyException",
                            "InternalServerException", "ModelErrorException")

        def send():
            return _retrying(lambda: self.from_converse(self.client.converse(**req)), retryable)

        try:
            try:
                return send()
            except Exception as exc:                      # noqa: BLE001 - newer models refuse temperature
                code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
                if code != "ValidationException" or "temperature" not in str(exc).lower():
                    raise
                req["inferenceConfig"].pop("temperature", None)
                return send()
        except ProviderError:
            raise
        except Exception as exc:                          # botocore errors: say what to check
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
            hint = {
                "AccessDeniedException": " (check the IAM permission bedrock:InvokeModel and that model access "
                                         "is enabled for this model in the Bedrock console)",
                "ValidationException": " (check the model id; Claude models are called through an inference "
                                       "profile such as us.anthropic.claude-sonnet-5-5)",
                "ResourceNotFoundException": " (the model or inference profile does not exist in this Region)",
            }.get(code, "")
            raise ProviderError(f"Bedrock call failed: {exc}{hint}") from exc


# -- Anthropic API -------------------------------------------------------------------------------

class AnthropicProvider(Provider):
    """The Anthropic Messages API over HTTPS with ``ANTHROPIC_API_KEY``."""
    name = "anthropic"
    URL = "https://api.anthropic.com/v1/messages"

    def __init__(self, model: str, api_key: Optional[str] = None):
        super().__init__(model)
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ProviderError("the Anthropic provider needs an API key in ANTHROPIC_API_KEY")

    @staticmethod
    def to_anthropic(messages: List[dict]) -> List[dict]:
        out = []
        for m in messages:
            content = []
            for b in m["content"]:
                if b["type"] == "tool_result":
                    content.append({"type": "tool_result", "tool_use_id": b["tool_use_id"],
                                    "content": b["content"] or "(empty)", "is_error": bool(b.get("is_error"))})
                else:
                    content.append(dict(b))
            out.append({"role": m["role"], "content": content})
        return out

    @staticmethod
    def from_anthropic(data: dict) -> Reply:
        r = Reply(stop_reason=data.get("stop_reason", ""))
        usage = data.get("usage", {})
        r.input_tokens, r.output_tokens = usage.get("input_tokens", 0), usage.get("output_tokens", 0)
        texts = []
        for b in data.get("content", []):
            if b.get("type") == "text":
                texts.append(b.get("text", ""))
            elif b.get("type") == "tool_use":
                r.tool_calls.append(ToolCall(b["id"], b["name"], b.get("input") or {}))
        r.text = "\n".join(texts)
        return r

    def complete(self, system: str, messages: List[dict], tools: Sequence[Tool]) -> Reply:
        body = {"model": self.model, "max_tokens": MAX_OUTPUT_TOKENS, "temperature": 0, "system": system,
                "messages": self.to_anthropic(messages)}
        if tools:
            body["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.schema} for t in tools]
        data = json.dumps(body).encode("utf-8")

        def call():
            req = urllib.request.Request(self.URL, data=data, method="POST", headers={
                "x-api-key": self.api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
            with urllib.request.urlopen(req, timeout=300) as resp:
                return self.from_anthropic(json.loads(resp.read().decode("utf-8")))

        def retryable(exc):
            return isinstance(exc, urllib.error.HTTPError) and exc.code in (429, 500, 502, 503, 529) or \
                isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError)

        try:
            return _retrying(call, retryable)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300] if hasattr(exc, "read") else ""
            raise ProviderError(f"Anthropic API call failed: HTTP {exc.code} {detail}") from exc
        except urllib.error.URLError as exc:
            raise ProviderError(f"Anthropic API unreachable: {exc.reason}") from exc


# -- scripted (tests and dry runs) ---------------------------------------------------------------

class ScriptedProvider(Provider):
    """Replies from a function of the conversation so far: for tests, no network."""
    name = "scripted"

    def __init__(self, respond: Callable[[str, List[dict], Sequence[Tool]], Reply], model: str = "scripted"):
        super().__init__(model)
        self.respond = respond
        self.calls = 0

    def complete(self, system, messages, tools):
        self.calls += 1
        return self.respond(system, messages, tools)


def make_provider(name: str, model: Optional[str] = None, region: Optional[str] = None,
                  profile: Optional[str] = None) -> Provider:
    model = model or DEFAULT_MODELS.get(name)
    if name == "bedrock":
        return BedrockProvider(model, region, profile)
    if name == "anthropic":
        return AnthropicProvider(model)
    raise ProviderError(f"unknown review provider {name!r}; use bedrock or anthropic")
