"""Triage options: the ``[triage]`` and ``[triage.code]`` sections of ``.opensast.toml``, then the
command line on top. Model ids are configuration, never code paths: the defaults below are only
the starting point and ``--ai-dry-run`` checks them against the account's Region.

Credentials are not configuration. Nothing here reads, stores or prints them: boto3's default
chain (``AWS_ACCESS_KEY_ID``/``AWS_SECRET_ACCESS_KEY``/``AWS_DEFAULT_REGION``, ``aws configure``,
SSO, roles) supplies them, and a key in this file is rejected.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

# One pass with Sonnet is the default. With ``escalate`` on, a cheap model answers first and Sonnet takes over.
DEFAULT_MODELS = {"bedrock": "us.anthropic.claude-sonnet-5-5", "anthropic": "claude-sonnet-5-5"}
FIRST_PASS_MODELS = {"bedrock": "us.anthropic.claude-haiku-5-5", "anthropic": "claude-haiku-5-5"}
ESCALATE_CHOICES = ("unsure", "high", "always", "never")
SHOW_CHOICES = ("all", "true", "needs-human", "hide-false")
DEFAULT_EXCLUDES = ("**/secrets/**", "**/*.pem", ".env*")
DEFAULT_CACHE = os.path.join(".opensast", "triage-cache.sqlite")

# USD per million tokens (input, output, and what a cached input token costs as a share of a fresh one);
# the first name found in the model id wins. First-party list prices of December 2026. Bedrock pricing is
# set by AWS (regional endpoints cost more than global ones), so [triage.prices] can override them per model id.
PRICES = (("haiku-5-5", 0.1, 0.5, 0.1), ("haiku", 1.0, 5.0, 0.1),
          ("sonnet-5-6", 2.0, 10.0, 0.05), ("sonnet-5-5", 2.0, 10.0, 0.05), ("sonnet-5", 2.0, 10.0, 0.1),
          ("sonnet", 3.0, 15.0, 0.1),
          ("opus-5-6", 4.0, 20.0, 0.05), ("opus-5-5", 4.0, 20.0, 0.05), ("opus", 5.0, 25.0, 0.1))
UNKNOWN_PRICE = ("", 3.0, 15.0, 0.1)
CACHE_WRITE_FACTOR = 1.25

_TRIAGE_KEYS = {"enabled", "region", "model", "model_fast", "model_strong", "escalate", "min_confidence", "max_tool_calls",
                "max_findings", "budget_usd", "concurrency", "send_paths_exclude", "provider", "aws_profile", "cache",
                "code", "prices", "min_severity", "gap_min_severity"}
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEMGREP_SEVERITIES = ("INFO", "WARNING", "ERROR")
_CODE_KEYS = {"enabled", "max_candidates", "auto_rerun", "noise_cap"}
_FORBIDDEN = ("key", "secret", "token", "password", "credential")


@dataclass
class TriageOptions:
    findings: bool = False                  # --triage: annotate engine findings
    code: bool = False                      # --triage-code: gap finding and code review
    provider: str = "bedrock"
    region: Optional[str] = None
    aws_profile: Optional[str] = None
    model_fast: str = DEFAULT_MODELS["bedrock"]      # the model; with ``escalate`` on, the first pass's
    model_strong: str = DEFAULT_MODELS["bedrock"]    # only used with ``escalate`` on
    escalate: Tuple[str, ...] = ("never",)
    chosen: Tuple[str, ...] = ()            # "fast", "strong": the models a setting or flag named (see apply_cli)
    min_confidence: float = 0.7
    max_tool_calls: int = 5
    max_findings: int = 200
    min_severity: str = "MEDIUM"            # findings below it are not sent (--triage-min-severity)
    gap_min_severity: str = "ERROR"         # Semgrep-only findings below it are not reviewed (--gap-min-severity)
    budget_usd: float = 10.0
    concurrency: int = 4
    send_paths_exclude: Tuple[str, ...] = DEFAULT_EXCLUDES
    cache: Optional[str] = DEFAULT_CACHE    # relative paths from the config resolve against the scanned folder
    cache_from_cli: bool = False            # --triage-cache: relative to the current directory
    dry_run: bool = False
    show: str = "all"
    diff: Optional[str] = None              # --triage-diff BASE_REF
    code_max_candidates: int = 500
    code_auto_rerun: bool = True
    code_noise_cap: int = 100
    prices: Dict[str, Tuple[float, float]] = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        return self.findings or self.code

    @property
    def two_pass(self) -> bool:
        return "never" not in self.escalate

    def models(self) -> str:
        """The model or models of this run, for summaries and cache keys."""
        return f"fast {self.model_fast}, strong {self.model_strong}" if self.two_pass else self.model_fast

    def cache_path(self, root: str) -> Optional[str]:
        if not self.cache:
            return None
        if os.path.isabs(self.cache) or self.cache_from_cli:
            return os.path.abspath(self.cache)
        base = root if os.path.isdir(root) else os.path.dirname(root)
        return os.path.join(base, self.cache)

    def price(self, model: str) -> Tuple[float, float]:
        return self.prices.get(model) or _listed(model)[1:3]

    @staticmethod
    def cache_read_factor(model: str) -> float:
        return _listed(model)[3]


def _listed(model: str) -> tuple:
    return next((p for p in PRICES if p[0] in model.lower()), UNKNOWN_PRICE)


OUT_PER_CALL = 850          # measured on DVWA, thinking included: 198,484 output tokens in 230 calls
TOOL_RESULT = 2000          # tokens a round of tool calls returns; fitted to that run's input, not measured


def tokens(chars: int) -> int:
    """A rough token count for an estimate."""
    return chars // 4 + 1


def conversation_cost(opts: TriageOptions, model: str, prefix: int, seed: int, calls: int) -> float:
    """USD for one conversation of ``calls`` calls after a prefix (system and tools) that is already cached."""
    pin, pout = opts.price(model)
    read = pin * opts.cache_read_factor(model)
    total, cached, fresh = 0.0, prefix, seed
    for i in range(calls):
        more = i + 1 < calls and opts.max_tool_calls > 0
        total += cached * read + fresh * pin * (CACHE_WRITE_FACTOR if more else 1) + OUT_PER_CALL * pout
        cached, fresh = cached + fresh, OUT_PER_CALL + TOOL_RESULT
    return total / 1e6


def read_config(path: Optional[str]) -> dict:
    """The ``[triage]`` table of a settings file (``{}`` when there is none); raises ValueError on a
    malformed table or a key that is not a known option."""
    if path is None:
        if not os.path.isfile(".opensast.toml"):
            return {}
        path = ".opensast.toml"
    from ..packs import toml_lite
    try:
        data, _ = toml_lite.load_file(path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path}: {exc}")
    section = data.get("triage", {})
    if not isinstance(section, dict):
        raise ValueError(f"{path}: [triage] must be a table")
    for key in section:
        if any(w in key.lower() for w in _FORBIDDEN) and key not in ("max_tool_calls",):
            raise ValueError(f"{path}: [triage] {key!r}: credentials never go in the settings file; "
                             "boto3 reads them from the environment or `aws configure`")
        if key not in _TRIAGE_KEYS:
            raise ValueError(f"{path}: [triage] unknown option {key!r}; known: {', '.join(sorted(_TRIAGE_KEYS))}")
    code = section.get("code", {})
    if not isinstance(code, dict):
        raise ValueError(f"{path}: [triage.code] must be a table")
    for key in code:
        if key not in _CODE_KEYS:
            raise ValueError(f"{path}: [triage.code] unknown option {key!r}; known: {', '.join(sorted(_CODE_KEYS))}")
    return section


def _num(section: str, key: str, value, kind, lo=None, hi=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"[{section}] {key} must be a number")
    value = kind(value)
    if lo is not None and value < lo or hi is not None and value > hi:
        raise ValueError(f"[{section}] {key} must be between {lo} and {hi}")
    return value


def _escalate(value) -> Tuple[str, ...]:
    items = [value] if isinstance(value, str) else list(value or [])
    out = []
    for raw in items:
        for part in str(raw).split(","):
            part = part.strip().lower()
            if not part:
                continue
            if part not in ESCALATE_CHOICES:
                raise ValueError(f"triage escalate: unknown value {part!r}; use {', '.join(ESCALATE_CHOICES)}")
            out.append(part)
    if "never" in out and len(out) > 1:
        raise ValueError("triage escalate: 'never' cannot be combined with other values")
    return tuple(out) or ("never",)


def from_config(section: dict) -> TriageOptions:
    o = TriageOptions()
    if not section:
        return o
    s = "triage"
    o.findings = bool(section.get("enabled", False))
    o.provider = str(section.get("provider", o.provider))
    o.region = section.get("region") or None
    o.aws_profile = section.get("aws_profile") or None
    _choose(o, section.get("model_fast") or section.get("model"), section.get("model_strong"))
    if "escalate" in section:
        o.escalate = _escalate(section["escalate"])
    if "min_confidence" in section:
        o.min_confidence = _num(s, "min_confidence", section["min_confidence"], float, 0.0, 1.0)
    if "max_tool_calls" in section:
        o.max_tool_calls = _num(s, "max_tool_calls", section["max_tool_calls"], int, 0, 50)
    if "max_findings" in section:
        o.max_findings = _num(s, "max_findings", section["max_findings"], int, 0)
    if "min_severity" in section:
        v = str(section["min_severity"]).upper()
        if v not in SEVERITIES:
            raise ValueError(f"{s}: min_severity must be one of {', '.join(SEVERITIES)}")
        o.min_severity = v
    if "gap_min_severity" in section:
        v = str(section["gap_min_severity"]).upper()
        if v not in SEMGREP_SEVERITIES:
            raise ValueError(f"{s}: gap_min_severity must be one of {', '.join(SEMGREP_SEVERITIES)}")
        o.gap_min_severity = v
    if "budget_usd" in section:
        o.budget_usd = _num(s, "budget_usd", section["budget_usd"], float, 0.0)
    if "concurrency" in section:
        o.concurrency = _num(s, "concurrency", section["concurrency"], int, 1, 64)
    if "send_paths_exclude" in section:
        v = section["send_paths_exclude"]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ValueError("[triage] send_paths_exclude must be a list of globs")
        o.send_paths_exclude = tuple(v)
    if "cache" in section:
        o.cache = str(section["cache"]) or None
    prices = section.get("prices", {})
    if not isinstance(prices, dict):
        raise ValueError("[triage.prices] must be a table of model id = [input, output] USD per million tokens")
    for model, pair in prices.items():
        if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, (int, float)) for x in pair)):
            raise ValueError(f"[triage.prices] {model}: expected [input, output] USD per million tokens")
        o.prices[model] = (float(pair[0]), float(pair[1]))
    code = section.get("code", {})
    c = "triage.code"
    o.code = bool(code.get("enabled", False))
    if "max_candidates" in code:
        o.code_max_candidates = _num(c, "max_candidates", code["max_candidates"], int, 0)
    if "auto_rerun" in code:
        o.code_auto_rerun = bool(code["auto_rerun"])
    if "noise_cap" in code:
        o.code_noise_cap = _num(c, "noise_cap", code["noise_cap"], int, 0)
    return o


def _choose(o: TriageOptions, fast, strong):
    if fast:
        o.model_fast, o.chosen = str(fast), o.chosen + ("fast",)
    if strong:
        o.model_strong, o.chosen = str(strong), o.chosen + ("strong",)


def apply_cli(o: TriageOptions, args) -> TriageOptions:
    """Command-line flags win over the settings file (only the ones actually given)."""
    g = lambda name: getattr(args, name, None)   # noqa: E731
    if g("triage"):
        o.findings = True
    if g("triage_code"):
        o.code = True
    if g("triage_only"):
        o.findings = True
    o.provider = g("ai_provider") or o.provider
    o.region = g("ai_region") or o.region
    o.aws_profile = g("ai_aws_profile") or o.aws_profile
    if g("triage_escalate") is not None:
        o.escalate = _escalate(g("triage_escalate"))
    _choose(o, g("triage_model_fast"), g("triage_model_strong"))
    if o.provider in DEFAULT_MODELS:                    # the models nobody chose follow the provider and the passes
        if "fast" not in o.chosen:
            o.model_fast = (FIRST_PASS_MODELS if o.two_pass else DEFAULT_MODELS)[o.provider]
        if "strong" not in o.chosen:
            o.model_strong = DEFAULT_MODELS[o.provider]
    if g("triage_min_confidence") is not None:
        o.min_confidence = _num("cli", "--triage-min-confidence", g("triage_min_confidence"), float, 0.0, 1.0)
    if g("triage_max_tool_calls") is not None:
        o.max_tool_calls = _num("cli", "--triage-max-tool-calls", g("triage_max_tool_calls"), int, 0, 50)
    if g("triage_max_findings") is not None:
        o.max_findings = _num("cli", "--triage-max-findings", g("triage_max_findings"), int, 0)
    if g("triage_min_severity"):
        o.min_severity = str(g("triage_min_severity")).upper()
    if g("gap_min_severity"):
        o.gap_min_severity = str(g("gap_min_severity")).upper()
    if g("triage_budget_usd") is not None:
        o.budget_usd = _num("cli", "--triage-budget-usd", g("triage_budget_usd"), float, 0.0)
    if g("triage_cache") is not None:
        o.cache = g("triage_cache") or None
        o.cache_from_cli = True
    if g("triage_show"):
        o.show = g("triage_show")
    if g("triage_diff"):
        o.diff = g("triage_diff")
    o.dry_run = bool(g("ai_dry_run"))
    return o
