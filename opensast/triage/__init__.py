"""AI triage (optional, off by default): a bounded agent annotates engine findings, and code
triage looks where the engine was silent.

* ``--triage``: for each finding group the model investigates with read-only tools and submits a
  verdict (true_positive, false_positive, needs_human) with cited evidence, checklist answers and
  a fix. ``verdict.check`` downgrades anything it cannot verify to needs_human. One pass is the
  default; with ``escalate`` a cheap model answers first and a strong one takes over when the
  first is unsure or the finding is high or critical.
* ``--triage-code``: see ``code_triage``. Proposed model entries are confirmed only by an engine
  trace; everything else is an AI-only lead.

The engine is the source of truth: triage adds ``Finding.triage`` and never removes a finding,
changes a severity or changes the exit code. Findings found through a proposed (not yet approved)
rule are labelled and do not count for ``--fail-on``.
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import List, Optional, Set

from .. import activity, progress
from ..models import Finding, Severity
from . import agent, cache as cache_mod, code_triage, context, prompts, repo_summary, verdict
from .bedrock import BudgetStop, Client, TriageError, check_models
from .config import CACHE_WRITE_FACTOR, OUT_PER_CALL, TriageOptions, conversation_cost, tokens
from .prefilter import Group, below_severity, prefilter
from .tools import Tools, TriageWorkspace

__all__ = ["TriageOptions", "TriageSummary", "TriageError", "run", "counts_for_fail_on"]
ANNOTATION_VERSION = 1
NO_CACHE = ("budget", "model_refused", "invalid_output", "provider_error")


def counts_for_fail_on(f: Finding) -> bool:
    """A finding found only through a proposed rule is not an engine finding until a human approves it, one the
    AI hunt reported never is, and a coverage-tier finding never counts, so --profile coverage exits as the
    default profile does."""
    return not (f.triage or {}).get("found_via") and f.extra.get("tier") != "coverage" \
        and f.rule.id != "SAST-AI-001"


@dataclass
class TriageSummary:
    provider: str = ""
    model_fast: str = ""
    model_strong: str = ""
    groups: int = 0
    findings: int = 0
    true_positive: int = 0
    false_positive: int = 0
    needs_human: int = 0
    cached: int = 0
    escalated: int = 0
    reversed: int = 0               # the strong model turned a true positive into a false positive or back
    not_investigated: int = 0       # budget or provider stops: never reviewed, whatever the verdict says
    over_limit: int = 0
    not_sent: int = 0
    min_severity: str = "INFO"
    below_severity: int = 0          # findings left out by --triage-min-severity
    meter: dict = field(default_factory=dict)
    code: Optional[dict] = None
    errors: List[str] = field(default_factory=list)
    dry_run: Optional[dict] = None

    def to_dict(self) -> dict:
        out = {k: v for k, v in self.__dict__.items() if k != "dry_run"}
        out["schema_version"] = ANNOTATION_VERSION
        out["prompt_version"] = prompts.PROMPT_VERSION
        return out

    def line(self) -> str:
        models = f"{self.provider}: " + (f"fast {self.model_fast}, strong {self.model_strong}" if self.model_strong
                                         else self.model_fast)
        if self.dry_run is not None:
            d = self.dry_run
            est = d.get("estimate", {})
            parts = [f"AI triage (dry run, {models}): would triage {d.get('groups', 0)} group(s)"]
            if self.below_severity:
                parts.append(f"leave out {self.below_severity} finding(s) below {self.min_severity}")
            if d.get("code") is not None:
                parts.append(f"review {d['code'].get('candidates', 0)} code candidate(s)")
            parts.append(f"estimated cost about ${est.get('total_usd', 0):.2f}; nothing was sent")
            return "; ".join(parts)
        parts = []
        if self.groups or not self.code:
            parts.append(f"AI triage ({models}): {self.groups} group(s) covering {self.findings} finding(s): "
                         f"{self.true_positive} true positive, {self.false_positive} false positive, "
                         f"{self.needs_human} needs human")
            if self.cached:
                parts.append(f"{self.cached} from cache")
            if self.escalated:
                parts.append(f"{self.escalated} escalated")
            if self.over_limit:
                parts.append(f"{self.over_limit} group(s) over --triage-max-findings not triaged")
            if self.below_severity:
                parts.append(f"{self.below_severity} finding(s) below {self.min_severity} not sent")
        else:
            parts.append(f"AI triage ({models})")
        if self.code:
            c = self.code
            pending = f" (+{c['pending']} pending from earlier runs)" if c.get("pending") else ""
            parts.append(f"code triage: {c.get('candidates', 0)} candidate(s), {c.get('proposals', 0)} proposal(s)"
                         f"{pending}, {c.get('confirmed', 0)} confirmed by the engine, {c.get('leads', 0)} AI-only lead(s)")
        m = self.meter
        if m:
            parts.append(f"{m.get('calls', 0)} model call(s), {m.get('input_tokens', 0):,} input / "
                         f"{m.get('output_tokens', 0):,} output tokens, {m.get('cache_read_tokens', 0):,} cache-read "
                         f"and {m.get('cache_write_tokens', 0):,} cache-write tokens, about ${m.get('cost_usd', 0):.2f}")
        return "; ".join(parts)


def _escalate(opts: TriageOptions, v: dict, rep: Finding) -> bool:
    e = opts.escalate
    if "never" in e or v.get("downgrade") == "budget":
        return False
    if "always" in e:
        return True
    if "high" in e and rep.potential >= Severity.HIGH:
        return True
    return "unsure" in e and (v["verdict"] == "needs_human" or v.get("confidence", 0) < opts.min_confidence)


def _finalize(run: agent.Run, corpus: verdict.Corpus, opts: TriageOptions, engine=None, lines_of=None,
              critical=()) -> dict:
    if run.error == "budget":
        return verdict.needs_human("budget", run.detail)
    if run.error == "model_refused":
        return verdict.needs_human("model_refused", "the model declined to answer")
    if run.error or run.answer is None:
        return verdict.needs_human("invalid_output", run.detail)
    return verdict.check(run.answer, corpus, opts.min_confidence, engine, lines_of=lines_of, critical=critical)


def _annotate(group: Group, ann: dict):
    for i, f in enumerate(group.findings):
        prev = f.triage or {}
        a = dict(ann)
        if i:
            a["cost_usd"] = 0.0
            a["group_rep"] = ann.get("finding_id")
        if prev.get("found_via"):
            a["found_via"] = prev["found_via"]
        f.triage = a


def estimate(opts: TriageOptions, prefix_chars: int, seeds: List[str], high: int) -> dict:
    """A rough cost estimate for --ai-dry-run, with the assumptions spelled out."""
    prefix = tokens(prefix_chars) + 900          # + the tool schemas
    calls = 1 + min(opts.max_tool_calls, 2)
    n = len(seeds)

    def cost(model: str, count: float, extra: int = 0) -> float:
        total = sum(conversation_cost(opts, model, prefix, tokens(len(s)) + extra, calls) for s in seeds)
        return total / max(1, n) * count + (prefix * opts.price(model)[0] * CACHE_WRITE_FACTOR / 1e6 if count else 0.0)

    if not opts.two_pass:
        esc = 0.0
    elif "always" in opts.escalate:
        esc = float(n)
    else:
        sure = high if "high" in opts.escalate else 0         # these go to the strong model whatever the first one says
        esc = sure + (0.3 * (n - sure) if "unsure" in opts.escalate else 0)
    fast = cost(opts.model_fast, n)
    strong = cost(opts.model_strong, esc, extra=1500)
    prices = ", ".join(f"{m} {opts.price(m)}" for m in ([opts.model_fast] + [opts.model_strong] * opts.two_pass))
    return {"groups": n, "escalate_expected": round(esc, 1), "fast_usd": round(fast, 4), "strong_usd": round(strong, 4),
            "total_usd": round(fast + strong, 4),
            "assumptions": f"{calls} call(s) per conversation, {OUT_PER_CALL} output tokens per call, the conversation "
                           f"so far read from the cache; prices per million tokens (input, output): {prices} "
                           "(estimates; check Bedrock pricing for your Region)"}


def run(result, opts: TriageOptions, scan_opts=None, baseline: Optional[Set[str]] = None,
        client: Optional[Client] = None) -> TriageSummary:
    """Annotate ``result`` in place: ``Finding.triage`` on findings, ``result.triage_leads``."""
    summary = TriageSummary(provider=opts.provider, model_fast=opts.model_fast,
                            model_strong=opts.model_strong if opts.two_pass else "")
    secret_lines = [(f.file, f.line) for f in result.findings if f.extra.get("detector")]
    ws = TriageWorkspace(result.root, secret_lines, opts.send_paths_exclude)
    tools = Tools(ws, getattr(result, "routes", None), getattr(result, "facts", None))
    routes = context.RouteIndex(getattr(result, "routes", None))
    summary_text = repo_summary.build(result, getattr(scan_opts, "models", ()) or ())
    if opts.dry_run:
        return _dry_run(result, opts, summary, ws, tools, routes, summary_text, scan_opts, baseline)
    client = client or Client(opts)
    cache = cache_mod.Cache(opts.cache_path(result.root))
    try:
        if opts.code:
            rep = code_triage.run(result, opts, client, cache, ws, tools, summary_text, scan_opts)
            summary.code = rep.to_dict()
            summary.errors.extend(rep.errors)
        if opts.findings:
            _triage_findings(result, opts, summary, client, cache, ws, tools, routes, summary_text, baseline)
    finally:
        cache.close()
    if client.stopped is not None and str(client.stopped) not in summary.errors:
        summary.errors.insert(0, str(client.stopped))
    summary.meter = client.meter.to_dict()
    return summary


def _triage_findings(result, opts, summary, client, cache, ws, tools, routes, summary_text, baseline):
    groups, over, dropped = prefilter(result.findings, opts.max_findings, baseline, opts.min_severity)
    summary.over_limit, summary.not_sent = len(over), dropped
    summary.min_severity = opts.min_severity
    summary.below_severity = below_severity(result.findings, opts.min_severity, baseline)
    system = prompts.triage_system(summary_text)
    specs = (Tools.specs() if opts.max_tool_calls > 0 else []) + [prompts.SUBMIT_VERDICT]
    lock = threading.Lock()

    def one(group: Group):
        rep = group.rep
        bundle = context.seed_bundle(rep, ws, routes, len(group.findings))
        cid = bundle["rule"]["checklist"]
        k = cache_mod.key(context.bundle_hash(bundle), context.rule_version(rep.rule), prompts.PROMPT_VERSION,
                          prompts.checklist_version(cid), opts.models(), ",".join(opts.escalate),
                          f"{opts.min_confidence:.3f}", str(opts.max_tool_calls))
        critical = prompts.critical_for(cid)
        fid = bundle["finding_id"]
        hit = cache.get(k)
        if hit is not None:
            activity.event("triage.cache_hit", finding_id=fid, rule=rep.rule.id, location=f"{rep.file}:{rep.line}",
                           verdict=hit.get("verdict"))
            _annotate(group, dict(hit, cache_hit=True, cost_usd=0.0, finding_id=fid,
                                  group_size=len(group.findings)))
            with lock:
                summary.cached += 1
                _count(summary, group, hit["verdict"])
            return
        if client.stopped is not None:
            activity.event("triage.skipped", finding_id=fid, rule=rep.rule.id, location=f"{rep.file}:{rep.line}",
                           reason=str(client.stopped))
            return
        activity.event("triage.group", finding_id=fid, rule=rep.rule.id, cwe=rep.rule.cwe_id,
                       severity=rep.severity.name.lower(), location=f"{rep.file}:{rep.line}",
                       group_size=len(group.findings), checklist=cid, critical=critical,
                       tier=rep.extra.get("tier", "default"), trace_hops=len(bundle["trace"]))
        btext = context.bundle_text(bundle)
        run_tool = lambda name, args: tools.run(name, args, bundle)     # noqa: E731
        judge = lambda ev: tools.judge_evidence(bundle, ev)             # noqa: E731
        try:
            fast = agent.converse(client, opts.model_fast, system, specs, context.seed_message(bundle, opts.max_tool_calls),
                                  "submit_verdict", verdict.parse, run_tool, opts.max_tool_calls,
                                  verdict.Corpus(btext), tag=f"{fid} fast")
            v, runs, escalated = _finalize(fast, fast.corpus, opts, judge, tools.lines_of, critical), [fast], False
            activity.event("triage.first_pass", finding_id=fid, model=fast.model, verdict=v["verdict"],
                           confidence=v.get("confidence"), downgrade=v.get("downgrade"), error=fast.error)
            if _escalate(opts, v, rep):
                activity.event("triage.escalate", finding_id=fid, model=opts.model_strong,
                               why="high severity" if rep.potential >= Severity.HIGH and "high" in opts.escalate
                               else (v.get("downgrade") or "unsure"))
                corpus = verdict.Corpus(btext, *fast.corpus.texts())
                strong = agent.converse(client, opts.model_strong, system, specs,
                                        context.seed_message(bundle, opts.max_tool_calls,
                                                             agent.prior_text(fast.tool_log, v)),
                                        "submit_verdict", verdict.parse, run_tool, opts.max_tool_calls, corpus,
                                        tag=f"{fid} strong")
                sv = _finalize(strong, strong.corpus, opts, judge, tools.lines_of, critical)
                if sv.get("downgrade") not in verdict.NOT_INVESTIGATED:
                    v, escalated = verdict.reconcile(v, sv), True
                runs.append(strong)
        except TriageError:
            return
        final_model = runs[-1].model if escalated else runs[0].model
        ann = {"schema_version": ANNOTATION_VERSION, "verdict": v["verdict"], "confidence": v.get("confidence", 0.0),
               "reason": v.get("reason", ""), "fix": v.get("fix", ""), "evidence": v.get("evidence", []),
               "checklist": v.get("checklist", {}), "exploitability": v.get("exploitability", ""),
               "model": final_model, "escalated": escalated, "tool_calls": sum(r.tool_calls for r in runs),
               "cache_hit": False, "prompt_version": prompts.PROMPT_VERSION,
               "cost_usd": round(sum(r.cost for r in runs), 5), "finding_id": bundle["finding_id"],
               "group_size": len(group.findings),
               "status": "not_investigated" if v.get("downgrade") in verdict.NOT_INVESTIGATED else "investigated",
               "tools_used": [{"model": r.model, "tool": n, "input": a} for r in runs for n, a, _o in r.tool_log][:20]}
        if v.get("downgrade"):
            ann["downgrade"] = v["downgrade"]
        for extra in ("first_pass", "reversed"):
            if extra in v:
                ann[extra] = v[extra]
        if ann.get("downgrade") not in NO_CACHE:
            cache.put(k, {x: y for x, y in ann.items() if x not in ("cache_hit", "cost_usd", "finding_id", "group_size")})
        _annotate(group, ann)
        activity.event("triage.verdict", finding_id=fid, verdict=ann["verdict"], confidence=ann["confidence"],
                       downgrade=ann.get("downgrade"), status=ann["status"], escalated=escalated,
                       reversed=bool(ann.get("reversed")), first_pass=(ann.get("first_pass") or {}).get("verdict"),
                       model=final_model, tool_calls=ann["tool_calls"], cost_usd=ann["cost_usd"],
                       checklist=ann["checklist"], evidence=[f"{e.get('file')}:{e.get('line')}" for e in ann["evidence"]])
        with lock:
            summary.escalated += int(escalated)
            summary.not_investigated += int(ann["status"] == "not_investigated")
            summary.reversed += int(bool(ann.get("reversed")))
            _count(summary, group, v["verdict"])

    prog = progress.current()
    prog.phase("AI triage: findings", len(groups), "groups")

    def tracked(group: Group):
        try:
            one(group)
        finally:
            prog.step(f"${client.spent():.2f} spent, last {group.rep.rule.id} {group.rep.file}:{group.rep.line}")

    with ThreadPoolExecutor(max_workers=max(1, opts.concurrency)) as pool:
        list(pool.map(tracked, groups))


def _count(summary: TriageSummary, group: Group, v: str):
    summary.groups += 1
    summary.findings += len(group.findings)
    setattr(summary, v, getattr(summary, v) + 1)


def _dry_run(result, opts, summary, ws, tools, routes, summary_text, scan_opts, baseline) -> TriageSummary:
    system = prompts.triage_system(summary_text)
    prefix_chars = sum(len(b) for b in system if isinstance(b, str))
    d = {"system": prompts.SYSTEM_TRIAGE + "\n\n" + prompts.render_checklists(), "repo_summary": summary_text,
         "payloads": [], "model_check": check_models(opts)}
    seeds = []
    high = 0
    if opts.findings:
        groups, over, dropped = prefilter(result.findings, opts.max_findings, baseline, opts.min_severity)
        summary.over_limit, summary.not_sent = len(over), dropped
        summary.min_severity = opts.min_severity
        summary.below_severity = below_severity(result.findings, opts.min_severity, baseline)
        for g in groups:
            bundle = context.seed_bundle(g.rep, ws, routes, len(g.findings))
            text = context.seed_message(bundle, opts.max_tool_calls)
            seeds.append(text)
            high += int(g.rep.potential >= Severity.HIGH)
            d["payloads"].append({"finding_id": bundle["finding_id"], "location": f"{g.rep.file}:{g.rep.line}",
                                  "rule": g.rep.rule.id, "group_size": len(g.findings), "request": text})
        d["groups"] = len(groups)
    est = estimate(opts, prefix_chars, seeds, high) if seeds else {"total_usd": 0.0, "groups": 0}
    if opts.code:
        rep = code_triage.run(result, opts, None, cache_mod.Cache(None), ws, tools, summary_text, scan_opts,
                              dry_run=True)
        cest = code_triage.estimate(rep.candidates, opts)
        d["code"] = {"candidates": len(rep.candidates), "list": [c.to_dict() for c in rep.candidates],
                     "estimate": cest}
        est["code_usd"] = cest["total_usd"]
        est["total_usd"] = round(est.get("total_usd", 0.0) + cest["total_usd"], 4)
        summary.errors.extend(rep.errors)
    d["estimate"] = est
    summary.dry_run = d
    return summary
