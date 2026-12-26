import json

from .. import __version__
from ..grouping import cause


def render(result, **_) -> str:
    return json.dumps({
        "tool": {"name": "OpenSAST", "version": __version__},
        "target": result.root,
        "summary": result.summary(),
        "errors": result.errors,
        "findings": [dict(f.to_dict(), cause=cause(f), suppressed=f.suppressed) for f in result.findings],
        **({"review": result.review.to_dict()} if getattr(result, "review", None) is not None else {}),
        **({"ai_summary": result.ai_summary} if getattr(result, "ai_summary", None) else {}),
        **({"ai": {k: v for k, v in result.ai.__dict__.items() if k != "dry_run"}}
           if getattr(result, "ai", None) is not None else {}),
        **({"triage": result.triage.to_dict()} if getattr(result, "triage", None) is not None else {}),
        **({"triage_leads": result.triage_leads} if getattr(result, "triage_leads", None) else {}),
    }, indent=2)
