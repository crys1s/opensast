import json

from .. import __version__


def render(result, **_) -> str:
    return json.dumps({
        "tool": {"name": "OpenSAST", "version": __version__},
        "target": result.root,
        "summary": result.summary(),
        "errors": result.errors,
        "findings": [dict(f.to_dict(), suppressed=f.suppressed) for f in result.findings],
    }, indent=2)
