from .html import render as render_html
from .json_report import render as render_json
from .markdown import render as render_markdown
from .sarif import render as render_sarif
from .text import render as render_text

RENDERERS = {"text": render_text, "json": render_json, "sarif": render_sarif, "html": render_html,
             "markdown": render_markdown}
