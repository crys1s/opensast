"""Inline ``<script>`` blocks in server-side pages, for the JavaScript engine's DOM rules.

A PHP page often carries client-side code in a heredoc or an HTML section: DVWA's DOM XSS
writes ``document.location.href`` into the page with ``document.write``. The blocks are cut out
of the file and everything else is blanked, newlines kept, so the JavaScript engine sees
valid code on the same lines as in the host file and reports findings there. PHP tags inside a
block (``'<?= $x ?>'``) become a placeholder value.

Only blocks that read something the browser controls (``location``, ``document.URL``,
``document.referrer``, ``window.name``, a ``message`` event) are kept: the rest cannot hold a
DOM flow, and skipping them keeps scans of template-heavy projects fast.
"""
from __future__ import annotations

import re
from typing import Optional

SCRIPT_BLOCK = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
SRC = re.compile(r"\bsrc\s*=", re.I)
TYPE = re.compile(r"""\btype\s*=\s*["']?([\w/+.-]+)""", re.I)
JS_TYPES = {"text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript", "module"}
DOM_HINT = re.compile(r"\blocation\b|document\s*\.\s*(?:URL|documentURI|baseURI|referrer)\b|window\s*\.\s*name\b|"
                      r"addEventListener\s*\(\s*['\"]message['\"]|\bonmessage\b")
PHP_TAG = re.compile(r"<\?(?:php|=)?.*?(?:\?>|$)|<%.*?%>|\{\{.*?\}\}|\{%.*?%\}", re.S)   # and JSP/ERB/EJS, Jinja
EXTS = (".php", ".phtml", ".php5", ".inc", ".html", ".htm", ".xhtml", ".jsp", ".jspx", ".cshtml", ".razor", ".aspx",
        ".ascx", ".erb", ".ejs", ".hbs", ".handlebars", ".mustache", ".twig", ".j2", ".jinja", ".jinja2", ".njk",
        ".liquid", ".gohtml", ".tmpl")


def _blank(text: str) -> str:
    return "".join(c if c == "\n" else " " for c in text)


def extract(text: str) -> Optional[str]:
    """The file with only its DOM-relevant inline scripts left, or None when there are none."""
    if "<script" not in text.lower():
        return None
    out, pos, kept = [], 0, False
    for m in SCRIPT_BLOCK.finditer(text):
        body = m.group(2)
        kind = TYPE.search(m.group(1))
        if SRC.search(m.group(1)) or (kind and kind.group(1).lower() not in JS_TYPES) or not DOM_HINT.search(body):
            continue
        out.append(_blank(text[pos:m.start(2)]))
        out.append(PHP_TAG.sub(lambda t: "0" + _blank(t.group(0))[1:], body))
        pos = m.end(2)
        kept = True
    if not kept:
        return None
    out.append(_blank(text[pos:]))
    return "".join(out)
