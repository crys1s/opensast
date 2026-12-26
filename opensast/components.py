"""Vue, Svelte and JSP files, turned into code the JavaScript and Java engines read.

The code keeps its lines: everything that is not code is blanked. What the markup does with a value is added as code
after the last line, one statement per line: ``v-html="note"`` and ``{@html note}`` write HTML unescaped, and so do
``<%= note %>`` and ``${param.note}`` in a JSP page. ``Component.lines`` maps those extra lines back to where the
markup is. ``{{ note }}`` (Vue) and ``{note}`` (Svelte) escape, so they are left out.

Not followed: Vue's options API (``data()`` and ``this.note``), props handed to other components, beans and tag
libraries of a JSP page.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

EXTS = (".vue", ".svelte", ".jsp", ".jspx")
SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
COMMENT = re.compile(r"<!--.*?-->|<%--.*?--%>", re.S)
V_HTML = re.compile(r"""\sv-html\s*=\s*(?:"([^"]*)"|'([^']*)')""")
AT_HTML = re.compile(r"\{@html\s+((?:[^{}]|\{[^{}]*\})*)\}")
JSP_TAG = re.compile(r"<%(?P<kind>[!=@]?)(?P<code>.*?)%>|\$\{\s*(?P<el>param|header|paramValues|cookie)(?:\.(?P<name>\w+)|\[\s*['\"](?P<key>[^'\"]+)['\"]\s*\])"
                     r"[^{}]*\}", re.S)
IN_TAG = re.compile(r"<\w+:\w+\b[^<>]*$")
IMPORT = re.compile(r"""\bimport\s*=\s*["']([^"']*)["']""")


@dataclass
class Component:
    code: str
    lines: Dict[int, int] = field(default_factory=dict)   # line of an added statement -> line in the file


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _with(code: str, text: str, extra: List[tuple]) -> Component:
    out = Component(code)
    at = code.count("\n") + 1
    for offset, statement in extra:
        at += 1
        out.code += "\n" + statement.replace("\n", " ")
        out.lines[at] = _line(text, offset)
    return out


def script_component(rel: str, text: str) -> Optional[Component]:
    clean = COMMENT.sub(lambda m: _blank(m.group(0)), text)
    out, pos, extra = [], 0, []
    markup = clean
    for m in SCRIPT.finditer(clean):
        out += [_blank(clean[pos:m.start(2)]), m.group(2)]
        pos = m.end(2)
        markup = markup[:m.start()] + _blank(m.group(0)) + markup[m.end():]
    out.append(_blank(clean[pos:]))
    for m in (V_HTML if rel.lower().endswith(".vue") else AT_HTML).finditer(markup):
        value = next((g for g in m.groups() if g), "").strip()
        if value:
            extra.append((m.start(), f"document.body.innerHTML = ({value});"))
    code = "".join(out)
    return _with(code, text, extra) if code.strip() else None


def jsp(text: str) -> Optional[Component]:
    clean = COMMENT.sub(lambda m: _blank(m.group(0)), text)
    out, pos, imports = [], 0, []
    for m in JSP_TAG.finditer(clean):
        out.append(_blank(clean[pos:m.start()]))
        pos = m.end()
        kind, code = m.group("kind"), m.group("code")
        # an attribute of a tag that escapes it or only stores it: <c:out value="${param.q}"/>, <c:set value="<%= q %>"/>
        in_tag = IN_TAG.search(clean[max(0, m.start() - 200):m.start()]) is not None
        if code is None:                                     # ${param.q}: printed as it is, unless a tag escapes it
            call = {"header": "getHeader", "cookie": "getHeader"}.get(m.group("el"), "getParameter")
            out.append(_blank(m.group(0)) if in_tag else
                       f"out.print(request.{call}(\"{m.group('name') or m.group('key')}\"));" + "\n" * m.group(0).count("\n"))
        elif kind == "=":
            out.append(_blank(m.group(0)) if in_tag else f"  out.print({code});")
        elif kind == "":
            out.append("  " + code)
        else:
            if kind == "@":
                imports += [i.strip() for g in IMPORT.findall(code) for i in g.split(",") if i.strip()]
            out.append(_blank(m.group(0)))                   # <%! a method of the page %>: not followed
    out.append(_blank(clean[pos:]))
    code = "".join(out)
    if not code.strip():
        return None
    head = "".join(f"import {i};" for i in dict.fromkeys(["javax.servlet.http.*", *imports]))
    return Component(head + "public class Page extends HttpServlet { protected void doGet(HttpServletRequest request, "
                     "HttpServletResponse response) throws Exception { HttpSession session = request.getSession(); "
                     "java.io.PrintWriter out = response.getWriter(); " + code + "}}")


def convert(rel: str, text: str) -> Optional[Component]:
    return jsp(text) if rel.lower().endswith((".jsp", ".jspx")) else script_component(rel, text)
