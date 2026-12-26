"""The actions of an application, the permission checks around each, and which action differs from its neighbours.

``opensast actions`` prints what this module works out from the route inventory (``opensast.routes``) and the engine's
facts (``opensast.facts``: functions and who calls whom). It uses no AI and reports no findings: a missing check is often
intended, and only the project can say so. The list is what a person, or later the AI, compares.

An **action** is code someone outside can start:

* a web route;
* a method a framework calls by its name or marker (Jenkins ``doFill...``, GraphQL resolvers, Remix ``action``, WordPress
  ``wp_ajax_``, ``[AsCallback]``, REST resource classes);
* a public method of a class in which at least one other method checks a permission.

A **check** is a sign-in, a permission ("may delete orders") or a test of the record itself ("may delete *this* order"), found in the route's guards, in the code itself, in a function
it calls (up to three calls away) or, for a method only called from the project, in every caller.

Actions are grouped by the file or class they are in, by the framework marker and by the kind of record in the address. An action
**differs** when it has a weaker check than others in its group that do the same kind of thing.
"""
from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .routes.model import BODY_LOOKUP, MUTATES, PUBLIC_PATH, Route, id_params
from .secrets.detectors import NON_PRODUCTION_PATH

NONE, SIGN_IN, PERMISSION, RECORD = 0, 1, 2, 3
LEVELS = ("none", "signed in", "permission", "this record")
MAX_DEPTH = 3                    # calls followed from an action to a check
MAX_CANDIDATES = 3               # a call that may run more functions than this says nothing about any of them
MAX_GROUP = 80                   # larger groups are split by folder: nobody compares 300 rows

# A call or marker that asks whether this caller may do this.
_PERMISSION = re.compile(
    r"(?<![\w$])(?:"
    r"can[A-Z]\w*|(?:user|member|current_?user|actor)_?[cC]an\w*|can_\w+[?!]?|may[A-Z]\w*|"
    r"(?:has|check|require|verify|assert|ensure|enforce|validate|need)s?_?\w{0,24}?(?:[pP]erm(?:ission)?s?|[aA]ccess(?!or)|[rR]oles?|[rR]ights?|"
    r"[pP]rivileges?|[aA]uthori[sz]\w*|[aA]uthority|[sS]copes?|[aA]dmin|[oO]wner(?:ship)?|[aA]bility|[cC]apabilit(?:y|ies))\w*[?!]?|"
    r"is_?(?:[aA]llowed|[gG]ranted|[pP]ermitted|\w*[aA]ccessible|[aA]uthori[sz]ed|[aA]dmin\w*|[sS]uper_?[uU]ser|[sS]taff|[oO]wner\w*|[sS]uper_?[aA]dmin|[mM]oderator)[?!]?|"
    r"authori[sz]e(?!r|_?url)\w*[?!]?|denyAccess\w*|[pP]ermission(?:s)?_?[rR]equired|[rR]equires?Permissions?|"
    r"PreAuthorize|PostAuthorize|RolesAllowed|IsGranted|Secured|user_passes_test|staff_member_required|current_user_can|"
    r"allowed_to|policy_scope|Gate::\w+|AuthorizeAsync|IsInRole|isUserInRole"
    r")\s*(?=\(|\s+[:@\w'\"]|!|$)")
# ... in a setting instead of a call: authorization: { action: "write" }, permission_callback => ..., Authorize(Roles = "x")
_PERMISSION_KEY = re.compile(r"\b(?:authorization|permission_callback|required_?(?:role|permission|scope)s?|roles)\b"
                             r"['\"]?\s*(?::|=>)\s*(?!\s*(?:null|undefined|None|false|\[\s*\]|['\"]__return_true))[\[{('\"\w$]")
_FIELD = re.compile(r"(?<![\w$])(?:\w+[.>?!]+)(is_?(?:[aA]dmin|[sS]taff|[sS]uper_?[uU]ser|[oO]wner))\b(?!\s*=[^=])")
_SIGN_IN = re.compile(
    r"is_?[aA]uthenticated|\bcurrent_?[uU]ser\b|\brequest\.user\b|\breq\.user\b|getServerSession|get_current_user|getCurrentUser|"
    r"(?:require|ensure|check|verify|validate)\w{0,16}(?:[aA]uth(?!or)|[lL]og(?:ged)?_?[iI]n|[sS]ession|[tT]oken|[uU]ser)\w*\s*\(|"
    r"\bauthenticate\w*\s*[!(]|Auth::(?:check|user|id)|auth\(\)->|getUserPrincipal|SecurityContextHolder|@AuthenticationPrincipal|"
    r"check_ajax_referer|\blogged_in\?|isLoggedIn|\$_SESSION\[\s*['\"](?:user|uid|auth|admin|login)", re.I)
# 401 and 403 next to a word about the caller, whatever the check is called
_REFUSES = re.compile(r"\b40[13]\b|Forbidden|Unauthori[sz]ed|AccessDenied|PermissionDenied|NotAuthorized|ACCESS_DENIED", re.I)
# the record belongs to the caller: both sides on one line
_OWNER_FIELD = re.compile(r"(?<![A-Za-z$])(?:\w*[oO]wner\w*|\w*[uU]ser_?[iI]d|\w*[uU]ser|[aA]uthor\w*|[cC]reated_?[bB]y\w*|\w*[tT]enant\w*|"
                          r"\w*[aA]ccount_?[iI]d|\w*[mM]embers?|\w*[oO]rg(?:ani[sz]ation)?_?[iI]d)\b")
_CALLER = re.compile(r"\bcurrent_?[uU]ser\w*|\brequest\.user\b|\breq\.user\b|\bself\.user\b|\bsession\b|[pP]rincipal|\bauth(?:entication)?\b|"
                     r"Auth::|auth\(\)|\$user\b|\$this->(?:getU|u)ser|getUser\(\)|getUserId\(\)|getCurrentUser\w*|\bviewer\b|\bctx\.\w*(?:user|session|tenant)\w*|"
                     r"\bclaims\b|\bcurrentTenant\w*|\bme\.id\b", re.I)
_EQUALS = re.compile(r"==|!=|\bequals\(|<>|\bnot\s+in\b|\bin\b|\bwhere\w*\(|\bfind\w*\(|\bfilter\w*\(|\bfirst\w*\(|\bget_object_or_404\(", re.I)
# an argument that is only a constant, a type, a role, the request or the caller says nothing about the record
_NOT_A_RECORD = re.compile(r"^(?:['\"\d]|:|\[|[A-Z][\w.:\\]*$|(?:self|this|\$this|null|None|nil|true|false|request|req|res|ctx|context|c|w|r|"
                           r"\$request|\$user|user|current_?user|auth\w*|session|function|async)\b(?!\.\w*(?:id|param|body|query))|"
                           r"(?i:.*(?:current|authenticated|principal|logged)\w*\(\)$)|types\.|\w+\.[A-Z][\w.]*$|\w*[pP]ermission\w*$|\w*[rR]ole\w*$|"
                           r"\w*[sS]cope\w*$|_\(|gettext|\w*[mM]essage\w*$|\w*[eE]rror\w*$)")
_CHANGES = re.compile(r"(?<![\w$])(?:save|delete|remove|destroy|update|create|insert|store|write|import|upload|publish|unpublish|archive|revert|"
                      r"discard|unlock|lock|attach|detach|approve|reject|grant|revoke|reset|enable|disable|kill|terminate|cancel|send|move|rename|"
                      r"add|set|put|upsert|merge|persist|execute|append|copy|restore|install|assign|invite|transfer|start|stop|run|trigger)"
                      r"(?=[A-Z_(\s!]|$)|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b")
_CHANGE_NAME = re.compile(r"^(?:do_?|handle_?|on_?|action_?|post_?|api_?|_)*(?i:save|delete|remove|destroy|update|create|insert|store|write|import|upload|"
                          r"publish|unpublish|archive|revert|discard|unlock|lock|attach|detach|approve|reject|grant|revoke|reset|enable|disable|"
                          r"kill|terminate|cancel|send|move|rename|add|put|post|patch|upsert|edit|change|clear|copy|restore|install|assign|"
                          r"invite|transfer|start|stop|run|trigger|submit)(?![a-z])")
_CHECK_NAME = re.compile(r"^_*(?:can|may)(?=[A-Z_])|^_*(?:has|is|check|require|verify|assert|ensure|enforce|needs?|get)_?\w*(?:perm|access|role|right|"
                         r"privilege|auth|scope|admin|owner|allowed|granted)|^_*authori[sz]e|^_*supports$|^_*voteOn", re.I)
# Classes whose job is the check itself, and code that never runs for a caller
_CHECK_CLASS = re.compile(r"(?:Policy|Voter|Permissions?|Authori[sz]\w*|AccessControl\w*|AccessManager|Security\w*|Guard|Ability|Acl|Role|"
                          r"Migration|Seeder|Factory|Mock\w*|Stub|Test\w*|Config\w*|Exception|Serializer|Dto)$|^(?:Test|Mock|Fake)", re.I)
_PLAIN_NAME = re.compile(r"^(?:__\w+__|<init>|constructor|\{main\}|toString|hashCode|equals|compareTo|clone|main|setUp|tearDown|register|boot|"
                         r"get_?descriptor|get_?name|get_?title|get_?label|supports|build|configure|initialize|init|render|"
                         r"set[A-Z]\w*|is[A-Z]\w*|with[A-Z]\w*)$")
_PRIVATE = re.compile(r"\b(?:private|protected|internal)\b")


@dataclass
class Check:
    name: str                    # as written: canEdit, isGranted, @login_required
    level: int                   # SIGN_IN, PERMISSION or RECORD
    where: str                   # "guard", "here", "via saveRecord", "in every caller"
    file: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "level": LEVELS[self.level], "where": self.where, "file": self.file, "line": self.line}


@dataclass
class Action:
    id: str
    name: str                    # POST /orders/{id}, PluginConfig.doFillItems
    kind: str                    # route, framework, method
    started_by: str              # the framework or marker; for a method the class that made it interesting
    language: str
    file: str
    line: int
    end_line: int
    changes: bool = False        # writes something, as opposed to reading
    by_id: bool = False          # works on a record the caller names
    handler: str = ""            # the function's own name
    app: str = ""                # a route's application: the folder of its manifest
    public: str = ""             # the code says it is open to everyone
    checks: List[Check] = field(default_factory=list)

    @property
    def level(self) -> int:
        return max((c.level for c in self.checks), default=NONE)

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "kind": self.kind, "started_by": self.started_by, "language": self.language,
                "file": self.file, "line": self.line, "end_line": self.end_line, "changes": self.changes, "by_id": self.by_id,
                "public": self.public, "protection": LEVELS[self.level], "checks": [c.to_dict() for c in self.checks]}


@dataclass
class Difference:
    action: Action
    neighbours: List[Action]     # same kind of work, better protected
    alike: int                   # actions compared with
    score: float

    def to_dict(self) -> dict:
        return {"action": self.action.id, "protection": LEVELS[self.action.level], "neighbours": [n.id for n in self.neighbours],
                "compared_with": self.alike, "score": round(self.score, 2)}


@dataclass
class Group:
    name: str
    by: str                      # class, file, marker, record
    actions: List[Action]
    differences: List[Difference] = field(default_factory=list)

    @property
    def score(self) -> float:
        return max((d.score for d in self.differences), default=0.0)

    def to_dict(self) -> dict:
        return {"name": self.name, "by": self.by, "actions": [a.id for a in self.actions],
                "differences": [d.to_dict() for d in self.differences]}


@dataclass
class ActionList:
    actions: List[Action] = field(default_factory=list)
    groups: List[Group] = field(default_factory=list)

    def differences(self) -> List[Tuple[Group, Difference]]:
        """Every action that differs, once, in the group where it stands out most; strongest first."""
        best: Dict[str, Tuple[Group, Difference]] = {}
        for g in self.groups:
            for d in g.differences:
                old = best.get(d.action.id)
                if old is None or d.score > old[1].score:
                    best[d.action.id] = (g, d)
        return sorted(best.values(), key=lambda x: (-x[1].score, x[1].action.file, x[1].action.line))

    def to_dict(self) -> dict:
        return {"actions": [a.to_dict() for a in self.actions], "groups": [g.to_dict() for g in self.groups],
                "differences": [dict(d.to_dict(), group=g.name) for g, d in self.differences()]}


# --- source text ---------------------------------------------------------------------------------
_COMMENT_C = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*.*?\*/", re.S)
_COMMENT_HASH = re.compile(r"\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|#[^\n]*", re.S)
_COMMENT_PHP = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|//[^\n]*|#(?!\[)[^\n]*|/\*.*?\*/", re.S)


def _without_comments(text: str, language: str) -> str:
    rx = {"python": _COMMENT_HASH, "ruby": _COMMENT_HASH, "php": _COMMENT_PHP}.get(language, _COMMENT_C)

    def sub(m):
        s = m.group(0)
        if s.startswith(("//", "/*", "#", '"""', "'''")):
            return "\n" * s.count("\n")
        return s
    return rx.sub(sub, text)


_CLASS = re.compile(r"^[ \t]*(?:(?:export|default|public|internal|abstract|final|static|sealed|partial|open|data|readonly|private|protected)\s+)*"
                    r"(?:class|interface|object|struct|trait)\s+([\w:]+)([^\n{]{0,300}(?:\n[^\n{]{0,200}){0,3}?)(?=[{:\n]|$)", re.M)
_BASE = re.compile(r"[A-Z]\w+")
_DULL_BASE = re.compile(r"^(?:Object|Exception|Error|Serializable|Cloneable|Comparable|Model|BaseModel|ABC|Enum|Protocol|React|Component|PureComponent|"
                        r"Disposable|IDisposable|Test\w*|\w*TestCase|T|K|V|String|Integer|Generic|Any)$")


class _Source:
    """One file: its lines without comments, and its classes with what they extend."""

    def __init__(self, text: str, language: str):
        self.raw = text.split("\n")
        clean = _without_comments(text, language)
        self.lines = clean.split("\n")
        self.bases: Dict[str, List[str]] = {}
        self.class_lines: Dict[str, int] = {}
        for m in _CLASS.finditer(clean):
            head = m.group(2)
            names = [b for b in _BASE.findall(head) if not _DULL_BASE.match(b)]
            name = m.group(1).rsplit("::", 1)[-1]
            self.bases[name] = names[:6]
            self.class_lines[name] = clean.count("\n", 0, m.start(1)) + 1
        self._spelt = {c.lower(): c for c in self.bases}

    def spelt(self, cls: str) -> str:
        """A class name as written: the PHP engine keeps names in lower case."""
        return cls if cls in self.bases else self._spelt.get(cls.lower(), cls)

    def function_name(self, s) -> str:
        line = self.declared(s.line, s.end_line)
        m = re.search(r"\bfunction\s+&?\s*(\w+)", self.lines[line - 1]) if s.language == "php" and line <= len(self.lines) else None
        return m.group(1) if m and m.group(1).lower() == s.name.lower() else s.name

    def body(self, line: int, end: int) -> str:
        return "\n".join(self.lines[max(0, line - 1):end])

    def declared(self, line: int, end: int) -> int:
        """The line of the declaration itself: some parsers start a function at its attributes."""
        for i in range(line, min(line + 15, end) + 1):
            if re.search(r"\b(?:function|def|fun|func)\b|^\s*(?:public|private|protected|internal|static|async|final|abstract)\b",
                         self.lines[i - 1] if i <= len(self.lines) else ""):
                return i
        return line

    def markers(self, line: int) -> str:
        """Decorators, attributes and annotations directly above a declaration."""
        out, i = [], line - 2
        while i >= 0 and len(out) < 12:
            s = self.lines[i].strip()
            if s.startswith(("@", "#[", "[")) or (out and s.endswith((",", "(")) and not s.endswith("{")) or s in (")", ")]"):
                out.append(s)
            elif s:
                break
            elif not s and self.raw[i].strip() == "":
                break
            i -= 1
        return "\n".join(reversed(out))


# --- actions a framework starts ------------------------------------------------------------------
_STAPLER = re.compile(r"\b(?:org\.kohsuke\.stapler|hudson\.|jenkins\.model)")
_ATTRIBUTE = re.compile(r"#\[\s*(As[A-Z]\w+)|@(Query|Mutation|Subscription|ResolveField|FieldResolver|SchemaMapping|QueryMapping|"
                        r"MutationMapping|SubscribeMessage|MessagePattern|MessageMapping|KafkaListener|McpTool|ConnectedSocket)\b|"
                        r"@(?:\w+\.)?(tool|mutation|query|field|action|register|callback|command)\b")
_QUIET_ATTRIBUTE = re.compile(r"^(?:AsCommand|AsEventListener|AsDoctrineListener|AsMessageHandler|AsSchedule|AsCronJob|AsTwig\w*|AsEntityListener|AsAlias|"
                              r"AsDecorator|AsTaggedItem|AsPeriodicTask|AsCronTask)$")
_REMIX = re.compile(r"(?:^|/)(?:app/)?routes/")
_REMIX_CONST = re.compile(r"^export\s+const\s+(?:\{\s*([\w\s,:]+?)\s*\}|(action|loader))\s*(?::[^=\n]+)?=\s*(?:await\s+)?([\w.]+)\s*\(", re.M)
_WP_AJAX = re.compile(r"add_action\(\s*['\"](wp_ajax_(?:nopriv_)?[\w-]+|admin_post_(?:nopriv_)?[\w-]+)['\"]\s*,\s*"
                      r"(?:array\(|\[)?\s*(?:[^,'\"()\[\]]+,\s*)?['\"](?:[\w\\]+::)?(\w+)['\"]")
_WP_REST = re.compile(r"register_rest_route\s*\(")
_TRPC = re.compile(r"^\s*(\w+)\s*:\s*(\w*[pP]rocedure\w*)((?:(?!^\s*\w+\s*:\s*\w*[pP]rocedure).){0,4000}?)\.(mutation|query)\s*\(", re.M | re.S)
_USE_SERVER = re.compile(r"\A(?:\s|//[^\n]*\n|/\*.*?\*/)*['\"]use server['\"]", re.S)
_GRPC = re.compile(r"func\s+\(\w+\s+\*?\w+\)\s+[A-Z]\w*\((?:\w+\s+context\.Context\s*,\s*\w+\s+\*\w+\.\w+(?:Request|Req|Event|Data|Input)?\)\s*"
                   r"\(\*\w+\.\w+,\s*error\)|[^)]*\w+\.\w+_\w+Server\)\s*error)")
_REST_BASE = re.compile(r"(?:Resource|Controller|Endpoint|Servlet|Resolver|ViewSet|APIView|View|Handler|RestApi|Api|Action|Hub|Page|Servicer|ImplBase)$")


def _framework(s, src: _Source, cls: str, name: str) -> str:
    """The marker by which a framework calls this function, or ''."""
    if s.language in ("java", "kotlin") and re.match(r"do[A-Z]\w*$", name) and cls and \
            _STAPLER.search("\n".join(src.lines[:80])):
        return "Jenkins web method"
    line = src.declared(s.line, s.end_line)
    marks = "\n".join(src.lines[s.line - 1:line - 1]) if line > s.line else src.markers(s.line)
    m = _ATTRIBUTE.search(marks)
    if m:
        name = next(g for g in m.groups() if g)
        if not _QUIET_ATTRIBUTE.match(name):
            return ("#[" + name + "]") if m.group(1) else "@" + name
    if s.language in ("javascript", "typescript") and s.name in ("action", "loader") and _REMIX.search(s.file):
        return "Remix " + s.name
    if s.language in ("javascript", "typescript") and s.kind == "function" and _USE_SERVER.match("\n".join(src.raw[:20])) and \
            re.match(r"\s*export\b", src.lines[s.line - 1] if s.line <= len(src.lines) else ""):
        return "server action"
    if s.language == "go" and _GRPC.search(" ".join(src.lines[s.line - 1:s.line + 1])):
        return "gRPC method"
    if s.language == "python" and cls and (s.name.startswith("resolve_") or s.name == "mutate"):
        return "GraphQL resolver"
    if cls and s.kind == "method":
        for base in src.bases.get(cls, ()):
            if _REST_BASE.search(base):
                return base
    return ""


# --- checks ----------------------------------------------------------------------------------------
def direct_checks(body: str, file: str, first_line: int, own_name: str = "") -> List[Check]:
    """Checks written in this piece of code."""
    out: List[Check] = []
    seen = set()

    def add(name, level, pos):
        name = name.strip().lstrip(".")
        if name and name != own_name and (name, level) not in seen:
            seen.add((name, level))
            out.append(Check(name, level, "here", file, first_line + body.count("\n", 0, pos)))
    for m in _PERMISSION.finditer(body):
        line = body[body.rfind("\n", 0, m.start()) + 1:m.start()]
        args = _arguments(body, m.end())
        if re.search(r"\b(?:function|def|func|fun|void|bool|boolean|import|use|class)\s+(?:\w+\s+)?$|\bfrom\s.*import.*$", line):
            continue                                                  # its declaration or import, not a use of it
        said = args[0] if args and re.match(r"['\":]|[A-Z][\w.:\\]*$|\w+\.[A-Z]", args[0]) else ""
        on_record = any(not _NOT_A_RECORD.match(a) for a in args) or (len(args) > 1 and re.match(r"['\"]\w+['\"]$", args[1]) is not None and
                                                                      m.group(0).strip() == "IsGranted")
        add(m.group(0).strip() + (f"({said[:40]})" if said else ""), RECORD if on_record else PERMISSION, m.start())
    for m in _FIELD.finditer(body):
        add(m.group(1), PERMISSION, m.start())
    for m in _PERMISSION_KEY.finditer(body):
        add(re.split(r"\s*(?::|=>)", m.group(0))[0].strip("'\""), PERMISSION, m.start())
    pos = 0
    for line in body.split("\n"):
        caller = _CALLER.search(line) if _EQUALS.search(line) else None
        if caller:
            m = _OWNER_FIELD.search(line[:caller.start()] + " " * len(caller.group(0)) + line[caller.end():])
            if m:
                add("compares " + m.group(0), RECORD, pos + m.start())
        pos += len(line) + 1
    m = _SIGN_IN.search(body)
    if m:
        add(m.group(0).rstrip("( "), SIGN_IN, m.start())
    if not any(c.level >= PERMISSION for c in out):
        for m in _REFUSES.finditer(body):
            near = body[max(0, m.start() - 300):m.end() + 40]
            if re.search(r"user|account|role|token|session|member|owner", near, re.I):
                add("answers " + m.group(0), SIGN_IN, m.start())
                break
    return out


def _arguments(body: str, at: int) -> List[str]:
    """The arguments of a call, or what follows a call without brackets (Ruby): ``authorize! :update, @team``."""
    m = re.compile(r"\s*\(").match(body, at)
    if not m:
        rest = body[at:body.find("\n", at) if body.find("\n", at) >= 0 else len(body)].strip()
        return [x.strip() for x in re.split(r",\s*", rest)][:4] if rest and re.match(r"[:@\w'\"]", rest) else []
    depth, start, out = 0, m.end(), []
    for i in range(m.end() - 1, min(len(body), at + 600)):
        c = body[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                out.append(body[start:i])
                break
        elif c == "," and depth == 1:
            out.append(body[start:i])
            start = i + 1
    return [x.strip() for x in out if x.strip()]


class _Checks:
    """Checks per function, followed through the call graph."""

    def __init__(self, facts, sources: Dict[str, _Source]):
        self.facts, self.sources = facts, sources
        self.direct: Dict[str, List[Check]] = {}

    def here(self, s) -> List[Check]:
        got = self.direct.get(s.id)
        if got is None:
            src = self.sources.get(s.file)
            text = (src.markers(s.line) + "\n" + src.body(s.line, s.end_line)) if src else ""
            shift = text.count("\n") - (s.end_line - s.line) if src else 0
            got = direct_checks(text, s.file, max(1, s.line - shift), s.name) if src else []
            line = src.class_lines.get(src.spelt(_class_of(s))) if src else None
            if line:                                       # #[IsGranted("API")] on the class covers its methods
                marks = src.markers(line)
                got += [Check(c.name, c.level, "on the class", s.file, line) for c in direct_checks(marks, s.file, line)]
            self.direct[s.id] = got
        return got

    def reached(self, s) -> List[Check]:
        """Checks in the function and in what it calls."""
        out, seen, todo = list(self.here(s)), {s.id}, [(s, 0, "")]
        while todo:
            cur, depth, via = todo.pop(0)
            if depth >= MAX_DEPTH:
                continue
            for e in self.facts.callees(cur):
                if e.candidates > MAX_CANDIDATES or e.callee in seen:
                    continue
                t = self.facts.symbols.get(e.callee)
                if t is None:
                    continue
                seen.add(t.id)
                name = via or t.name
                out += [Check(c.name, c.level, "via " + name, c.file, c.line) for c in self.here(t)]
                todo.append((t, depth + 1, name))
        return _distinct(out)

    def from_callers(self, s) -> List[Check]:
        """What every caller in the project checks, for a method nothing else is known to start."""
        callers = [self.facts.symbols.get(e.caller) for e in self.facts.callers(s) if e.caller and e.caller != s.id]
        callers = list({c.id: c for c in callers if c is not None}.values())
        if not callers or len(callers) > 12:
            return []
        found = [self.here(c) for c in callers]
        level = min(max((c.level for c in f), default=NONE) for f in found)
        if level == NONE:
            return []
        c = next(c for c in found[0] if c.level >= level)
        return [Check(c.name, level, "in every caller", c.file, c.line)]


def _distinct(checks: Iterable[Check]) -> List[Check]:
    out: Dict[Tuple[str, int], Check] = {}
    for c in checks:
        out.setdefault((c.name, c.level), c)
    return sorted(out.values(), key=lambda c: -c.level)[:8]


def _routes(inventory) -> List[Route]:
    """Every route, with those the scan's own rules do not see; where both read one place, the fuller reading counts."""
    extra = {(r.file, r.line) for r in inventory.unjudged}
    return [r for r in inventory.routes if (r.file, r.line) not in extra] + inventory.unjudged


# reads the request into an object; what the object is called says nothing about a permission
_PARSER = re.compile(r"(?:\w+\.)*(?:From|Bind|Parse|Decode|Validate)_?(?:JSON|Query|Uri|Form|Body|Params?|Request|Header)\w*\s*[\[(<]", re.I)


def _guard_check(g: str, r: Route) -> Check:
    from .routes import ROLE_GUARD
    return Check(g[:80], PERMISSION if ROLE_GUARD.search(g) or _PERMISSION.search(g) else SIGN_IN, "guard", r.file, r.line)


_ID_NAME = re.compile(r"(?:^|_)(?:ids?|pks?|keys?|uuids?)$|(?:Ids?|ID|IDs|Uuid|Key)$")
_IN_PATH = re.compile(r"\{\w+[^}\n]*\}|<(?:\w+:)?\w+>|/:\w+")


# --- building ----------------------------------------------------------------------------------------
def _class_of(s) -> str:
    if s.kind not in ("method", "constructor"):
        return ""
    parts = re.split(r"[.\\]|::", s.qualname)
    return parts[-2] if len(parts) > 1 else ""


def _noun(path: str) -> str:
    """The kind of record an address is about: /api/v1/orders/{id}/items -> orders."""
    for part in path.split("/"):
        if part and not re.match(r"[:{<\[(*$^]|(?:api|rest|v\d[\w.]*|admin|app|web|internal|public)$", part, re.I) and re.match(r"[\w-]+$", part):
            return part.lower()
    return ""


def build(inventory, facts, texts: Dict[str, str]) -> ActionList:
    """``texts``: the source of every file the routes and facts mention, by relative path."""
    by_ext = {".py": "python", ".rb": "ruby", ".php": "php"}
    sources = {rel: _Source(t, by_ext.get(os.path.splitext(rel)[1].lower(), "c")) for rel, t in texts.items()}
    checks = _Checks(facts, sources)
    actions: Dict[str, Action] = {}
    member: Dict[Tuple[str, str], List[Action]] = {}
    symbols = [s for s in facts.symbols.values() if s.file in sources and not NON_PRODUCTION_PATH.search(s.file)]
    by_file: Dict[str, list] = {}
    for s in symbols:
        by_file.setdefault(s.file, []).append(s)
    taken = set()

    def join(a: Action, *keys):
        for k in keys:
            if k[1]:
                member.setdefault(k, []).append(a)

    def at(file: str, line: int, name: str = ""):
        """The innermost function around a line, the one with this name first."""
        fits = [s for s in by_file.get(file, ()) if s.line <= line <= s.end_line and s.kind != "module"]
        named = [s for s in fits if s.name.lower() == name.lower()]
        return min(named or fits, key=lambda s: s.end_line - s.line, default=None)

    for r in (_routes(inventory) if inventory else ()):
        if r.method in ("OPTIONS", "HEAD") or NON_PRODUCTION_PATH.search(r.file):
            continue
        file, line = r.body_file or r.file, r.body_line or r.line
        handler = re.split(r"[.#:@>]", r.handler)[-1] if r.handler else ""
        s = at(file, line, handler) or at(r.file, r.line, handler)
        if s is not None and handler and s.name.lower() != handler.lower() and s.end_line - s.line > 150:
            s = None                                                     # the function that registers all routes
        body = _without_comments(r.body or "", r.language)
        found = [_guard_check(g, r) for g in r.guards if not _PARSER.match(g)]
        found += checks.reached(s) if s is not None else direct_checks(body, file, line)
        if r.wrappers:
            for w in r.wrappers:
                for t in facts.find(w)[:2]:
                    found += [Check(c.name, c.level, "via " + w, c.file, c.line) for c in checks.reached(t)]
        a = Action(f"{r.method} {r.path} @{r.file}:{r.line}", f"{r.method} {r.path}", "route", r.framework, r.language, file, line,
                   line + (r.body or "").count("\n"), r.state_changing() or bool(_CHANGES.search(body) and r.method == "ANY"),
                   bool(id_params(r.path)), handler, r.app, r.public, _distinct(found))
        if a.id in actions:
            continue
        actions[a.id] = a
        if s is not None:
            taken.add(s.id)
        join(a, ("file", r.file), ("record", f"{r.app}:{_noun(r.path)}" if _noun(r.path) else ""),
             ("path", f"{r.app}:{_area(r.path)}" if _area(r.path) else ""))

    for s in symbols:
        src = sources[s.file]
        cls, name = src.spelt(_class_of(s)), src.function_name(s)
        if s.id in taken or s.kind in ("module", "constructor") or _CHECK_NAME.match(name):
            continue
        if _hidden(s, src):
            continue
        mark = _framework(s, src, cls, name)
        body = src.body(s.line, s.end_line)
        inner = body.split("\n", 1)[1] if "\n" in body else body
        changes = bool(_CHANGE_NAME.match(name) or MUTATES.search(inner))
        works = changes or bool(BODY_LOOKUP.search(inner))
        if not works or (not mark and (not cls or _PLAIN_NAME.match(name) or _CHECK_CLASS.search(cls))):
            continue
        if mark and _PLAIN_NAME.match(name) and not mark.startswith(("Jenkins", "@", "#[")):
            continue
        found = checks.reached(s)
        if not mark and not found:
            found = checks.from_callers(s)
        a = Action(s.id, f"{cls}.{name}" if cls else name, "framework" if mark else "method", mark or cls, s.language, s.file, s.line,
                   s.end_line, changes, any(_ID_NAME.search(p) for p in s.params) or bool(mark and _IN_PATH.search(src.markers(s.line) or
                   "\n".join(src.lines[s.line - 1:src.declared(s.line, s.end_line) - 1]))), name, "", "", _distinct(found))
        actions[a.id] = a
        join(a, ("class", f"{s.file}:{cls}" if cls else ""), ("marker", mark), ("file", s.file if mark and not cls else ""))

    for a in _declared(sources, checks, facts, by_file):
        if a.id not in actions:
            actions[a.id] = a
            join(a, ("file", a.file), ("marker", a.started_by))
    groups = _groups(member)
    used = {a.id for g in groups for a in g.actions}
    # a class in which nobody checks anything is ordinary code, not a list of actions
    keep = [a for a in actions.values() if a.kind != "method" or a.id in used]
    return ActionList(sorted(keep, key=lambda a: (a.file, a.line)), groups)


def _hidden(s, src: _Source) -> bool:
    """Not callable from outside its class or file."""
    line = src.declared(s.line, s.end_line)
    head = " ".join(src.lines[line - 1:line + 3]).split("(", 1)[0]
    if s.language in ("java", "csharp", "php", "kotlin", "javascript", "typescript") and _PRIVATE.search(head):
        return True
    if s.language == "go":
        return not s.name[:1].isupper()
    if s.language == "ruby":
        # everything below a bare "private" in the same class
        for i in range(s.line - 2, -1, -1):
            t = src.lines[i].strip()
            if t in ("private", "protected"):
                return True
            if re.match(r"(?:class|module)\s", t):
                break
        return False
    return s.name.startswith("_") or s.name.startswith("#")


def _declared(sources, checks: _Checks, facts, by_file) -> List[Action]:
    """Actions made by a call instead of a declaration: Remix route builders, WordPress hooks, tRPC procedures."""
    out: List[Action] = []

    def new(name, mark, lang, file, line, end, changes, by_id, found, public=""):
        out.append(Action(f"{name}@{file}:{line}", name, "framework", mark, lang, file, line, end, changes, by_id, name, "", public, _distinct(found)))
    for file, src in sources.items():
        if NON_PRODUCTION_PATH.search(file):
            continue
        low = file.lower()
        text = "\n".join(src.lines)
        if low.endswith((".ts", ".tsx", ".js", ".jsx")):
            if _REMIX.search(file):
                for m in _REMIX_CONST.finditer(text):
                    line = text.count("\n", 0, m.start()) + 1
                    end = text.find("\nexport", m.end())
                    body = text[m.start():end if end > 0 else len(text)]
                    found = direct_checks(body, file, line)
                    for t in facts.find(m.group(3))[:2]:
                        found += [Check(c.name, c.level, "via " + m.group(3), c.file, c.line) for c in checks.reached(t)]
                    for n in re.findall(r"\b(action|loader)\b", m.group(1) or m.group(2)):
                        new(n, "Remix " + n, "javascript", file, line, line + body.count("\n"), n == "action", "$" in file, found)
            if "rocedure" in text:
                for m in _TRPC.finditer(text):
                    line = text.count("\n", 0, m.start(1)) + 1
                    end = text.find("rocedure", m.end())
                    body = text[m.start():min(end if end > 0 else len(text), m.end() + 4000)]
                    found = direct_checks(body, file, line)
                    kind = m.group(2)
                    if re.search(r"protected|authed|private|user", kind, re.I):
                        found.append(Check(kind, SIGN_IN, "guard", file, line))
                    elif re.search(r"admin|owner|member|org|team|perm|role", kind, re.I):
                        found.append(Check(kind, PERMISSION, "guard", file, line))
                    new(m.group(1), "tRPC", "javascript", file, line, line + body.count("\n"), m.group(4) == "mutation",
                        bool(re.search(r"\b\w*[iI]d\s*:\s*z\.", body)), found, "publicProcedure" if kind == "publicProcedure" else "")
        elif low.endswith(".php"):
            for m in _WP_AJAX.finditer(text):
                hook, func = m.groups()
                t = next((s for s in by_file.get(file, ()) if s.name.lower() == func.lower()), None) or next(iter(facts.find(func)), None)
                if t is None or t.file not in sources:
                    continue
                body = sources[t.file].body(t.line, t.end_line)
                found = checks.reached(t) + ([] if "nopriv" in hook else [Check("wp_ajax_ needs a login", SIGN_IN, "guard", file, 0)])
                new(hook, "WordPress hook", "php", t.file, t.line, t.end_line, bool(_CHANGES.search(body)), bool(re.search(r"\bid\b|_id\b", body)), found)
            for m in _WP_REST.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                body = text[m.start():m.start() + 1500].split("register_rest_route", 2)
                body = "register_rest_route" + (body[1] if len(body) > 1 else "")
                strings = re.findall(r"['\"]([^'\"\n]+)['\"]", body)
                cb = re.search(r"['\"]callback['\"]\s*=>\s*(?:array\(|\[)?[^'\")\]]*['\"](\w+)['\"]", body)
                pc = re.search(r"['\"]permission_callback['\"]\s*=>\s*(?:array\(|\[)?[^'\")\]]*['\"]?(\w+)['\"]?", body)
                t = next(iter(facts.find(cb.group(1))), None) if cb else None
                found = checks.reached(t) if t is not None else []
                open_ = pc is not None and pc.group(1) == "__return_true"
                if pc is not None and not open_:
                    found.append(Check("permission_callback " + pc.group(1), PERMISSION, "guard", file, line))
                new("/".join(strings[:2]) or "rest route", "WordPress REST", "php", t.file if t else file, t.line if t else line,
                    t.end_line if t else line, bool(re.search(r"POST|PUT|PATCH|DELETE|CREATABLE|EDITABLE|DELETABLE|ALLMETHODS", body)),
                    "?P<" in body, found, "__return_true" if open_ else "")
    return out


# --- comparing -----------------------------------------------------------------------------------------
def _area(path: str) -> str:
    """The fixed first two parts of a route's path: ``/admin/policy`` of ``/admin/policy/oauth/signin``."""
    parts = [x for x in path.split("/") if x]
    fixed = [x for x in parts[:2] if not re.search(r"[{<:*\[(]", x)]
    return "/" + "/".join(fixed) if len(fixed) == 2 and len(parts) > 1 else ""


def _groups(member: Dict[Tuple[str, str], List[Action]]) -> List[Group]:
    out: List[Group] = []
    seen = set()
    for (by, name), acts in sorted(member.items()):
        parts = {name: acts}
        if len(acts) > MAX_GROUP:
            parts = {}
            for a in acts:
                parts.setdefault(f"{name} in {os.path.dirname(a.file) or '.'}", []).append(a)
        for title, some in parts.items():
            some = list({a.id: a for a in some}.values())
            ids = frozenset(a.id for a in some)
            if len(some) < 2 or ids in seen or not any(a.level >= PERMISSION for a in some):
                if by == "class" or len(some) < 2 or ids in seen or not any(a.level for a in some):
                    continue
            seen.add(ids)
            g = Group(title, by, sorted(some, key=lambda a: (a.file, a.line)))
            g.differences = _compare(g)
            out.append(g)
    out += _bare_files(member)
    return sorted(out, key=lambda g: (-g.score, g.name))


def _bare_files(member) -> List[Group]:
    """Route files without a single permission check, in an application whose other route files have them."""
    apps: Dict[str, List[Tuple[str, List[Action]]]] = {}
    for (by, name), acts in sorted(member.items()):
        routes = [a for a in acts if a.kind == "route"]
        if by == "file" and routes:
            apps.setdefault(routes[0].app + "\0" + routes[0].started_by, []).append((name, routes))
    out = []
    for key, files in apps.items():
        checked = [(n, r) for n, r in files if any(a.level >= PERMISSION for a in r)]
        share = len(checked) / len(files)
        if len(checked) < 3 or share < 0.5:
            continue
        near = [max(r, key=lambda a: (a.level, a.changes)) for _n, r in checked[:4]]
        for name, routes in files:
            open_ = [a for a in routes if not a.public and not PUBLIC_PATH.search(a.name.split(" ", 1)[-1])]
            if (name, routes) in checked or not open_:
                continue
            g = Group(f"{name}: no permission check, {len(checked)} of {len(files)} route files have one", "app", routes + near)
            g.differences = [Difference(a, near, len(files) - 1, share * (0.8 if a.level == NONE else 0.5) + 0.35 * a.changes + 0.15 * a.by_id)
                             for a in open_]
            out.append(g)
    return out


_COUNTERPART = {"new": "create", "edit": "update", "form": "submit", "loader": "action", "show": "update"}


def _own(a: Action, common: set) -> set:
    return {c.name for c in a.checks if c.level >= PERMISSION and c.name not in common}


def _compare(g: Group) -> List[Difference]:
    """An action differs when others that do the same kind of thing (write, or read) are better protected, or when each of them has a
    permission check of its own and this one only has the check that all share. Whether the *record* is checked is only compared between
    actions that work on a record the caller names."""
    out = []
    common = set.intersection(*({c.name for c in a.checks if c.level >= PERMISSION} for a in g.actions))

    def rank(x: Action, of: Action) -> float:
        level = x.level if of.by_id and x.by_id else min(x.level, PERMISSION)
        return level + (0.5 if common and _own(x, common) else 0.0)
    for a in g.actions:
        if a.public or (a.kind == "method" and not (a.changes or a.by_id)):
            continue
        mine = rank(a, a)
        peers = [b for b in g.actions if b is not a]
        alike = [b for b in peers if b.changes == a.changes] or peers
        better = [b for b in alike if rank(b, a) > mine]
        if not better and a.changes:                       # readers are checked, the one that writes is not
            better, alike = [b for b in peers if rank(b, a) > mine], peers
        if not better:
            continue
        gap = max(rank(b, a) for b in better) - mine
        share = len(better) / len(alike)
        if a.level == PERMISSION and share < 0.5 and gap >= 1:
            continue                                        # a role check is enough for many actions
        score = share * (1.0 if gap >= 2 else 0.6) + 0.35 * a.changes + 0.15 * a.by_id
        score += 0.1 if g.by in ("class", "file") else 0.0
        if a.kind == "method":
            score -= 0.3                                    # nothing shows that someone outside can start it
        if len(alike) == 1:
            score -= 0.25                                   # one neighbour is not a habit
        if a.kind == "route" and PUBLIC_PATH.search(a.name.split(" ", 1)[-1]):
            score -= 0.3                                    # login, health, webhook: usually open on purpose
        form = next((b for b in peers if rank(b, a) > mine and _COUNTERPART.get(_short(b)) == _short(a)), None)
        if form is not None:                                # the form is checked, saving it is not
            score += 0.4
            better = [form] + [b for b in better if b is not form]
        out.append(Difference(a, sorted(better, key=lambda b: (b is not form, -b.level, b.changes != a.changes))[:4], len(alike),
                              max(0.05, score)))
    return sorted(out, key=lambda d: -d.score)


def _short(a: Action) -> str:
    return a.handler.lower()


# --- a whole folder ------------------------------------------------------------------------------------
def collect(root: str, excludes: Iterable[str] = ()) -> Tuple[ActionList, List[dict]]:
    """Analyse a folder and list its actions: (list, errors of the analysis)."""
    from .engine import ScanOptions, read_text, scan
    r = scan(root, ScanOptions(excludes=list(excludes), record_facts=True, scan_secrets=False))
    return from_result(r, read_text), r.errors


def from_result(result, read_text=None) -> ActionList:
    if read_text is None:
        from .engine import read_text
    base = result.root if os.path.isdir(result.root) else os.path.dirname(result.root)
    files = {s.file for s in result.facts.symbols.values()}
    for r in (_routes(result.routes) if result.routes else ()):
        files |= {r.file, r.body_file or r.file}
    texts = {}
    for rel in files:
        t = read_text(os.path.join(base, rel))
        if t is not None:
            texts[rel] = t
    return build(result.routes, result.facts, texts)


# --- printing ------------------------------------------------------------------------------------------
def _checks_text(a: Action) -> str:
    if a.public:
        return f"open to everyone ({a.public})"
    if not a.checks:
        return "no check found"
    return ", ".join(c.name + ("" if c.where in ("here", "guard") else f" ({c.where})") for c in a.checks[:3])


def render(al: ActionList, markdown: bool = False, everything: bool = False, limit: int = 0) -> str:
    diffs = al.differences()
    out = []
    head = (f"{len(al.actions)} actions in {len(al.groups)} groups; {len(diffs)} have a weaker check than their neighbours. "
            "These are questions, not findings: a missing check can be intended.")
    out += (["# Actions and their permission checks", "", head, ""] if markdown else [head, ""])
    shown = diffs[:limit] if limit else diffs
    if markdown and shown:
        out += ["| Action | Its checks | Neighbours | Where |", "|---|---|---|---|"]
    for g, d in shown:
        a = d.action
        near = "; ".join(f"{n.name}: {_checks_text(n)}" for n in d.neighbours[:2])
        if markdown:
            cell = lambda t: t.replace("|", "\\|").replace("\n", " ")
            out.append(f"| `{cell(a.name)}` | {cell(_checks_text(a))} | {cell(near)} | {a.file}:{a.line} |")
        else:
            out += [f"{a.name}  [{'writes' if a.changes else 'reads'}]  {a.file}:{a.line}", f"    checks:     {_checks_text(a)}",
                    f"    neighbours: {near}", ""]
    if len(diffs) > len(shown):
        out += ["", f"{len(diffs) - len(shown)} more; --max 0 shows all."]
    if everything:
        for g in sorted(al.groups, key=lambda g: g.name):
            title = f"{g.by} {g.name}"
            out += ["", f"## {title}", "", "| Action | Kind | Checks | Where |", "|---|---|---|---|"] if markdown else ["", title]
            for a in g.actions:
                kind = "writes" if a.changes else "reads"
                out.append(f"| `{a.name}` | {kind} | {_checks_text(a)} | {a.file}:{a.line} |" if markdown else
                           f"  {a.name:<48} {kind:<7} {_checks_text(a):<50} {a.file}:{a.line}")
    return "\n".join(out).rstrip() + "\n"
