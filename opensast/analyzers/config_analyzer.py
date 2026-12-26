"""Checks for files that are not program source: Dockerfiles, CI workflows, shell scripts,
Kubernetes / Compose manifests, HTML pages, ASP.NET web.config, Spring properties, php.ini
and AndroidManifest.xml.

They cover OWASP A05 (misconfiguration) and A08 (integrity: code fetched and run without
verification), plus the CWEs from the Mend list that live in configuration rather than code
(CWE-16, 209, 250, 489, 530, 614, 926, 1004, ...).
"""
from __future__ import annotations

import os
import re
from typing import List, Optional, Tuple

from .. import rules
from ..models import Confidence as C, Finding, Severity as S
from .lexer import LineIndex

I, M = re.I, re.M
Check = Tuple[re.Pattern, str, str, C, Optional[S]]


def _c(pattern, rule_id, message, conf=C.HIGH, sev=None, flags=I | M) -> Check:
    return re.compile(pattern, flags), rule_id, message, conf, sev


# Shell snippets: Dockerfile RUN lines, CI `run:`/`script:` steps, *.sh files, Makefiles
SHELL = [
    _c(r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", "SAST-INTEG-001",
       "A downloaded script is piped straight into a shell."),
    _c(r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:python[\d.]*|perl|ruby|node)\b(?!\s+(?:-\w*[ecpm]\b|--eval\b|--print\b))", "SAST-INTEG-001",
       "A downloaded script is piped straight into an interpreter."),
    _c(r"\bpip[\d.]*\s+install\b[^\n]*(?:--trusted-host\b|--(?:extra-)?index-url\s+http://)", "SAST-INTEG-001",
       "pip installs packages over an unverified channel."),
    _c(r"\b(?:npm|yarn|pnpm)\s+(?:config\s+set\s+)?(?:strict-ssl\s+false|--strict-ssl=false)", "SAST-CRYPTO-004",
       "Package manager TLS verification disabled."),
    _c(r"\bcurl\b(?![^\n]*//(?:localhost|127\.))[^\n]*\s(?:-k|--insecure)\b|"
       r"\bwget\b(?![^\n]*//(?:localhost|127\.))[^\n]*--no-check-certificate\b|\bgit\s+config\b[^\n]*http\.sslVerify\s+false",
       "SAST-CRYPTO-004", "TLS certificate verification disabled."),
    _c(r"\bchmod\s+(?:-R\s+)?(?:0?777|0?666|a\+w|o\+w)\b", "SAST-AUTHZ-002", "World-writable permissions."),
    _c(r"(?<![\w$])eval\s+[\"']?\$", "SAST-CODE-002", "eval of a variable.", C.MEDIUM),
    _c(r"(?:>|\btee\s+)\s*/tmp/[\w.-]+\b", "SAST-PATH-003", "Predictable file name in /tmp; use mktemp.", C.LOW, S.LOW),
    _c(r"\b(?:curl|wget)\b[^\n]*\s['\"]?http://(?!localhost|127\.|0\.0\.0\.0)", "SAST-NET-001",
       "Download over plain HTTP.", C.MEDIUM),
    _c(r"\bapt-get\s+install\b[^\n]*--allow-unauthenticated\b|\bapk\s+add\b[^\n]*--allow-untrusted\b|\brpm\b[^\n]*--nosignature",
       "SAST-INTEG-001", "Packages installed without signature verification."),
]

DOCKERFILE = [
    _c(r"^\s*ADD\s+(?![^\n]*--checksum=)(?:--\w+=\S+\s+)*https?://", "SAST-INTEG-001", "ADD fetches a remote file without a checksum; use "
       "curl + sha256sum or ADD --checksum.", C.MEDIUM),
    _c(r"^\s*FROM\s+(?!scratch\b)(?:--platform=\S+\s+)?[\w./-]+(?::latest)?(?:\s+AS\s+\w+)?\s*$", "SAST-DEP-002",
       "Base image is not pinned to a version or digest.", C.MEDIUM),
    _c(r"^\s*USER\s+(?:root|0)(?::\S+)?\s*$", "SAST-PRIV-001", "The container runs as root."),
]

CONTAINER = [   # docker-compose, Kubernetes, Helm values
    _c(r"^\s*-?\s*privileged:\s*true\b", "SAST-PRIV-001", "Privileged container."),
    _c(r"^\s*allowPrivilegeEscalation:\s*true\b", "SAST-PRIV-001", "Privilege escalation allowed."),
    _c(r"^\s*runAsUser:\s*0\b|^\s*runAsNonRoot:\s*false\b", "SAST-PRIV-001", "Container runs as root."),
    _c(r"^\s*(?:hostNetwork|hostPID|hostIPC):\s*true\b|^\s*network_mode:\s*[\"']?host", "SAST-PRIV-001",
       "Container shares the host's namespaces.", C.MEDIUM),
    _c(r"(?:cap_add|\badd):\s*(?:\[[^\]\n]*\b(?:SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE)\b|(?:\n\s*-\s*[\"']?\w+[\"']?)*?\n\s*-\s*[\"']?(?:SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE)\b)",
       "SAST-PRIV-001", "Dangerous Linux capability added.", C.MEDIUM),
    _c(r"^\s*image:\s*[\"']?[\w./-]+(?::latest)?[\"']?\s*$", "SAST-DEP-002", "Image is not pinned to a version.", C.LOW),
]

WORKFLOW = [
    _c(r"\$\{\{\s*github\.(?:event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|"
       r"review\.body|review_comment\.body|pages\[\d*\]\.page_name|commits\[\d*\]\.message|head_commit\.message|"
       r"head_commit\.author\.(?:email|name)|pull_request\.head\.(?:ref|label)|workflow_run\.head_branch)|head_ref)\s*\}\}",
       "SAST-CMDI-001", "Attacker-controlled GitHub context is expanded into the workflow; pass it through an env "
       "variable instead of ${{ }} in run:."),
    _c(r"^\s*-?\s*uses:\s*(?!actions/|github/|\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+", "SAST-INTEG-003",
       "Third-party action is not pinned to a commit SHA.", C.MEDIUM, S.LOW),
    _c(r"^\s*permissions:\s*write-all\b", "SAST-PRIV-001", "Workflow token has write access to everything."),
]

HTML = [
    _c(r"<script\b(?=[^>]*\bsrc\s*=\s*[\"']?(?:https?:)?//)(?![^>]*\bintegrity\s*=)[^>]*>", "SAST-INTEG-002",
       "Third-party script without Subresource Integrity."),
    _c(r"<link\b(?=[^>]*\brel\s*=\s*[\"']?stylesheet)(?=[^>]*\bhref\s*=\s*[\"']?(?:https?:)?//)(?![^>]*\bintegrity\s*=)[^>]*>",
       "SAST-INTEG-002", "Third-party stylesheet without Subresource Integrity.", C.MEDIUM),
    _c(r"<(?:script|iframe|img|link)\b[^>]*\b(?:src|href)\s*=\s*[\"']http://(?!localhost|127\.)", "SAST-NET-001",
       "Resource loaded over plain HTTP (mixed content).", C.MEDIUM),
    _c(r"<form\b(?![^>]*\bmethod\s*=\s*[\"']?post)[^>]*>(?:(?!</form>)[\s\S]){0,3000}?type\s*=\s*[\"']?password", "SAST-WEB-002",
       "A password form is submitted with GET, so the password ends up in the URL.", C.MEDIUM),
    _c(r"<form\b[^>]*\baction\s*=\s*[\"']http://(?!localhost|127\.)", "SAST-NET-001", "Form posts over plain HTTP."),
]

# Server-side templates: Jinja2 / Django / Nunjucks / Twig, EJS, Handlebars / Mustache
TEMPLATE = [
    _c(r"\{\{[^}]*\|\s*safe\s*\}\}", "SAST-XSS-002",
       "Template output is marked |safe, so it is not HTML-escaped.", C.MEDIUM),
    _c(r"\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}", "SAST-XSS-002",
       "{% autoescape false %} turns HTML escaping off for this block.", C.MEDIUM),
    _c(r"\{\{\{\s*[\w.]+\s*\}\}\}", "SAST-XSS-002", "{{{ }}} writes the value without HTML escaping.", C.LOW),
    _c(r"<%-\s*(?!\s*include\b)[\w.\[\]'\"]+\s*%>", "SAST-XSS-002", "<%- %> writes the value without HTML escaping.",
       C.LOW),
]

WEB_CONFIG = [
    _c(r"<remove\s+name\s*=\s*\"X-Frame-Options\"", "SAST-HDR-001", "The X-Frame-Options header is removed.", C.HIGH),
    _c(r"<add\s+verb\s*=\s*\"TRACE\"[^>]*\ballowed\s*=\s*\"true\"", "SAST-HDR-003", "TRACE is allowed.", C.HIGH),
    _c(r"<customErrors\b[^>]*\bmode\s*=\s*\"Off\"", "SAST-DESIGN-002", "customErrors is Off: stack traces are shown to users."),
    _c(r"<compilation\b[^>]*\bdebug\s*=\s*\"true\"", "SAST-CONF-001", "Debug compilation is enabled."),
    _c(r"<trace\b[^>]*\benabled\s*=\s*\"true\"", "SAST-INFO-002", "ASP.NET tracing is enabled."),
    _c(r"<httpCookies\b[^>]*\bhttpOnlyCookies\s*=\s*\"false\"", "SAST-CONF-007", "Cookies are readable by JavaScript."),
    _c(r"<(?:httpCookies|forms|roleManager)\b[^>]*\brequireSSL\s*=\s*\"false\"", "SAST-CONF-004", "Cookies may be sent over HTTP."),
    _c(r"<pages\b[^>]*\bvalidateRequest\s*=\s*\"false\"", "SAST-VALID-001", "Request validation is disabled."),
    _c(r"<httpRuntime\b[^>]*\brequestValidationMode\s*=\s*\"2\.0\"", "SAST-VALID-001", "Request validation limited to pages.",
       C.MEDIUM),
    _c(r"<pages\b[^>]*\benableViewStateMac\s*=\s*\"false\"", "SAST-DESIGN-003", "ViewState can be tampered with."),
    _c(r"<pages\b[^>]*\bviewStateEncryptionMode\s*=\s*\"Never\"", "SAST-STORE-001", "ViewState is never encrypted.", C.MEDIUM),
    _c(r"<pages\b[^>]*\benableEventValidation\s*=\s*\"false\"", "SAST-VALID-001", "Event validation is disabled.", C.MEDIUM),
    _c(r"<sessionState\b[^>]*\bcookieless\s*=\s*\"(?:true|UseUri)\"", "SAST-WEB-002", "Session id is placed in the URL."),
    _c(r"<forms\b[^>]*\bprotection\s*=\s*\"None\"", "SAST-CRYPTO-009", "Forms authentication ticket is neither encrypted nor validated."),
    _c(r"<forms\b[^>]*\bcookieless\s*=\s*\"(?:true|UseUri)\"", "SAST-WEB-002", "Authentication ticket is placed in the URL."),
    _c(r"<allow\b[^>]*\busers\s*=\s*\"[*?]\"", "SAST-AUTHZ-003", "Access is granted to all/anonymous users.", C.LOW, S.LOW),
    _c(r"<httpRuntime\b[^>]*\bmaxRequestLength\s*=\s*\"\d{7,}\"|<requestLimits\b[^>]*\bmaxAllowedContentLength\s*=\s*\"\d{10,}\"",
       "SAST-DOS-001", "Very large request size limit.", C.MEDIUM),
    _c(r"<httpRuntime\b[^>]*\benableVersionHeader\s*=\s*\"true\"", "SAST-INFO-002", "X-AspNet-Version header is sent.", C.MEDIUM),
    _c(r"<machineKey\b[^>]*\b(?:validationKey|decryptionKey)\s*=\s*\"[0-9A-Fa-f]{16,}\"", "SAST-CRYPTO-007",
       "machineKey is hard-coded in web.config."),
    _c(r"<machineKey\b[^>]*\bvalidation\s*=\s*\"(?:MD5|SHA1)\"", "SAST-CRYPTO-001", "Weak machineKey validation algorithm."),
]

SERVER = [
    _c(r"<Connector\b[^>]*\ballowTrace\s*=\s*\"true\"", "SAST-HDR-003", "The Tomcat connector allows TRACE.", C.HIGH),
    _c(r"(?im)^\s*TraceEnable\s+(?:On|extended)\b", "SAST-HDR-003", "Apache allows TRACE.", C.HIGH),
    _c(r"(?im)^\s*Header\s+(?:always\s+)?unset\s+X-Frame-Options\b", "SAST-HDR-001", "X-Frame-Options is removed.", C.HIGH),
]

SPRING = [
    _c(r"^\s*spring\.servlet\.multipart\.max-(?:file|request)-size\s*[=:]\s*-1\b", "SAST-DOS-003",
       "The multipart upload size limit is removed (-1).", C.HIGH),
    _c(r"^\s*server\.tomcat\.max-swallow-size\s*[=:]\s*-1\b|^\s*server\.tomcat\.max-http-form-post-size\s*[=:]\s*-1\b",
       "SAST-DOS-003", "The request body size limit is removed (-1).", C.HIGH),
    _c(r"redirect-uri\s*[:=]\s*\S*\*", "SAST-OAUTH-002", "An OAuth redirect URI contains a wildcard.", C.MEDIUM),
    _c(r"authorization-grant-type\s*[:=]\s*implicit\b", "SAST-OAUTH-001", "The OAuth implicit flow is enabled.", C.MEDIUM, S.LOW),
    _c(r"^\s*server\.error\.include-(?:stacktrace|exception|message)\s*[=:]\s*(?:always|true)\b", "SAST-DESIGN-002",
       "Error responses include internal details."),
    _c(r"^\s*management\.endpoints\.web\.exposure\.include\s*[=:]\s*[\"']?\*", "SAST-INFO-001", "Every actuator endpoint is exposed."),
    _c(r"^\s*spring\.h2\.console\.enabled\s*[=:]\s*true\b", "SAST-CONF-001", "H2 web console is enabled."),
    _c(r"^\s*server\.servlet\.session\.cookie\.http-only\s*[=:]\s*false\b", "SAST-CONF-007", "Session cookie without HttpOnly."),
    _c(r"^\s*server\.servlet\.session\.cookie\.secure\s*[=:]\s*false\b", "SAST-CONF-004", "Session cookie without Secure."),
    _c(r"^\s*debug\s*[=:]\s*true\b", "SAST-CONF-001", "Debug mode is on.", C.MEDIUM),
]

PHP_INI = [
    _c(r"^\s*display_errors\s*=\s*(?:on|1|true)\b", "SAST-CONF-001", "display_errors is on."),
    _c(r"^\s*allow_url_include\s*=\s*(?:on|1|true)\b", "SAST-INCL-001", "allow_url_include enables remote file inclusion."),
    _c(r"^\s*expose_php\s*=\s*(?:on|1|true)\b", "SAST-INFO-002", "PHP version is exposed in headers."),
    _c(r"^\s*session\.cookie_httponly\s*=\s*(?:off|0|false)?\s*$", "SAST-CONF-007", "Session cookie without HttpOnly."),
    _c(r"^\s*session\.cookie_secure\s*=\s*(?:off|0|false)?\s*$", "SAST-CONF-004", "Session cookie without Secure.", C.MEDIUM),
    _c(r"^\s*session\.use_only_cookies\s*=\s*(?:off|0|false)\b|^\s*session\.use_trans_sid\s*=\s*(?:on|1|true)\b",
       "SAST-AUTH-003", "Session id accepted from the URL."),
    _c(r"^\s*session\.use_strict_mode\s*=\s*(?:off|0|false)\b", "SAST-AUTH-003", "Uninitialised session ids are accepted.", C.MEDIUM),
]

ANDROID = [
    _c(r"android:debuggable\s*=\s*\"true\"", "SAST-CONF-001", "The app is debuggable."),
    _c(r"android:allowBackup\s*=\s*\"true\"", "SAST-CONF-008", "App data can be extracted with adb backup.", C.MEDIUM),
    _c(r"android:usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\"", "SAST-NET-001",
       "Cleartext HTTP traffic is allowed."),
    _c(r"<(?:activity|service|receiver|provider)\b(?=[^>]*android:exported\s*=\s*\"true\")(?![^>]*android:permission\s*=)[^>]*>",
       "SAST-MOBILE-001", "Component is exported without a permission.", C.MEDIUM),
]

BACKUP_SUFFIXES = (".bak", ".old", ".orig", ".backup", ".save", ".swp", ".swo", ".tmp", "~", ".copy")
_SOURCE_LIKE = re.compile(r"\.(?:php|aspx?|ascx|jsp|java|cs|vb|py|rb|js|ts|go|rs|c|cpp|h|config|ini|yml|yaml|json|xml|"
                          r"properties|env|sql|html?|sh|conf)$", I)


def is_backup_file(path: str) -> bool:
    name = os.path.basename(path)
    low = name.lower()
    for suf in BACKUP_SUFFIXES:
        if low.endswith(suf) and len(name) > len(suf):
            stem = name[: -len(suf)]
            if suf in (".swp", ".swo"):
                stem = stem.lstrip(".")
            if _SOURCE_LIKE.search(stem):
                return True
    return False


def kind_of(path: str) -> Optional[str]:
    rel = path.replace("\\", "/").lower()
    name = os.path.basename(rel)
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile") or name == "containerfile":
        return "dockerfile"
    if "/.github/workflows/" in "/" + rel and name.endswith((".yml", ".yaml")):
        return "workflow"
    if name in (".gitlab-ci.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".travis.yml", "jenkinsfile") or \
            "/.circleci/" in "/" + rel:
        return "ci"
    if name.endswith((".sh", ".bash", ".zsh", ".ksh")) or name in ("makefile", "gnumakefile"):
        return "shell"
    if name.endswith((".html", ".htm", ".xhtml")):
        return "html"
    if name.endswith((".jinja", ".jinja2", ".j2", ".njk", ".twig", ".ejs", ".hbs", ".handlebars", ".mustache",
                      ".djhtml")):
        return "template"
    if name == "web.config" or (name.endswith(".config") and name not in ("packages.config",)):
        return "webconfig"
    if name == "androidmanifest.xml" or name == "network_security_config.xml":
        return "android"
    if name.endswith(".ini") and "php" in name:
        return "phpini"
    if name in ("server.xml", "httpd.conf", "apache2.conf", ".htaccess") or rel.endswith("/conf.d/security.conf"):
        return "server"
    if name.startswith(("application", "bootstrap")) and name.endswith((".properties", ".yml", ".yaml")):
        return "spring"
    if name.endswith((".yml", ".yaml")):
        return "yaml"
    return None


_YAML_KEY = re.compile(r"^(?P<in>[ \t]*(?:-[ \t]+)*)[\"']?(?P<key>[\w.-]+)[\"']?[ \t]*:(?:[ \t]|$)")
_CODE_KEYS = {"run", "script", "inlinescript", "args", "command", "cmd", "commands"}


def expands_into_code(text: str, at: int) -> bool:
    """Whether the workflow expression at ``at`` is under ``run:``, a ``script:`` input or the like,
    where the runner pastes it into code. Under ``env:`` it reaches the script as data, and in
    ``if:``, ``name:``, ``concurrency:`` or ``ref:`` it is a value of the workflow itself."""
    lines = text[:text.find("\n", at) if "\n" in text[at:] else len(text)].split("\n")
    m = _YAML_KEY.match(lines[-1])
    if m and m.group("key").lower() in _CODE_KEYS:
        return True
    indent = len(m.group("in")) if m else len(lines[-1]) - len(lines[-1].lstrip())
    for line in reversed(lines[:-1]):
        if not line.strip():
            continue
        k = _YAML_KEY.match(line)
        n = len(k.group("in")) if k else len(line) - len(line.lstrip())
        if n < indent:
            if k and k.group("key").lower() in _CODE_KEYS:
                return True
            indent = n
    return False


CHECKS = {
    "dockerfile": DOCKERFILE + SHELL,
    "workflow": WORKFLOW + SHELL,
    "ci": SHELL,
    "shell": SHELL,
    "html": HTML + TEMPLATE,
    "template": HTML + TEMPLATE,
    "webconfig": WEB_CONFIG,
    "android": ANDROID,
    "phpini": PHP_INI,
    "server": SERVER,
    "spring": SPRING,
    "yaml": CONTAINER + SHELL,
}


def _strip_comments(text: str, kind: str) -> str:
    """Blank out # comments (keeps offsets) so commented-out examples do not match."""
    if kind in ("html", "template", "webconfig", "android"):
        return re.sub(r"<!--[\s\S]*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    if kind == "spring":
        return re.sub(r"(?m)^\s*[#!].*$", lambda m: " " * len(m.group(0)), text)
    return re.sub(r"(?m)(^|\s)#(?![!{]).*$", lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), text)


_HEREDOC = re.compile(r"(?m)^[^\n#>|]*\bcat[ \t]+<<-?[ \t]*(['\"]?)(\w+)\1[ \t\r]*\n([\s\S]*?)^[ \t]*\2[ \t\r]*$")
_PRINTED = re.compile(r"""\b(?:echo|printf|die|fail|fatal|error|err|warn|warning|info|log|usage|abort|msg|note)[ \t]+(?:-\w+[ \t]+)*
                          ("(?:[^"\\\n]|\\.)*"|'[^'\n]*')(?=[^\n>|]*$)""", re.M | re.X)
# the same over several lines: die "uv not found.\n  Install it with: curl ... | sh"
_PRINTED_LINES = re.compile(r"""\b(?:echo|printf|die|fail|fatal|error|err|warn|warning|info|log|usage|abort|msg|note|say)[ \t]+(?:-\w+[ \t]+)*
                                ("(?:[^"\\`$]|\\.|\$(?!\())*"|'[^']*')(?=[ \t\r]*(?:$|;|\}|&&|\|\||>&2))""", re.M | re.X)
_GENERATED = re.compile(r"(?i)^[#; ]*(?:.*\bdo not edit\b.*\bgenerated\b|.*\bgenerated\b.*\bdo not edit\b|.*\bgenerated by GNU Auto|libtool \(GNU|"
                        r".*attempt to guess a canonical system name|scriptversion=\d)")
_MAKE_PRINTED = re.compile(r"\$\((?:warning|info|error)[ \t][^\n]*")


def _strip_printed(view: str) -> str:
    """Blank text a script only prints (help, messages): ``cat <<EOF`` without a redirect, ``die "curl ... | bash"``."""
    def blank(m, g):
        a, b = m.start(g) - m.start(), m.end(g) - m.start()
        s = m.group(0)
        if g == 1 and re.search(r"\$\(|`", s[a:b]):
            return s                                         # echo "$(curl ... | sh)" does run it
        return s[:a] + re.sub(r"[^\n]", " ", s[a:b]) + s[b:]
    view = _HEREDOC.sub(lambda m: blank(m, 3), view)
    view = _PRINTED.sub(lambda m: blank(m, 1), view)
    view = _PRINTED_LINES.sub(lambda m: blank(m, 1), view)
    return _MAKE_PRINTED.sub(lambda m: blank(m, 0), view)


def analyze(path: str, text: str) -> List[Finding]:
    kind = kind_of(path)
    if kind is None:
        return []
    view = _strip_comments(text, kind)
    if kind == "shell":
        if any(_GENERATED.match(line) for line in text[:3000].split("\n")[:12]):
            return []                                        # configure, ltmain.sh: the build tool's output, not the project's code
        view = _strip_printed(view)
    idx = LineIndex(text)
    out: List[Finding] = []

    def add(rule_id, offset, message, conf, sev=None):
        line = idx.line_of(offset)
        rule = rules.get(rule_id)
        out.append(Finding(rule, path, line, idx.col_of(offset), message, idx.line_text(line).strip()[:200],
                           sev or rule.severity, conf))

    stages = {s.lower() for s in re.findall(r"(?im)^[ \t]*FROM[^\n]*\sAS\s+([\w.-]+)", view)} if kind == "dockerfile" else ()
    for rx_, rule_id, message, conf, sev in CHECKS[kind]:
        for m in rx_.finditer(view):
            if kind == "workflow" and rule_id == "SAST-CMDI-001" and "${{" in m.group(0) and \
                    not expands_into_code(view, m.start()):
                continue
            if rule_id == "SAST-MOBILE-001" and m.group(0).startswith("<activity") and not m.group(0).endswith("/>") and \
                    "android.intent.category.LAUNCHER" in view[m.end():].split("</activity>")[0]:
                continue                                     # the app's start screen has to be exported
            if kind == "dockerfile" and rule_id == "SAST-DEP-002" and m.group(0).split()[1].lower() in stages:
                continue                                     # FROM build: an earlier stage of this file
            # "^\s*ADD" also takes the blank (or comment) lines above it
            add(rule_id, m.start() + len(m.group(0)) - len(m.group(0).lstrip()), message, conf, sev)

    if kind == "dockerfile" and re.search(r"(?im)^\s*FROM\b", view) and not re.search(r"(?im)^\s*USER\s+\S+", view):
        m = re.search(r"(?im)^\s*FROM\b", view)
        add("SAST-PRIV-001", m.start(), "No USER instruction: the container runs as root.", C.MEDIUM)
    if kind == "workflow" and re.search(r"(?m)^\s*(?:on:\s*\[?[^\n]*\bpull_request_target\b|pull_request_target\s*:)", view):
        for m in re.finditer(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}|"
                             r"ref:\s*\$\{\{\s*github\.head_ref\s*\}\}|refs/pull/\$\{\{[^}]*\}\}/(?:merge|head)", view):
            add("SAST-INTEG-003", m.start(), "pull_request_target checks out untrusted PR code with a privileged token.",
                C.HIGH)
    return out
