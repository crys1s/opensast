"""Taint specifications for Python: sources, sinks and sanitisers.

Names are matched against the *resolved* dotted name of a call, after import aliases are
expanded (``import subprocess as sp; sp.run`` resolves to ``subprocess.run``). A spec that
starts with ``method:`` matches any call to a method of that name, whatever the receiver,
which is how ``cursor.execute(...)`` is caught without knowing the type of ``cursor``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

# --- Sources -------------------------------------------------------------------------------

# Attributes of a web framework request object that carry attacker-controlled data.
REQUEST_ATTRS = {
    # Flask / Werkzeug
    "args", "form", "values", "json", "data", "cookies", "headers", "files", "get_json",
    "get_data", "query_string", "view_args", "stream",
    # Django / DRF
    "GET", "POST", "COOKIES", "META", "body", "FILES", "query_params", "path_params",
    # aiohttp / others
    "query", "match_info", "params", "text", "content",
}
REQUEST_OBJECT_NAMES = {"request", "req"}
# aiohttp request coroutines (`await request.post()`); only on the name `request`, because a
# requests.Session is often called `req` and req.post() is then an outbound call, not input.
AIOHTTP_REQUEST_CALLS = {"post", "read", "multipart"}
# http.server handlers: inside a do_GET/do_POST/... method these attributes of self are input.
HTTP_SERVER_HANDLER_ATTRS = ("self.path", "self.headers", "self.rfile", "self.requestline")

# Calls whose return value is untrusted input.
SOURCE_CALLS = {
    "input": "user input (input())",
    "raw_input": "user input (raw_input())",
    "sys.stdin.read": "stdin",
    "sys.stdin.readline": "stdin",
}
# Attribute reads that are untrusted input.
SOURCE_ATTRS = {
    "sys.argv": "command-line arguments (sys.argv)",
}

# Decorators that mark a function as an HTTP handler, so its parameters are untrusted.
ROUTE_DECORATOR_SUFFIXES = (
    "route", "get", "post", "put", "patch", "delete", "api_route", "websocket", "api_view",
)

# --- Sinks ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class SinkSpec:
    name: str                 # dotted name, or "method:<attr>"
    category: str             # key into rules.TAINT_RULE_FOR
    args: Tuple[int, ...] = (0,)
    kwargs: Tuple[str, ...] = ()
    condition: Optional[str] = None   # extra check implemented by the analyzer
    #   "subprocess"  : only the program name matters unless shell=True
    #   "yaml_unsafe" : only when no safe Loader is given
    #   "receiver"    : the object the method is called on is the tainted value
    label: str = ""

    def describe(self) -> str:
        return self.label or self.name.replace("method:", ".") + "()"


def _many(names: Sequence[str], category: str, **kw) -> list:
    return [SinkSpec(n, category, **kw) for n in names]


SINKS = [
    # SQL
    *_many(["method:execute", "method:executemany", "method:executescript", "method:mogrify"],
           "sql", kwargs=("sql", "query", "operation", "statement")),
    SinkSpec("method:raw", "sql", kwargs=("raw_query",), label="Model.objects.raw()"),
    SinkSpec("method:extra", "sql", args=(), kwargs=("where", "select"), label="QuerySet.extra()"),
    SinkSpec("sqlalchemy.text", "sql"),
    SinkSpec("pandas.read_sql", "sql", kwargs=("sql",)),
    SinkSpec("pandas.read_sql_query", "sql", kwargs=("sql",)),
    # OS command
    *_many(["os.system", "os.popen", "os.popen2", "os.popen3", "commands.getoutput",
            "commands.getstatusoutput", "subprocess.getoutput", "subprocess.getstatusoutput"],
           "cmd", kwargs=("command", "cmd")),
    *_many(["subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_call",
            "subprocess.check_output", "asyncio.create_subprocess_shell"],
           "cmd", kwargs=("args",), condition="subprocess"),
    *_many(["os.execl", "os.execlp", "os.execv", "os.execvp", "os.spawnl", "os.spawnlp",
            "os.spawnv", "os.spawnvp"], "cmd", args=(0, 1)),
    # Code evaluation
    *_many(["eval", "exec", "compile", "builtins.eval", "builtins.exec"], "code",
           kwargs=("source",)),
    SinkSpec("importlib.import_module", "code", kwargs=("name",)),
    SinkSpec("__import__", "code"),
    # Template injection
    SinkSpec("flask.render_template_string", "ssti", kwargs=("source",)),
    SinkSpec("jinja2.Template", "ssti", kwargs=("source",)),
    SinkSpec("mako.template.Template", "ssti", kwargs=("text",)),
    # Path traversal
    *_many(["open", "io.open", "codecs.open", "os.open", "os.remove", "os.unlink", "os.rmdir",
            "os.removedirs", "os.makedirs", "os.mkdir", "os.listdir", "os.chmod", "os.chown",
            "shutil.rmtree", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move",
            "flask.send_file", "aiofiles.open",
            "django.http.FileResponse"],
           "path", kwargs=("file", "path", "filename", "path_or_file", "src", "dst")),
    SinkSpec("os.rename", "path", args=(0, 1)),
    # pathlib: Path(user) is harmless until the path is used, so the receiver is the sink.
    *_many(["method:read_text", "method:read_bytes", "method:write_text", "method:write_bytes",
            "method:unlink", "method:rmdir", "method:touch"], "path", args=(),
           condition="receiver"),
    # Deserialisation
    *_many(["pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "_pickle.loads",
            "dill.loads", "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode",
            "shelve.open", "yaml.unsafe_load", "yaml.full_load", "pandas.read_pickle",
            "torch.load", "joblib.load"],
           "deser", kwargs=("data", "file", "s")),
    SinkSpec("yaml.load", "deser", kwargs=("stream",), condition="yaml_unsafe"),
    SinkSpec("yaml.load_all", "deser", kwargs=("stream",), condition="yaml_unsafe"),
    # SSRF
    *_many([f"{lib}.{verb}" for lib in ("requests", "httpx", "requests.Session")
            for verb in ("get", "post", "put", "patch", "delete", "head", "options")],
           "ssrf", kwargs=("url",)),
    SinkSpec("requests.request", "ssrf", args=(1,), kwargs=("url",)),
    SinkSpec("httpx.request", "ssrf", args=(1,), kwargs=("url",)),
    *_many(["urllib.request.urlopen", "urllib.urlopen", "urllib2.urlopen",
            "urllib.request.Request", "urllib.request.urlretrieve"], "ssrf", kwargs=("url",)),
    # Open redirect
    *_many(["flask.redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect",
            "starlette.responses.RedirectResponse", "fastapi.responses.RedirectResponse"],
           "redirect", kwargs=("location", "to", "url")),
    # XSS (raw HTML responses)
    *_many(["flask.make_response", "flask.Response", "django.http.HttpResponse",
            "markupsafe.Markup", "flask.Markup", "django.utils.safestring.mark_safe",
            "starlette.responses.HTMLResponse", "fastapi.responses.HTMLResponse"],
           "xss", kwargs=("response", "content")),
    # LDAP / XPath
    *_many(["method:search_s", "method:search_st", "method:search_ext_s"], "ldap",
           args=(2,), kwargs=("filterstr",)),
    SinkSpec("method:xpath", "xpath", kwargs=("_path",)),
    # ReDoS (CWE-1333): a user-controlled pattern
    *_many(["re.compile", "re.match", "re.search", "re.fullmatch", "re.findall", "re.finditer", "re.sub",
            "re.subn", "re.split", "regex.compile", "regex.match", "regex.search"], "regex", kwargs=("pattern",)),
    # HTTP response splitting (CWE-113)
    SinkSpec("method:set_cookie", "header", args=(0, 1), kwargs=("key", "value")),
    *_many(["method:add_header", "method:set_header"], "header", args=(0, 1), kwargs=("name", "value", "_key", "_value")),
    # Network destination (CWE-941) and mail relay (CWE-20)
    *_many(["socket.create_connection", "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "ftplib.FTP_TLS",
            "telnetlib.Telnet", "poplib.POP3", "imaplib.IMAP4", "imaplib.IMAP4_SSL"], "dest", kwargs=("host", "address")),
    SinkSpec("method:connect", "dest", args=(0,), kwargs=("address", "hostname"), condition="socket"),
    SinkSpec("method:sendmail", "mail", args=(0, 1), kwargs=("from_addr", "to_addrs")),
    SinkSpec("method:send_message", "mail", args=(), kwargs=("from_addr", "to_addrs")),
    # Memcache key injection (CWE-20)
    *_many([f"method:{m}" for m in ("set", "get", "add", "replace", "delete", "incr", "decr", "append",
                                    "prepend", "get_multi", "set_multi", "cas", "touch")],
           "memcache", args=(0,), kwargs=("key",), condition="memcache"),
    # NoSQL injection (CWE-943)
    *_many([f"method:{m}" for m in ("find", "find_one", "find_one_and_update", "find_one_and_delete",
                                    "update_one", "update_many", "delete_one", "delete_many", "count_documents",
                                    "aggregate", "distinct")],
           "nosql", args=(0,), kwargs=("filter",), condition="mongo"),
    # User-controlled format string (CWE-134): "{0.__class__}".format(obj) leaks attributes
    *_many(["method:format", "method:format_map"], "fmt", args=(), condition="receiver"),
    # Resource exhaustion (CWE-400/789): only numbers matter here
    *_many(["time.sleep", "asyncio.sleep", "range"], "dos", condition="numeric"),
    *_many(["bytearray", "bytes", "numpy.zeros", "numpy.empty", "numpy.ones"], "alloc", kwargs=("shape",),
           condition="numeric"),
    *_many(["method:ljust", "method:rjust", "method:center", "method:zfill"], "alloc", args=(0,), condition="numeric"),
    # Native library loading (CWE-114)
    *_many(["ctypes.CDLL", "ctypes.WinDLL", "ctypes.PyDLL", "ctypes.OleDLL", "ctypes.cdll.LoadLibrary",
            "ctypes.windll.LoadLibrary", "ctypes.util.find_library"], "lib", kwargs=("name",)),
    # Log injection (CWE-117): only calls on logger-like objects, see condition "logger"
    *_many([f"method:{m}" for m in ("debug", "info", "warning", "warn", "error", "exception", "critical")],
           "log", args=(0, 1, 2, 3), condition="logger"),
]

# --- Sanitisers ------------------------------------------------------------------------------

# Calls that make a value safe for every sink (they convert it to a non-string type).
SANITIZE_ALL = {
    "int", "float", "bool", "len", "abs", "round", "hash", "ord", "uuid.UUID", "isinstance",
    "datetime.date.fromisoformat", "ipaddress.ip_address", "decimal.Decimal",
}
# Of those, the ones that return an attacker-chosen *number*: still dangerous as a size or count.
NUMERIC_RESULT = {"int", "float", "abs", "round", "decimal.Decimal"}

# Calls that make a value safe for specific sink categories.
SANITIZERS = {
    "shlex.quote": {"cmd"},
    "pipes.quote": {"cmd"},
    "html.escape": {"xss"},
    "cgi.escape": {"xss"},
    "markupsafe.escape": {"xss"},
    "flask.escape": {"xss"},
    "django.utils.html.escape": {"xss"},
    "bleach.clean": {"xss"},
    "flask.jsonify": {"xss"},
    "flask.render_template": {"xss", "ssti"},
    "django.shortcuts.render": {"xss", "ssti"},
    "os.path.basename": {"path"},
    "werkzeug.utils.secure_filename": {"path"},
    "werkzeug.secure_filename": {"path"},
    "ldap3.utils.conv.escape_filter_chars": {"ldap"},
    "ldap.filter.escape_filter_chars": {"ldap"},
}

# Calls that pass taint through unchanged and are known string/path operations; any other
# unknown call still propagates taint but lowers confidence in the eventual finding.
KNOWN_PROPAGATORS = {
    "str", "repr", "format", "bytes", "os.path.join", "os.path.abspath", "os.path.normpath",
    "os.path.realpath", "os.path.expanduser", "urllib.parse.unquote", "urllib.parse.quote",
    "urllib.parse.urljoin", "base64.b64decode", "base64.b64encode", "json.loads", "json.dumps",
    "pathlib.Path",
}
KNOWN_PROPAGATOR_METHODS = {
    "format", "join", "replace", "strip", "lstrip", "rstrip", "lower", "upper", "title",
    "split", "rsplit", "encode", "decode", "get", "getlist", "pop", "copy", "values", "items",
    "keys", "read", "readline", "readlines", "format_map", "removeprefix", "removesuffix",
    "joinpath", "resolve", "__getitem__",
}
