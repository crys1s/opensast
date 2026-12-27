"""PHP taint engine (the only PHP engine): tree-sitter parse, IL, the v2 solver.

The typed engine (``java_taint``) with PHP's meaning:

* **Inputs.** Superglobals (``$_GET``, ``$_POST``, ``$_COOKIE``, the request keys of
  ``$_SERVER`` ...) are untrusted in every function; ``$_SESSION`` and ``$_ENV``, command
  output and file contents only with ``--local-sources``.
* **Functions** are resolved by name through the namespace and ``use`` imports, and
  summarised like methods; library functions are modelled in the packs
  (``functions = [...]``), library classes by type (``mysqli``, ``PDO``, ``DOMXPath``).
  Types come from ``new``, type hints, ``mysqli_connect()`` and the like.
* **Each file's top-level code** is analysed as a function of its own.
* **Checks PHP code uses**: ``in_array($x, [...])`` and ``in_array($x, $allowed)`` allow-lists,
  ``preg_match()`` with a pattern that only lets letters and digits through, ``is_numeric()``
  and the ``ctype_*`` functions, ``filter_var()`` with a validating filter.
* **Values PHP code builds**: ``sprintf``/``printf`` with ``%d`` (a number) or ``%s``
  (the text), ``filter_var()`` with a sanitising filter, ``preg_replace()`` that removes every
  character outside a letters-and-digits class, ``(int)`` casts, ``.`` concatenation of constants.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Set

from .. import rules
from ..ir import il
from ..ir import lower_php
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit
from ..models import Confidence, Finding, Severity, TraceStep
from ..packs import php_model
from .java_taint import JavaFunctionAnalysis, JavaProject
from .checks import SUPER
from .python_analyzer import Taint, merge
from .python_taint_v2 import _NO, _sig, join_consts, join_into, key_name

FUNCTIONS = php_model.FUNCTIONS
OUT_PARAMS = {"exec": (1, "local"), "preg_match": (2, 1), "preg_match_all": (2, 1), "parse_str": (1, 0),
              "mb_parse_str": (1, 0), "mb_ereg": (2, 1), "ereg": (2, 1)}
ARITHMETIC = {"+", "-", "*", "/", "%", "**", "<<", ">>", "&", "|", "^"}
ALL_SAFE = set(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}
# checks that pass only for a number, a boolean, null or one character class
TYPE_CHECKS = {"is_numeric", "ctype_digit", "ctype_alpha", "ctype_alnum", "is_int", "is_float",
               "ctype_xdigit", "is_real", "is_double", "is_integer", "is_long", "is_bool",
               "ctype_cntrl", "ctype_space", "ctype_lower", "ctype_upper", "is_null"}
# include/require: the included file's top-level code runs in the includer's scope
INCLUDES = {"include", "include_once", "require", "require_once"}
MAX_INCLUDE_DEPTH = 8            # include chains deeper than this are not followed
MAX_INCLUDE_VALUES = 16          # an include path that can take more values than this is not followed
MAX_INCLUDE_RUNS = 20000         # per project: a guard against include fan-out on very large trees
SESSION = "_SESSION"

# stored data: SQL calls whose query text is parsed, and the calls that fetch a result's rows
SQL_FUNCS = {"mysqli_query", "mysqli_real_query", "mysqli_multi_query", "mysql_query", "pg_query", "pg_send_query",
             "sqlite_query", "mssql_query", "sqlsrv_query", "odbc_exec"}
SQL_METHODS = {"query", "exec", "prepare", "real_query", "multi_query"}
FETCH_FUNCS = {"mysqli_fetch_row", "mysqli_fetch_assoc", "mysqli_fetch_array", "mysqli_fetch_object",
               "mysqli_fetch_all", "mysql_fetch_row", "mysql_fetch_assoc", "mysql_fetch_array", "mysql_fetch_object",
               "pg_fetch_row", "pg_fetch_assoc", "pg_fetch_array", "pg_fetch_object", "pg_fetch_all",
               "sqlite_fetch_array", "mysql_result", "mysqli_result"}
FETCH_METHODS = {"fetch", "fetchall", "fetch_assoc", "fetch_row", "fetch_array", "fetch_object", "fetch_all",
                 "fetchobject", "fetchcolumn"}
MARK = re.compile("\x00(\\d+)\x00")
_NAME = r"[`\"\[]?(\w+)[`\"\]]?"
INSERT = re.compile(r"\s*(?:insert|replace)\s+(?:ignore\s+)?into\s+" + _NAME + r"\s*\(([^)]*)\)\s*values\s*\((.*)\)",
                    re.I | re.S)
UPDATE = re.compile(r"\s*update\s+" + _NAME + r"\s+set\s+(.*?)(?:\s+where\s+.*)?;?\s*$", re.I | re.S)
SELECT = re.compile(r"\s*select\s+(.*?)\s+from\s+" + _NAME, re.I | re.S)
# only HTML output is checked for stored data for now: a stored value is safe for every other sink
STORED_ONLY_FOR = "xss"

# uploads: a comparison of request data with these is an extension allow-list (jpg, ".png", ...)
FILE_EXTS = {"jpg", "jpeg", "jpe", "png", "gif", "bmp", "webp", "tif", "tiff", "ico", "svg", "heic", "avif", "pdf",
             "txt", "csv", "rtf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "zip", "gz", "tgz",
             "tar", "rar", "7z", "mp3", "mp4", "m4a", "wav", "ogg", "avi", "mov", "mkv", "webm", "json", "xml"}


def is_ext(v) -> bool:
    return isinstance(v, str) and v.lower().lstrip(".") in FILE_EXTS


# CSRF: calls that check an anti-CSRF token, and keys that hold one
CSRF_CHECK = re.compile(r"(?:check|verify|valid\w*|match)_?\w*(?:token|csrf|nonce)|(?:csrf|nonce)\w*(?:check|verify|valid)|"
                        r"check_admin_referer|check_ajax_referer", re.I)
TOKEN_KEY = re.compile(r"token|csrf|nonce|xsrf", re.I)
REFERER_KEYS = {"HTTP_REFERER", "HTTP_ORIGIN"}
DELETE = re.compile(r"\s*delete\s+from\s+", re.I)
# predictable values: what they are built from
PREDICTABLE_CALLS = {"time", "microtime", "hrtime", "date", "gmdate", "mktime", "strtotime", "getmypid", "uniqid",
                     "ip2long", "crc32"}
RANDOM_CALLS = {"random_bytes", "random_int", "openssl_random_pseudo_bytes", "mcrypt_create_iv", "session_create_id",
                "rand", "mt_rand", "lcg_value", "uuid_create"}          # weak PRNGs stay with SAST-CRYPTO-003
PASS_THROUGH = {"md5", "sha1", "hash", "crc32", "base64_encode", "bin2hex", "dechex", "strval", "intval", "sprintf",
                "str_pad", "strtoupper", "strtolower", "substr", "hash_hmac", "password_hash", "number_format"}
SESSION_COOKIE = re.compile(r"sess|token|auth|sid\b|id$|remember|login", re.I)
# brute force: a login query, and what counts as failed-attempt state
LOGIN_QUERY = re.compile(r"\bselect\b.+\bfrom\s+[`\"\[]?\w*(?:user|account|member|admin|login)\w*[`\"\]]?.*\bwhere\b.*"
                         r"\b(?:pass|password|passwd|pwd)\w*\s*=", re.I | re.S)
LOCKOUT_TEXT = re.compile(r"fail|attempt|lock|throttle", re.I)
RATE_CALL = re.compile(r"rate_?limit|throttle|captcha|lockout|login_attempt|too_many|brute", re.I)


def split_top(text: str) -> List[str]:
    """Split on commas outside quotes and parentheses."""
    out, cur, depth, quote = [], "", 0, None
    for ch in text:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def column_name(expr: str) -> str:
    expr = re.split(r"\s+as\s+", expr.strip(), flags=re.I)[0].strip().strip("`\"[]")
    return expr.rsplit(".", 1)[-1].strip("`\"[]").lower()


def sql_writes(text: str) -> Optional[tuple]:
    """(table, {column: [piece numbers]}) for an INSERT or UPDATE, or None."""
    m = INSERT.match(text)
    if m:
        cols = [column_name(c) for c in split_top(m.group(2))]
        vals = split_top(m.group(3))
        if len(cols) != len(vals):
            return None
        return m.group(1).lower(), {c: [int(x) for x in MARK.findall(v)] for c, v in zip(cols, vals)}
    m = UPDATE.match(text)
    if m:
        out = {}
        for a in split_top(m.group(2)):
            if "=" in a:
                c, v = a.split("=", 1)
                out[column_name(c)] = [int(x) for x in MARK.findall(v)]
        return m.group(1).lower(), out
    return None


def sql_reads(text: str) -> Optional[tuple]:
    """(table, [columns]) of a SELECT whose column list is constant, or None."""
    m = SELECT.match(text)
    if not m or MARK.search(m.group(1)):
        return None
    cols = [column_name(c) for c in split_top(m.group(1))]
    return m.group(2).lower(), (["*"] if "*" in cols else cols)


def norm_path(p: str) -> str:
    return os.path.normcase(os.path.normpath(p))


SAFE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
PROBE_CHARS = "'\"<>;&|`$()*\\/.-: =,%#\n\t{}[]!?@+~^"
# filter_var(): validating filters (a guard or a value) and sanitising ones
FILTERS = {
    "filter_validate_int": ALL_SAFE, "filter_validate_float": ALL_SAFE, "filter_validate_boolean": ALL_SAFE,
    "filter_validate_bool": ALL_SAFE, "filter_validate_ip": ALL_SAFE - {"redirect"},
    "filter_sanitize_number_int": ALL_SAFE, "filter_sanitize_number_float": ALL_SAFE,
    # a valid address ends in "@domain", so as part of a path it can name no existing file outside the folder; an address
    # that was only sanitised can be "../../x"
    "filter_validate_email": {"xss", "header", "path"}, "filter_sanitize_email": {"xss", "header"},
    "filter_validate_url": {"header"}, "filter_sanitize_url": {"header"},
    "filter_sanitize_special_chars": {"xss", "header", "q:'", 'q:"'},
    "filter_sanitize_full_special_chars": {"xss", "header", "q:'", 'q:"'},
    "filter_sanitize_string": {"xss", "header"}, "filter_sanitize_stripped": {"xss", "header"},
    "filter_sanitize_encoded": {"xss", "header", "sql", "cmd", "ldap", "xpath"},
    "filter_sanitize_magic_quotes": {"q:'", 'q:"'}, "filter_sanitize_add_slashes": {"q:'", 'q:"'},
}
# where an HTML escaper does not help: the start of a URL attribute (javascript:...), or inside
# <script> outside a string literal (alert(1) needs no special character)
URL_ATTR = re.compile(r"""(?is)\b(?:href|action|formaction|xlink:href)\s*=\s*["']?\s*$""")
SCRIPT_OPEN = re.compile(r"(?is)<script\b[^>]*>(?:(?!</script>).)*$")
SPRINTF = re.compile(r"%(?:(\d+)\$)?[-+ 0]*(?:'.)?-?\d*(?:\.\d+)?([bcdeEfFgGosuxX%])")


def php_str(v) -> str:
    if v is True:
        return "1"
    if v is False or v is None:
        return ""
    if isinstance(v, float):
        return repr(v).rstrip("0").rstrip(".") if v != int(v) else str(int(v))
    return str(v)


def allowed_chars(pattern: str) -> Optional[set]:
    """Characters a string matching ``pattern`` (a PHP ``/.../flags`` regex) can contain,
    probed with Python's ``re``; None when the pattern is not a usable check."""
    m = re.fullmatch(r"(.)(.*)\1([a-zA-Z]*)", pattern, re.S)
    if not m or m.group(1).isalnum():
        return None
    body, flags = m.group(2), m.group(3)
    try:
        rx = re.compile(body, re.I if "i" in flags else 0)
    except re.error:
        return None
    if not (body.startswith("^") or body.startswith("\\A")) or not (body.endswith("$") or body.endswith("\\z")):
        return None                                         # a search, not a whole-value check
    seeds = ["a", "1", "abc", "123", "a1"]
    if not any(rx.fullmatch(s) for s in seeds):
        return None
    allowed = {c for c in "abcxyzABCXYZ0123456789_" if rx.fullmatch(c) or rx.fullmatch("a" + c) or rx.fullmatch(c * 2)}
    for c in PROBE_CHARS:
        for s in seeds:
            if rx.fullmatch(s + c) or rx.fullmatch(c + s) or rx.fullmatch(s + c + s):
                allowed.add(c)
                break
    return allowed


class PHPProject(JavaProject):
    LANG = "php"
    SPEC_EXT = ".php"
    PRIMITIVES = {"mixed", "int", "float", "string", "bool", "array", "object", "null", "void", "callable", "iterable",
                  "self", "static", "false", "true", "never"}
    LIST_TYPES: set = set()
    MAP_TYPES: set = set()
    NUMERIC_TYPES = {"int", "float", "bool"}
    NORMALISING = ("realpath",)
    RECORD_LOOKUP = re.compile(r"(?i)^(?:find|findorfail|findornew|findmany|findone|findoneby\w*|findby\w*|"
                               r"first|firstorfail|firstwhere|sole)$")
    STRING_TYPE = "string"
    OBJECT_TYPE = "mixed"
    PROPERTIES_TYPE = "<none>"
    EQUALS: tuple = ()
    CONTAINS: tuple = ()
    STRING_RESULTS: tuple = ()

    parse = staticmethod(lower_php.parse_unit)
    has_body = staticmethod(lower_php.has_body)

    def __init__(self, model: Optional[php_model.PHPModel] = None, local_sources: bool = False):
        self.functions: Dict[str, List[JavaMethod]] = {}
        self.mains: Dict[str, JavaMethod] = {}           # normalised path -> the file's top-level code
        self._defines: Optional[Dict[str, object]] = None
        self.include_runs = 0
        # $_SESSION['key'] = <request data>: key -> (where it was set, what it is sanitised for)
        self.session_writes: Dict[object, tuple] = {}
        self.session_ready = False                       # reads of those keys are sources from now on
        # INSERT/UPDATE of request data: (table, column) -> [(file, line, sanitised-for)]
        self.table_writes: Dict[tuple, List[tuple]] = {}
        self.csrf_safe_sites: Set[int] = set()           # SQL writes an including page's token check covers
        super().__init__(model or php_model.default(), local_sources)

    def compute_summaries(self):
        """Then run every method's analysis (kept for analyze(), so this costs nothing extra)
        to learn which session keys some page sets from request data; when there are such
        keys, every method is analysed once more with reads of them as sources."""
        super().compute_summaries()
        if self.local_sources:
            return                                       # $_SESSION is a source everywhere then
        for m in self.methods():
            if id(m) not in self.main_runs:
                try:
                    self.main_runs[id(m)] = self.analysis(m, self.entry_env(m), False).run()
                except Exception:                        # RecursionError and crashes: analyze() reports them
                    continue
        if (self.session_writes or self.table_writes) and not self.session_ready:
            self.session_ready = True                    # session keys and stored columns are known now
            self.main_runs.clear()
            super().compute_summaries()                  # a function may return stored data

    def add_file(self, path: str, source: str):
        super().add_file(path, source)
        unit = self.units[-1] if self.units and self.units[-1].path == path else None
        for c in (unit.classes if unit is not None else []):
            if c.kind == "functions":
                for m in c.methods:
                    self.functions.setdefault(m.name, []).append(m)
            elif c.kind == "file" and c.methods:
                self.mains[norm_path(path)] = c.methods[0]

    def analyze(self):
        out = super().analyze()
        if not self.csrf_safe_sites:
            return out
        safe = set()
        for m in self.methods():
            fa = self.main_runs.get(id(m))
            for key in (getattr(fa, "value_hits", None) or {}):
                if isinstance(key, tuple) and key[1] == "SAST-CSRF-001" and key[0] in self.csrf_safe_sites:
                    f = fa.value_hits[key]
                    if f is not None:
                        safe.add((f.file, f.line))
        return [f for f in out if not (f.rule.id == "SAST-CSRF-001" and (f.file, f.line) in safe)]

    def defines(self) -> Dict[str, object]:
        """Constants with one constant value in the whole project: ``define('ROOT', '../../')``
        and top-level ``const ROOT = '...'``. Only include paths use them."""
        if self._defines is None:
            found: Dict[str, object] = {}
            clash: Set[str] = set()
            for m in self.mains.values():
                try:
                    instrs = list(m.fn.instructions())
                except Exception:
                    continue
                for ins in instrs:
                    name = value = None
                    if isinstance(ins, il.Call) and ins.receiver is None and (ins.method or "") == "define" and \
                            len(ins.args) >= 2 and isinstance(ins.args[0], il.Const) and \
                            isinstance(ins.args[1], il.Const) and isinstance(ins.args[0].value, str):
                        name, value = ins.args[0].value.lower(), ins.args[1].value
                    elif isinstance(ins, il.Assign) and ins.dst.startswith("#const:") and isinstance(ins.src, il.Const):
                        name, value = ins.dst[7:].rsplit("\\", 1)[-1], ins.src.value
                    if name is None or not isinstance(value, (str, int, float)) or isinstance(value, bool):
                        continue
                    if name in found and found[name] != value:
                        clash.add(name)
                    found[name] = value
            self._defines = {k: v for k, v in found.items() if k not in clash}
        return self._defines

    # -- names -------------------------------------------------------------------------------

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        name = name.lower()
        if name in self.PRIMITIVES and name not in ("self", "static"):
            return name
        if name in ("self", "static", "this"):
            return cls.fqn if cls is not None else name
        if name == "parent":
            return cls.interfaces[0] if cls is not None and cls.interfaces else None
        if name.startswith("\\"):
            return name[1:]
        head, _, rest = name.partition("\\")
        if head in unit.aliases:
            return unit.aliases[head] + ("\\" + rest if rest else "")
        ns = cls.namespace if cls is not None else unit.package
        cand = f"{ns}\\{name}" if ns else name
        if cand in self.classes or cand in self.model.known_types:
            return cand
        if name in self.classes or name in self.model.known_types:
            return name
        found = self.by_simple.get(name.rsplit("\\", 1)[-1], [])
        if len(found) == 1:
            return found[0].fqn
        return cand if ns and "\\" not in name and cand in self.classes else name

    def static_class(self, m: JavaMethod, op, types) -> Optional[str]:
        if isinstance(op, il.Var) and op.name.startswith("::"):
            return self.resolve(self.unit_of[id(m.cls)], m.cls if m.cls.kind not in ("file", "functions") else None,
                                op.name[2:])
        return None

    def function_named(self, m: JavaMethod, name: str) -> List[JavaMethod]:
        unit = self.unit_of[id(m.cls)]
        name = name.lower().lstrip("\\")
        ns = unit.package
        if "\\" in name:
            head, _, rest = name.partition("\\")
            if head in unit.aliases:
                name = unit.aliases[head] + "\\" + rest
        for cand in ([f"{ns}\\{name}"] if ns and "\\" not in name else []) + [name]:
            if cand in self.functions:
                return self.nearest_functions(unit, self.functions[cand])
        return []

    def nearest_functions(self, unit: JavaUnit, found: List[JavaMethod]) -> List[JavaMethod]:
        """One name defined in several files (several apps in one tree, or a function each
        page declares for itself): the definitions in the file nearest the caller."""
        if len(found) < 2:
            return found
        import os
        own = [f for f in found if self.unit_of[id(f.cls)] is unit]
        if own:
            return own
        score = {id(f): len(os.path.commonprefix([self.unit_of[id(f.cls)].path, unit.path])) for f in found}
        best = max(score.values())
        return [f for f in found if score[id(f)] == best]

    def callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.receiver is None and not ins.new:
            return self.function_named(m, ins.name or "")
        return super().callees(m, ins, types)

    def _callees(self, m: JavaMethod, ins: il.Call, types) -> List[JavaMethod]:
        if ins.new:
            fqn = self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
            return self.find_methods(fqn, "<init>", len(ins.args)) if fqn in self.classes else []
        if ins.receiver is not None:
            rt = self.receiver_type(m, ins.receiver, types) or self.static_class(m, ins.receiver, types)
            if rt and (rt in self.classes or rt in self._impls):
                return self.find_methods(rt, ins.method, len(ins.args))
        return []

    def find_methods(self, fqn: str, name: str, nargs: int, seen=None) -> List[JavaMethod]:
        # PHP methods may be called with fewer arguments than parameters (defaults)
        seen = seen if seen is not None else set()
        if fqn in seen:
            return []
        seen.add(fqn)
        out: List[JavaMethod] = []
        c = self.classes.get(fqn)
        if c is not None:
            own = [x for x in c.methods if x.name == name and self.has_body(x)]
            out += own
            if not own:
                unit = self.unit_of[id(c)]
                for s in c.interfaces:
                    out += self.find_methods(self.resolve(unit, c, s), name, nargs, seen)
        for impl in self._impls.get(fqn, []):
            for x in self.find_methods(impl.fqn, name, nargs, seen):
                if x not in out:
                    out.append(x)
        return out

    def call_type(self, m: JavaMethod, ins: il.Call, types, callees) -> Optional[str]:
        if ins.new:
            return self.resolve(self.unit_of[id(m.cls)], m.cls, ins.name)
        if ins.receiver is None and not callees:
            r = self.model.returns.get((FUNCTIONS, (ins.method or "").lower()))
            if r:
                return r
            if (ins.method or "") in ("intval", "count", "strlen", "floatval", "abs"):
                return "int"
        return super().call_type(m, ins, types, callees)

    def _is_value(self, m: JavaMethod, name: str, types) -> bool:
        return not name.startswith("::")

    def param_env(self, m: JavaMethod) -> Dict[str, Taint]:
        return {}

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "PHPFunctionAnalysis":
        return PHPFunctionAnalysis(self, m, env, summary_mode)


# Laravel query builder / Eloquent raw-SQL methods: a SQL sink on any receiver whose type is not
# known (User::whereRaw(...) with the model defined outside the scanned folder).
UNTYPED_SQL = {"whereraw", "orwhereraw", "havingraw", "orhavingraw", "orderbyraw", "selectraw", "groupbyraw",
               "fromraw"}


class PHPFunctionAnalysis(JavaFunctionAnalysis):
    ONE_PASS = False                             # included files go on from the state at the end of the second pass
    pure_methods: dict = {}

    def is_json_page(self) -> bool:
        """The page says it answers JSON: ``header('Content-Type: application/json')`` and nothing says HTML."""
        cache = self.p.__dict__.setdefault("_json_pages", {})
        if self.m.path not in cache:
            text = "\n".join(self.m.lines)
            types = {x.lower() for x in re.findall(r"content-type\s*:\s*([\w/+.-]+)", text, re.I)}
            cache[self.m.path] = bool(types) and all(x.endswith("json") for x in types)
        return cache[self.m.path]

    def from_json(self, op) -> bool:
        src = self.single(op)
        d = self.fn.defs.get(src.name) if isinstance(src, il.Var) and src.is_temp else None
        return isinstance(d, il.Call) and (d.method or "").lower() == "json_encode"

    def library_call(self, ins: il.Call, receiver_t, arg_t):
        m = (ins.method or "").lower().lstrip("\\")
        if (ins.receiver is None or getattr(ins.receiver, "name", "") == f"::{FUNCTIONS}") and arg_t and arg_t[0] is not None:
            if m in ("var_export", "print_r") and len(ins.args) > 1 and self.cval(ins.args[1]) not in (_NO, False, None, 0):
                t = arg_t[0].step(self.ts(ins.node, f"through {m}()"))       # returned, not printed; var_export() quotes strings
                return t.sanitize({"code"}, ("var_export() writes a PHP literal", self.m.path, ins.line)) if m == "var_export" else t
            if m in ("echo", "print", "exit", "die") and self.is_json_page() and self.from_json(ins.args[0]):
                return None
        if m in ("getpathname", "getrealpath", "path", "getpath") and ins.receiver is not None and not ins.args and receiver_t is not None and \
                re.search(r"->(?:files?|allfiles)\b", receiver_t.origin, re.I):
            return None                                      # an uploaded file's place on disk: PHP names it, not the client
        if (ins.method or "").lower() in UNTYPED_SQL and arg_t and arg_t[0] is not None and \
                ins.receiver is not None and not self.p.receiver_type(self.method, ins.receiver, self.types):
            t = arg_t[0]
            if "sql" not in t.sanitized and self.accepts("sql", t):
                self.sink_reached(t, "sql", f"{ins.method}()", ins.node)
        return super().library_call(ins, receiver_t, arg_t)

    def __init__(self, project: PHPProject, method: JavaMethod, env, summary_mode: bool):
        env = dict(env)
        if not summary_mode:
            for name, sg in project.model.superglobals.items():
                if sg.local and not project.local_sources:
                    continue
                if name not in env:
                    env[name] = Taint(sg.label, ())
        super().__init__(project, method, env, summary_mode)
        consts = dict(self.initial_consts)
        for c in method.cls.constants:
            consts.setdefault(f"#const:{c}", method.cls.constants[c])
        self.initial_consts = consts
        self._shims: Dict[int, il.Call] = {}
        self.include_depth = 0
        self.include_stack: frozenset = frozenset()
        self.include_entry: Optional[str] = None     # the file the request started in
        self._include_cache: Dict[tuple, tuple] = {}
        self._var_values: Dict[str, Optional[Set[str]]] = {}
        self.sql_results: Dict[str, tuple] = {}      # variable -> (table, columns) of the SELECT it holds
        self.ext_checked = False                     # request data compared with file extensions here
        self.csrf_checked = False                    # an anti-CSRF token is checked here (or by the includer)
        self.referer_checked = False                 # only the Referer/Origin header is checked
        self.lockout = False                         # failed logins are counted, rate-limited or CAPTCHA'd here
        self.slowed = False                          # sleep() after a failure: slower, not locked out
        self.request_read = None                     # the first request parameter this function reads
        self._origin: Dict[str, str] = {}

    def ends_here(self, b) -> bool:
        """Laravel's ``abort(403)`` / ``dd()``, WordPress' ``wp_die()``: not when the project defines its own."""
        last = b.instrs[-1] if b.instrs else None
        return isinstance(last, il.Call) and last.receiver is None and id(last) not in self.p._calls and \
            (last.method or "") in ("abort", "dd", "wp_die")

    def stops_here(self, b) -> bool:
        last = b.instrs[-1] if b.instrs else None
        return isinstance(last, il.Call) and last.receiver is None and (last.method or "") == "exit"

    def entry_of(self, op):
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "cast" and len(d.parts) == 1:
            return self.entry_of(d.parts[0])
        if isinstance(d, il.LoadSub) and isinstance(d.obj, il.Var) and d.obj.name in self.p.model.superglobals:
            key = self.cval(d.index)
            if isinstance(key, str):
                return f"{SUPER}{d.obj.name}[{key}]"
        return None

    def val(self, op):
        t = super().val(op)
        if t is not None and not t.steps and isinstance(op, il.Var) and op.name in self.p.model.superglobals:
            return None                                      # read through a subscript, not bare
        return t

    # -- values ------------------------------------------------------------------------------

    def shape(self, op):
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "list":
            return "list", tuple((i,) for i in range(len(d.parts))), list(d.parts)
        if isinstance(d, il.Build) and d.kind == "dict":
            n = self.fn.dict_sizes.get(op.name)
            if n:
                keys = [self.cval(k) for k in d.parts[:n]]
                if all(k is not _NO and isinstance(k, (str, int, bool)) for k in keys):
                    return "dict", tuple((k,) for k in keys), list(d.parts[n:])
        return None

    def transfer(self, ins: il.Instr):
        self._transfer(ins)
        if isinstance(ins, (il.StoreSub, il.LoadSub)) and isinstance(ins.obj, il.Var) and ins.obj.name == SESSION \
                and not self.p.local_sources:
            self.session_value(ins)
            return
        if isinstance(ins, il.LoadSub) and isinstance(ins.obj, il.Var) and self.request_read is None and \
                ins.obj.name in ("_GET", "_POST", "_REQUEST", "_FILES"):
            self.request_read = f"${ins.obj.name}"
        if isinstance(ins, il.Compare):
            self.note_ext_check(ins)
            self.note_token_compare(ins)
        if isinstance(ins, il.Call):
            self.note_defences(ins)
            self.stored_data(ins)
            self.upload_call(ins)
            self.session_cookie(ins)
        elif isinstance(ins, il.Assign) and isinstance(ins.src, il.Var) and ins.src.name in self.sql_results:
            self.sql_results[ins.dst] = self.sql_results[ins.src.name]
        elif isinstance(ins, il.Build) and ins.kind in ("or", "and") and ins.parts and \
                isinstance(ins.parts[0], il.Var) and ins.parts[0].name in self.sql_results:
            self.sql_results[ins.dst] = self.sql_results[ins.parts[0].name]     # mysqli_query(...) or die()
        if isinstance(ins, il.Call) and ins.receiver is None and ins.args:
            m = ins.method or ""
            if m in INCLUDES:
                self.include(ins)
            elif m == "define" and len(ins.args) >= 2:
                # define('ROOT', '../../'): a constant from here on, here and in the files included
                name, value = self.cval(ins.args[0]), self.cval(ins.args[1])
                if isinstance(name, str) and name and isinstance(value, (str, int, float)) and \
                        not isinstance(value, bool):
                    self.set_const(f"#const:{name.lower()}", value)

    # -- uploads -------------------------------------------------------------------------------

    def note_ext_check(self, ins: il.Compare):
        """``strtolower($ext) == "jpg"``: request data checked against a file extension."""
        if self.ext_checked or len(ins.ops) != 1 or ins.ops[0] not in ("==", "!=", "===", "!=="):
            return
        a, b = ins.operands
        if (is_ext(self.cval(b)) and self.val(a) is not None) or (is_ext(self.cval(a)) and self.val(b) is not None):
            self.ext_checked = True

    def upload_call(self, ins: il.Call):
        """``move_uploaded_file($tmp, $dir . basename($_FILES['f']['name']))`` with no extension
        allow-list in the function: the client picks the stored name and extension, so a
        ``.php`` upload lands in a folder the server may run it from (SAST-DESIGN-001). A check
        of ``$_FILES[..]['type']`` is not an allow-list: the client sends that too."""
        m = (ins.method or "").lower()
        if ins.receiver is not None:
            return
        if m in ("in_array", "preg_match") and len(ins.args) >= 2:
            hay, x = (ins.args[1], ins.args[0]) if m == "in_array" else (ins.args[0], ins.args[1])
            v = self.cval(hay)
            exts = any(is_ext(e) for e in v) if isinstance(v, (list, tuple)) else \
                isinstance(v, str) and m == "preg_match" and any(re.search(rf"\b{e}\b", v, re.I) for e in FILE_EXTS)
            if exts and self.val(x) is not None:
                self.ext_checked = True
            return
        if m != "move_uploaded_file" or len(ins.args) < 2 or not self.reporting or self.summary_mode:
            return
        dest = ins.args[1]                       # the function accepts nothing but an upload as its first argument
        if self.ext_checked:
            return
        pieces = self.pieces(dest, 0) or []
        named = next((p for p in pieces if not isinstance(p, str) and p is not None), None)
        if named is None:
            return
        rule = rules.get("SAST-DESIGN-001")
        line = ins.node.lineno if ins.node is not None else 1
        msg = (f"The upload is stored under a name built from {named.origin} (the client's file name), and nothing in "
               "this function checks its extension against an allow-list: a .php file can be uploaded and run. "
               "A check of the client-sent type ($_FILES[...]['type']) does not help.")
        self.value_hits[id(ins)] = Finding(rule, self.m.path, line, getattr(ins.node, "col_offset", 0) + 1, msg,
                                           self.line(ins.node).strip() if ins.node is not None else "",
                                           rule.severity, Confidence.MEDIUM)

    # -- defences seen in this function --------------------------------------------------------

    def superglobal_key(self, op, name: str):
        """The constant key when ``op`` is ``$<name>['key']``, else None."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.LoadSub) and isinstance(d.obj, il.Var) and d.obj.name == name:
            k = self.cval(d.index)
            return k if isinstance(k, str) else None
        return None

    def note_defences(self, ins: il.Call):
        m = (ins.method or "").lower()
        name = (ins.name or ins.method or "").rsplit("\\", 1)[-1]
        if CSRF_CHECK.search(name):
            self.csrf_checked = True                 # checkToken(), wp_verify_nonce(), verify_csrf_token() ...
        if ins.receiver is None and m == "hash_equals" and \
                any(TOKEN_KEY.search(self.superglobal_key(a, SESSION) or "") for a in ins.args):
            self.csrf_checked = True
        if ins.receiver is None and m in ("stripos", "strpos", "stristr", "strstr", "str_contains", "preg_match",
                                          "str_starts_with", "parse_url") and \
                any(self.superglobal_key(a, "_SERVER") in REFERER_KEYS for a in ins.args):
            self.referer_checked = True
        if RATE_CALL.search(name):
            self.lockout = True
        if ins.receiver is None and m in ("sleep", "usleep"):
            self.slowed = True

    def note_token_compare(self, ins: il.Compare):
        """``$_POST['token'] == $_SESSION['token']``."""
        if not self.csrf_checked and any(TOKEN_KEY.search(self.superglobal_key(o, SESSION) or "")
                                         for o in ins.operands):
            self.csrf_checked = True

    def site_finding(self, ins, rule_id: str, msg: str, severity=None, confidence=Confidence.MEDIUM):
        if not self.reporting or self.summary_mode:
            return
        rule = rules.get(rule_id)
        line = ins.node.lineno if ins.node is not None else 1
        self.value_hits[(id(ins), rule_id)] = Finding(
            rule, self.m.path, line, getattr(ins.node, "col_offset", 0) + 1, msg,
            self.line(ins.node).strip() if ins.node is not None else "", severity or rule.severity, confidence)

    # -- E7: state change with no anti-CSRF token ---------------------------------------------

    def query_text(self, op, depth: int = 0) -> str:
        """A query's text with its non-constant parts as "?": pieces() gives nothing for a
        query built only from clean values (a hash of the new password)."""
        if depth > 16:
            return "?"
        c = self.cval(op)
        if c is not _NO:
            return php_str(c) if isinstance(c, (str, int, float)) else "?"
        if not isinstance(op, il.Var):
            return "?"
        if not op.is_temp:
            defs = [i for i in self.fn.instructions() if isinstance(i, il.Assign) and i.dst == op.name]
            return self.query_text(defs[0].src, depth + 1) if len(defs) == 1 else "?"
        d = self.fn.defs.get(op.name)
        if isinstance(d, il.BinOp) and d.op == ".":
            return self.query_text(d.left, depth + 1) + self.query_text(d.right, depth + 1)
        if isinstance(d, il.Build) and d.kind == "fstring":
            return "".join(self.query_text(p, depth + 1) for p in d.parts)
        return "?"

    def dynamic(self, op, depth: int = 0) -> bool:
        """True when a value is not a constant: built from variables, calls or array reads."""
        if depth > 16 or self.cval(op) is not _NO or not isinstance(op, il.Var) or op.name.startswith("#const:"):
            return False
        if not op.is_temp:
            return True
        d = self.fn.defs.get(op.name)
        if isinstance(d, il.BinOp):
            return self.dynamic(d.left, depth + 1) or self.dynamic(d.right, depth + 1)
        if isinstance(d, il.Build) and d.kind == "fstring":
            return any(self.dynamic(p, depth + 1) for p in d.parts)
        return isinstance(d, (il.Call, il.LoadSub, il.LoadAttr))

    def state_change(self, ins: il.Call, text: str, taints, op):
        """An UPDATE/INSERT/DELETE with request values, or with values a request handler
        computed (a hash of the new password), in a function (or page, with what it includes)
        that checks no anti-CSRF token (SAST-CSRF-001)."""
        if not (INSERT.match(text) or UPDATE.match(text) or DELETE.match(text)):
            return
        if self.csrf_checked:
            if self.include_depth:
                self.p.csrf_safe_sites.add(id(ins))  # checked by the page that includes this file
            return
        live = [t for t in taints if t is not None and not t.origin.startswith(("param:", "stored data", "session value"))]
        if not live and not (self.request_read and self.dynamic(op)):
            return
        source = live[0].origin if live else f"values computed from request data ({self.request_read})"
        on_get = any("_GET" in t.origin for t in live) or (not live and self.request_read in ("$_GET", "$_REQUEST"))
        verb = text.strip().split(None, 1)[0].upper()
        msg = (f"This {verb} uses {source} and nothing here checks an anti-CSRF token, so another site can "
               "make a logged-in user's browser send it.")
        if self.referer_checked:
            msg += " The only check is on the Referer/Origin header, which a forged request can satisfy or leave out."
        if on_get:
            msg += " It also runs on GET, which an <img> tag can trigger."
        self.site_finding(ins, "SAST-CSRF-001", msg, Severity.HIGH if on_get else None)

    # -- E9: login with no failed-attempt state -----------------------------------------------

    def login_query(self, ins: il.Call, text: str, taints):
        """A query that checks a user's password, built from request data, in a function that
        counts no failed attempts, rate-limits nothing and has no CAPTCHA (SAST-RATE-001)."""
        if self.lockout or not LOGIN_QUERY.search(text):
            return
        if not any(t is not None and not t.origin.startswith("param:") for t in taints):
            return
        msg = ("This login query has no brute-force protection here: no failed-attempt count, lockout, rate limit "
               "or CAPTCHA, so passwords can be guessed without limit.")
        if self.slowed:
            msg += " The sleep() after a failure slows one guess at a time down but does not stop parallel guessing."
        self.site_finding(ins, "SAST-RATE-001", msg)

    # -- E8: predictable session or token values ----------------------------------------------

    def session_cookie(self, ins: il.Call):
        """``setcookie("PHPSESSID"-like name, value)`` with a value built only from a counter,
        the time and the like (SAST-SESS-001). Any CSPRNG part makes it unpredictable here; a
        weak PRNG (mt_rand) is SAST-CRYPTO-003's."""
        m = (ins.method or "").lower()
        if ins.receiver is not None or m not in ("setcookie", "setrawcookie") or len(ins.args) < 2:
            return
        name = self.cval(ins.args[0])
        if not isinstance(name, str) or not SESSION_COOKIE.search(name):
            return
        kind, what = self.value_kind(ins.args[1], 0)
        if kind != "predictable":
            return
        self.site_finding(ins, "SAST-SESS-001",
                          f"The '{name}' cookie is set to a value built only from {what}: anyone can guess the next "
                          "one and take over a session.", confidence=Confidence.HIGH)

    def value_kind(self, op, depth: int):
        """("predictable", what), ("random", ...), ("const", ...) or ("unknown", ...) for how a value is made."""
        if depth > 10:
            return "unknown", ""
        if self.cval(op) is not _NO and not isinstance(op, il.Var):
            return "const", ""
        if not isinstance(op, il.Var):
            return "unknown", ""
        if not op.is_temp:
            return self.var_kind(op.name, depth)
        d = self.fn.defs.get(op.name)
        if isinstance(d, il.LoadSub) and isinstance(d.obj, il.Var) and not d.obj.is_temp:
            key = self.cval(d.index)
            if self.is_counter(d.obj.name, key):
                return "predictable", f"a counter (${d.obj.name.lstrip('_') if d.obj.name != SESSION else '_SESSION'}"\
                                      f"[{key!r}]++)"
            return "unknown", ""
        if isinstance(d, il.Call) and d.receiver is None:
            m = (d.method or "").lower()
            if m in RANDOM_CALLS:
                return "random", m
            if m == "uniqid" and len(d.args) >= 2 and self.cval(d.args[1]) is True:
                return "random", "uniqid(more_entropy)"
            if m in PREDICTABLE_CALLS:
                return "predictable", f"{m}()"
            if m in PASS_THROUGH:
                return self.combine([self.value_kind(a, depth + 1) for a in d.args], f"{m}()")
            return "unknown", ""
        if isinstance(d, il.BinOp):
            return self.combine([self.value_kind(d.left, depth + 1), self.value_kind(d.right, depth + 1)], "")
        if isinstance(d, il.Build) and d.kind == "fstring":
            return self.combine([self.value_kind(p, depth + 1) for p in d.parts], "")
        return "unknown", ""

    @staticmethod
    def combine(kinds, wrap: str):
        if any(k == "random" for k, _ in kinds):
            return "random", ""
        if any(k == "unknown" for k, _ in kinds):
            return "unknown", ""
        whats = [w for k, w in kinds if k == "predictable"]
        if not whats:
            return "const", ""
        what = " and ".join(dict.fromkeys(whats))
        return "predictable", f"{wrap[:-2]}({what})" if wrap else what

    def var_kind(self, name: str, depth: int):
        defs = [ins for ins in self.fn.instructions() if isinstance(ins, il.Assign) and ins.dst == name]
        if not defs or any(not isinstance(i, il.Assign) for i in self.fn.instructions() if i.defines() == name):
            return "unknown", ""
        if self.is_counter(name, None):
            return "predictable", f"a counter (${name}++)"
        return self.combine([self.value_kind(d.src, depth + 1) for d in defs], "")

    def is_counter(self, name: str, key) -> bool:
        """``$x++`` / ``$_SESSION['k']++`` / ``$x = $x + 1`` somewhere in this function."""
        for ins in self.fn.instructions():
            src = None
            if key is None and isinstance(ins, il.Assign) and ins.dst == name:
                src = ins.src
            elif key is not None and isinstance(ins, il.StoreSub) and isinstance(ins.obj, il.Var) and \
                    ins.obj.name == name and self.cval(ins.index) == key:
                src = ins.src
            d = self.fn.defs.get(src.name) if isinstance(src, il.Var) and src.is_temp else None
            if isinstance(d, il.BinOp) and d.op in ("+", "-"):
                for a, b in ((d.left, d.right), (d.right, d.left)):
                    if isinstance(self.cval(b), int) and isinstance(a, il.Var):
                        if key is None and a.name == name:
                            return True
                        da = self.fn.defs.get(a.name) if a.is_temp else None
                        if key is not None and isinstance(da, il.LoadSub) and isinstance(da.obj, il.Var) and \
                                da.obj.name == name and self.cval(da.index) == key:
                            return True
        return False

    # -- stored data ---------------------------------------------------------------------------

    def stored_data(self, ins: il.Call):
        """INSERT/UPDATE of untrusted data records the columns it reached; a constant SELECT
        marks its result, and rows fetched from it are stored data (HTML output only)."""
        m = (ins.method or "").lower()
        if ins.receiver is None and m in FETCH_FUNCS and ins.args or ins.receiver is not None and m in FETCH_METHODS:
            res = ins.args[0] if ins.receiver is None else ins.receiver
            info = self.sql_results.get(res.name) if isinstance(res, il.Var) else None
            if info is not None and self.p.session_ready:
                t = self.stored_taint(ins, *info)
                if t is not None:
                    self.consts.pop(ins.dst, None)
                    self.bind(ins.dst, t)
            return
        if ins.receiver is None and m in SQL_FUNCS:
            ops = list(ins.args[:2])
        elif ins.receiver is not None and m in SQL_METHODS:
            ops = list(ins.args[:1])
        else:
            return
        for op in ops:
            pieces = self.pieces(op, 0)
            if not pieces:
                continue
            taints = [p for p in pieces if not isinstance(p, str)]
            n, parts = 0, []
            for p in pieces:
                if isinstance(p, str):
                    parts.append(p)
                else:
                    parts.append(f"\x00{n}\x00")
                    n += 1
            text = "".join(parts)
            if LOCKOUT_TEXT.search(text) and re.search(r"\b(?:update|insert|select)\b", text, re.I):
                self.lockout = True                      # failed_login, login_attempts, lockout_until ...
            self.state_change(ins, text if taints else self.query_text(op), taints, op)
            if taints:
                self.login_query(ins, text, taints)
            read = sql_reads(text)
            if read is not None:
                self.sql_results[ins.dst] = read
                return
            write = sql_writes(text) if taints else None
            if write is None:
                continue
            if self.reporting:
                table, cols = write
                step = self.ts(ins.node, "")
                for col, idx in cols.items():
                    t = merge(*[taints[i] for i in idx if i < len(taints)])
                    if t is None or t.origin.startswith("param:"):
                        continue
                    entry = (step.file, step.line, t.sanitized)
                    seen = self.p.table_writes.setdefault((table, col), [])
                    if entry not in seen:
                        seen.append(entry)
            return

    def stored_taint(self, ins: il.Call, table: str, cols: List[str]) -> Optional[Taint]:
        writes = [(col, w) for (tb, col), ws in self.p.table_writes.items() if tb == table and
                  (cols == ["*"] or col in cols) for w in ws]
        if not writes:
            return None
        other = frozenset(rules.TAINT_RULE_FOR) - {STORED_ONLY_FOR}   # not "numeric": that would mean a number
        ways = [(col, f, line, frozenset(san) | other) for col, (f, line, san) in writes]
        col, f, line, san = min(ways, key=lambda w: (len(w[3]), w[1], w[2]))
        sanitized = frozenset.intersection(*[w[3] for w in ways])
        steps = (TraceStep(f, line, 1, f"stored in {table}.{col}"),
                 self.ts(ins.node, f"source: stored data read from {table}.{col} (written at {f}:{line})"))
        also = frozenset((wf, ws) for _c, wf, _l, ws in ways if wf != f)
        return Taint(f"stored data from {table}.{col} (written at {f}:{line})", steps, sanitized, Confidence.MEDIUM,
                     also)

    # -- session values set from the request ---------------------------------------------------

    def session_value(self, ins):
        """``$_SESSION['id'] = $_POST['id']`` in one page and ``$_SESSION['id']`` read in
        another: the read is untrusted. Session values are otherwise trusted (set by the
        server); keys only ever set from server values, and dynamic keys, stay that way."""
        key = self.cval(ins.index)
        if isinstance(key, bool) or not isinstance(key, (str, int)):
            return
        if isinstance(ins, il.StoreSub):
            t = self.val(ins.src)
            if t is None or not self.reporting or t.origin.startswith("param:"):
                return
            step = self.ts(ins.node, "")
            where = f"{step.file}:{step.line}"
            old = self.p.session_writes.get(key)
            self.p.session_writes[key] = (old[0] if old else where, t.sanitized & old[1] if old else t.sanitized)
            return
        if not self.p.session_ready or key not in self.p.session_writes:
            return
        where, sanitized = self.p.session_writes[key]
        label = f"session value set from request data ({where})"
        self.consts.pop(ins.dst, None)
        self.bind(ins.dst, Taint(label, (self.ts(ins.node, f"source: $_SESSION[{key!r}], set from request data at {where}"),),
                                 frozenset(sanitized), Confidence.MEDIUM))

    # -- include / require -------------------------------------------------------------------

    def include(self, ins: il.Call):
        """Run the top-level code of each file the include can load, with this scope's
        variables, and carry on with what they leave behind (joined over the files). An include
        whose file cannot be told is left alone."""
        if self.include_depth >= MAX_INCLUDE_DEPTH or self.p.include_runs >= MAX_INCLUDE_RUNS:
            return
        values = self.include_values(ins.args[0])
        if not values:
            return
        here = self.m.path
        entry = self.include_entry or here
        targets: List[JavaMethod] = []
        for v in sorted(values):
            for base in dict.fromkeys([os.path.dirname(here), os.path.dirname(entry)]):
                m2 = self.p.mains.get(norm_path(v if os.path.isabs(v) else os.path.join(base, v)))
                if m2 is not None:
                    if m2 not in targets and id(m2) not in self.include_stack and m2 is not self.method:
                        targets.append(m2)
                    break
        if not targets:
            return
        key = (id(ins), tuple(id(t) for t in targets),
               frozenset((k, _sig(v), v.origin) for k, v in self.env.items() if v is not None))
        done = self._include_cache.get(key)
        if done is None:
            envs: Dict[int, dict] = {}
            consts: Dict[int, dict] = {}
            hits = []
            for m2 in targets:
                self.p.include_runs += 1
                fa = self.p.analysis(m2, dict(self.env), self.summary_mode)
                fa.initial_consts = {**fa.initial_consts, **self.consts}
                fa.include_depth = self.include_depth + 1
                fa.include_stack = self.include_stack | {id(self.method), id(m2)}
                fa.include_entry = entry
                fa.csrf_checked = self.csrf_checked
                try:
                    fa.run()
                except RecursionError:
                    continue
                self.csrf_checked = self.csrf_checked or fa.csrf_checked
                join_into(envs, ins, fa.fallthrough_env)
                join_consts(consts, ins, fa.fallthrough_consts)
                hits += fa.hits
            if id(ins) not in envs:
                return
            done = self._include_cache[key] = (envs[id(ins)], consts.get(id(ins), {}), hits)
        env, consts, hits = done
        self.env, self.consts = dict(env), dict(consts)
        if self.reporting:
            self.hits.extend(hits)

    def include_values(self, op, depth: int = 0) -> Optional[Set[str]]:
        """Every string an include path can be, or None when that cannot be told: constants,
        define()d names, ``__DIR__``/``__FILE__``, ``dirname()``, concatenation and
        interpolation of those, and variables this function only ever assigns constants to."""
        if depth > 12:
            return None
        c = self.cval(op)
        if c is not _NO:
            return {php_str(c)} if isinstance(c, (str, int, float)) and not isinstance(c, bool) else None
        if not isinstance(op, il.Var):
            return None
        if op.name.startswith("#const:"):
            name = op.name[7:].rsplit("\\", 1)[-1]
            if name == "__dir__":
                return {os.path.dirname(self.m.path)}
            if name == "__file__":
                return {self.m.path}
            v = self.consts.get(op.name, _NO)
            if v is not _NO and isinstance(v, (str, int, float)) and not isinstance(v, bool):
                return {php_str(v)}
            v = self.p.defines().get(name)
            return {php_str(v)} if v is not None else None
        if not op.is_temp:
            return self.var_values(op.name)
        d = self.fn.defs.get(op.name)
        if isinstance(d, il.BinOp) and d.op == ".":
            return self._product([d.left, d.right], depth)
        if isinstance(d, il.Build) and d.kind == "fstring":
            return self._product(list(d.parts), depth)
        if isinstance(d, il.Call) and d.receiver is None and (d.method or "") == "dirname" and d.args:
            inner = self.include_values(d.args[0], depth + 1)
            levels = self.cval(d.args[1]) if len(d.args) > 1 else 1
            if inner is None or not isinstance(levels, int) or isinstance(levels, bool) or not 1 <= levels <= 8:
                return None
            out = set()
            for x in inner:
                for _ in range(levels):
                    x = os.path.dirname(x)
                out.add(x)
            return out
        return None

    def _product(self, parts, depth) -> Optional[Set[str]]:
        out = {""}
        for p in parts:
            vals = self.include_values(p, depth + 1)
            if vals is None:
                return None
            out = {a + b for a in out for b in vals}
            if len(out) > MAX_INCLUDE_VALUES:
                return None
        return out

    def var_values(self, name: str) -> Optional[Set[str]]:
        """The constants a variable can hold, when every write to it in this function assigns
        a constant (``switch`` over levels setting ``$file = 'low.php'``)."""
        if name not in self._var_values:
            vals: Optional[Set[str]] = set()
            for ins in self.fn.instructions():
                if isinstance(ins, il.Assign) and ins.dst == name:
                    if not isinstance(ins.src, il.Const) or isinstance(ins.src.value, bool) or \
                            not isinstance(ins.src.value, (str, int, float)):
                        vals = None
                        break
                    vals.add(php_str(ins.src.value))
                elif not isinstance(ins, il.Assign) and ins.defines() == name:
                    vals = None
                    break
                elif isinstance(ins, il.StoreSub) and isinstance(ins.obj, il.Var) and ins.obj.name == name:
                    vals = None
                    break
            self._var_values[name] = vals if vals and len(vals) <= MAX_INCLUDE_VALUES else None
        return self._var_values[name]

    def _transfer(self, ins: il.Instr):
        if isinstance(ins, il.BinOp) and ins.op == ".":
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, merge(self.val(ins.left), self.val(ins.right)))
            a, b = self.cval(ins.left), self.cval(ins.right)
            if a is not _NO and b is not _NO:
                r = php_str(a) + php_str(b)
                if len(r) <= 10_000:
                    self.set_const(ins.dst, r)
            return
        if isinstance(ins, il.LoadSub) and self.cval(ins.index) in ("tmp_name", "error", "size"):
            t = self.val(ins.obj)
            if t is not None and "$_FILES" in t.origin + (t.steps[0].message if t.steps else ""):
                self.bind(ins.dst, None)                     # PHP names the temporary file, not the client
                return
        if isinstance(ins, il.LoadSub) and isinstance(ins.obj, il.Var) and ins.obj.name in self.p.model.superglobals:
            sg = self.p.model.superglobals[ins.obj.name]
            self.consts.pop(ins.dst, None)
            t = self.env.get(ins.obj.name)
            if t is not None:
                key = self.cval(ins.index)
                if sg.keys is not None and (key is _NO or key not in sg.keys) and \
                        not (isinstance(key, str) and key.startswith("HTTP_")):
                    t = None                                 # $_SERVER['DOCUMENT_ROOT']
                elif t is not None:
                    where = f"[{key!r}]" if key is not _NO else "[...]"
                    t = Taint(t.origin, (self.ts(ins.node, f"source: {t.origin.replace(')', where + ')', 1)}"),),
                              t.sanitized, t.confidence)
                    entry = f"{SUPER}{ins.obj.name}[{key}]"
                    if entry in self.env:                    # this entry was checked on the way here
                        t = self.env[entry]
                    else:
                        self.super_taint[entry] = t
            self.bind(ins.dst, t)
            return
        if isinstance(ins, il.StoreSub) and isinstance(ins.obj, il.Var) and ins.obj.name in self.p.model.superglobals:
            for k in [k for k in self.env if k.startswith(f"{SUPER}{ins.obj.name}[")]:
                del self.env[k]
        if isinstance(ins, il.Assign) and isinstance(ins.src, il.Var) and ins.src.name in self.p.model.superglobals:
            sg = self.p.model.superglobals[ins.src.name]
            t = self.env.get(ins.src.name)               # $x = $_GET: the whole array
            if t is not None and sg.keys is None:
                t = Taint(t.origin, (self.ts(ins.node, f"source: {t.origin}"),), t.sanitized, t.confidence)
                self.consts.pop(ins.dst, None)
                self.bind(ins.dst, t)
                return
        if isinstance(ins, il.BinOp) and ins.op in ARITHMETIC:
            # PHP arithmetic always yields an int or a float ($x + 0, $x * 1, $x += 0)
            a, b = self.cval(ins.left), self.cval(ins.right)
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, None)
            if a is not _NO and b is not _NO:
                from .java_taint import java_binop
                v = java_binop(ins.op, a, b) if not isinstance(a, str) and not isinstance(b, str) else _NO
                self.set_const(ins.dst, v)
            return
        if isinstance(ins, il.StoreSub) and isinstance(ins.index, il.Var) and ins.index.name == "@each":
            path = self.slot_path(ins.obj)                  # $a[] = $x: append to the list
            if path and (path + "#len") in self.consts:
                app = il.Call("@append", "append", (ins.src,), receiver=ins.obj, method="append")
                app.node = ins.node
                from .python_taint_v2 import FunctionAnalysisV2
                FunctionAnalysisV2.container_call(self, app, [self.deep(ins.src)])
                self.note_store(ins.obj, ins.src)
                return
        if isinstance(ins, il.Build) and ins.kind == "cast" and self.types.get(ins.dst) in self.p.NUMERIC_TYPES:
            self.consts.pop(ins.dst, None)
            self.bind(ins.dst, None)                         # (int) $x
            return
        super().transfer(ins)

    def scoped(self, t):
        return super().scoped(t)

    # -- calls -------------------------------------------------------------------------------

    def java_call(self, ins: il.Call):
        m = (ins.method or "").lower()
        if ins.receiver is None and not ins.new and id(ins) not in self.p._calls:
            if m in ("sprintf", "vsprintf", "printf", "vprintf"):
                self.formatted(ins, m)
                return
            if m == "filter_var" and len(ins.args) >= 2:
                self.filter_var(ins)
                return
            if m in ("substr_replace", "str_word_count", "sscanf") and ins.args and self.value_rule(ins, m):
                return
            if m in ("filter_input", "filter_input_array") and ins.args:
                self.filter_input(ins, m)
                return
            if m in ("preg_replace", "preg_replace_callback") and len(ins.args) >= 3:
                if self.preg_replace(ins):
                    return
            if m in OUT_PARAMS:
                super().java_call(self._shim(ins, m))
                self.out_param(ins, m)
                return
            if m == "settype" and len(ins.args) == 2 and \
                    str(self.cval(ins.args[1])).lower() in ("int", "integer", "float", "double", "bool", "boolean"):
                var = self.root(ins.args[0])               # settype($x, "int") converts $x in place
                if var:
                    self.env[var] = None
                    self.consts.pop(var, None)
                self.bind(ins.dst, None)
                return
            if m == "header":
                self._header_kind = self.header_kind(ins)
                try:
                    return super().java_call(self._shim(ins, m))
                finally:
                    self._header_kind = None
            return super().java_call(self._shim(ins, m))
        super().java_call(ins)

    def _shim(self, ins: il.Call, m: str) -> il.Call:
        shim = self._shims.get(id(ins))
        if shim is None:                                    # a library function: a member of <php>
            shim = il.Call(ins.dst, ins.name, ins.args, receiver=il.Var(f"::{FUNCTIONS}"), method=m)
            shim.node = ins.node
            self._shims[id(ins)] = shim
        return shim

    def out_param(self, ins: il.Call, m: str):
        """Functions that write a by-reference argument: exec($cmd, $output),
        preg_match($re, $subject, $matches), parse_str($query, $result)."""
        out_i, src = OUT_PARAMS[m]
        if out_i >= len(ins.args):
            return
        var = self.root(ins.args[out_i])
        if not var:
            return
        if src == "local":
            if not self.p.local_sources or self.summary_mode:
                return
            t = Taint(f"command output ({m}())", (self.ts(ins.node, f"source: command output ({m}())"),))
        else:
            t = self.deep(ins.args[src]) if src < len(ins.args) else None
            if t is not None:
                t = t.step(self.ts(ins.node, f"written by {m}() into ${var}"))
        self.env[var] = t
        self.consts.pop(var, None)
        for k in [k for k in self.env if k.startswith(var + "[")]:
            self.env[k] = t

    def pieces_call(self, d: il.Call, depth):
        """sprintf("... '%s' ...", $x): the format's text around each argument."""
        if d.receiver is not None or (d.method or "").lower() not in ("sprintf",) or not d.args:
            return None
        fmt = self.cval(d.args[0])
        if not isinstance(fmt, str):
            return None
        out, pos, seq = [], 0, 0
        for mm in SPRINTF.finditer(fmt):
            out.append(fmt[pos:mm.start()])
            pos = mm.end()
            spec = mm.group(2)
            if spec == "%":
                out.append("%")
                continue
            idx = int(mm.group(1)) if mm.group(1) else seq + 1
            if not mm.group(1):
                seq += 1
            if idx >= len(d.args):
                return None
            if spec == "s":
                f = self.pieces(d.args[idx], depth + 1)
                if f is None:
                    return None
                out += f
            else:
                out.append("0")
        out.append(fmt[pos:])
        return out

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        super().model_sinks(ancestors, member, arg_t, node, rt, ops)
        for anc in ancestors:                            # HTML-escaped data in a context where escaping is not enough
            for sk in self.p.model.sinks.get((anc, member), []):
                if sk.category != "xss" or ops is None:
                    continue
                for i in sk.positions(len(arg_t)):
                    t = arg_t[i]
                    if t is not None and "xss" in t.sanitized and "sql" not in t.sanitized and \
                            "numeric" not in t.sanitized and i < len(ops) and self.escaping_not_enough(ops[i]):
                        self.sink_reached(t, "xss", sk.describe(rt if anc == rt else anc, member) +
                                          " (HTML-escaped, but in a URL or script context)", node)
                        return

    def escaping_not_enough(self, op) -> bool:
        parts = self.pieces(op, 0)
        if not parts:
            return False
        text = ""
        for p in parts:
            if isinstance(p, str):
                text += p
                continue
            if p is None:
                continue
            if "xss" in p.sanitized and "sql" not in p.sanitized and "numeric" not in p.sanitized:
                if URL_ATTR.search(text):
                    return True
                m = SCRIPT_OPEN.search(text)
                if m and not _in_js_string(m.group(0)):
                    return True
            text += "x"
        return False

    def sink_reached(self, t, category, sink, node):
        """header("X-User: " . $x) is header injection, header("Location: " . $x) a redirect."""
        hdr = getattr(self, "_header_kind", None)
        if hdr is not None and category == "redirect":
            category = hdr
        super().sink_reached(t, category, sink, node)

    def header_kind(self, ins: il.Call) -> str:
        parts = self.pieces(ins.args[0], 0) if ins.args else None
        prefix = ""
        for p in parts or []:
            if not isinstance(p, str):
                break
            prefix += p
        if parts is None or re.match(r"[\s'\"]*location\s*:", prefix, re.I) or not prefix.strip():
            return "redirect"
        return "header"

    def formatted(self, ins: il.Call, m: str):
        """sprintf("... %d ... %s ...", $a, $b): a number conversion drops the value's taint."""
        fmt = self.cval(ins.args[0]) if ins.args else _NO
        args = list(ins.args[1:])
        arg_t = [self.deep(a) for a in args]
        if m in ("vsprintf", "vprintf"):
            kept = merge(*arg_t)
            result = kept
            specs = [mm.group(2) for mm in SPRINTF.finditer(fmt)] if isinstance(fmt, str) else None
            if specs is not None and not any(x in ("s", "c") for x in specs if x != "%"):
                result = None                            # vprintf("%d", ...): only numbers come out
        elif isinstance(fmt, str):
            kept_idx, seq, out, ok = set(), 0, [], True
            pos = 0
            for mm in SPRINTF.finditer(fmt):
                out.append(fmt[pos:mm.start()])
                pos = mm.end()
                spec = mm.group(2)
                if spec == "%":
                    out.append("%")
                    continue
                idx = int(mm.group(1)) - 1 if mm.group(1) else seq
                if not mm.group(1):
                    seq += 1
                if spec == "s":
                    kept_idx.add(idx)
                v = self.cval(args[idx]) if idx < len(args) else _NO
                if v is _NO:
                    ok = False
                else:
                    out.append(php_str(v) if spec == "s" else php_str(int(v) if isinstance(v, (int, float, bool))
                                                                    else _leading_int(php_str(v))))
            out.append(fmt[pos:])
            result = merge(*[arg_t[i] for i in kept_idx if i < len(arg_t)])
            if result is not None:
                result = result.step(self.ts(ins.node, f"through {m}()"))
            self.set_const(ins.dst, "".join(out) if ok else _NO)
        else:
            result = merge(*arg_t)
        self.bind(ins.dst, result)
        if m in ("printf", "vprintf") and result is not None and "xss" not in result.sanitized:
            self.sink_reached(result, "xss", "HTML output (printf)", ins.node)

    def filter_var(self, ins: il.Call):
        t = self.deep(ins.args[0])
        name = self.const_name(ins.args[1])
        cats = FILTERS.get(name or "", None)
        if t is not None:
            t = t.sanitize(cats, (f"filter_var({name})", self.m.path, ins.line)) if cats else t.weaken()
            t = t.step(self.ts(ins.node, "through filter_var()"))
        self.bind(ins.dst, t)
        self.consts.pop(ins.dst, None)

    def value_rule(self, ins: il.Call, m: str) -> bool:
        """What a few string functions return, from their constant arguments."""
        args = [self.cval(a) for a in ins.args]
        if m == "substr_replace" and len(args) >= 3 and args[2] == 0 and (len(args) == 3 or args[3] is None):
            t = self.deep(ins.args[1])                   # substr_replace($x, $r, 0): the whole string is $r
            self.bind(ins.dst, t)
            self.set_const(ins.dst, args[1] if t is None and args[1] is not _NO else _NO)
            return True
        if m == "str_word_count" and (len(args) == 1 or args[1] == 0):
            self.bind(ins.dst, None)                     # the number of words
            self.consts.pop(ins.dst, None)
            return True
        if m == "sscanf" and len(args) >= 2 and isinstance(args[1], str):
            specs = re.findall(r"%\*?\d*(\[|[a-zA-Z])", args[1])
            if not any(x in ("s", "c", "[") for x in specs):
                self.bind(ins.dst, None)                 # sscanf($x, "foo %d"): numbers
                self.consts.pop(ins.dst, None)
                return True
        return False

    def filter_input(self, ins: il.Call, m: str):
        """filter_input(INPUT_GET, "k", FILTER_...) and filter_input_array(INPUT_GET, [k => FILTER_...]):
        request data, through the filter it names (none given: FILTER_DEFAULT, which is raw)."""
        kind = self.const_name(ins.args[0]) or ""
        if kind.upper() in ("INPUT_ENV", "INPUT_SESSION") and not self.p.local_sources or self.summary_mode:
            self.bind(ins.dst, None)
            return
        t = Taint(f"HTTP request data ({m}())", (self.ts(ins.node, f"source: HTTP request data ({m}())"),))
        spec = ins.args[2] if m == "filter_input" and len(ins.args) > 2 else (ins.args[1] if m == "filter_input_array"
                                                                             and len(ins.args) > 1 else None)
        cats = self._filter_spec(spec, 0) if spec is not None else None
        if cats:
            t = t.sanitize(cats, (f"{m}() with a filter", self.m.path, ins.line))
        self.bind(ins.dst, t)
        self.consts.pop(ins.dst, None)

    def _filter_spec(self, op, depth):
        """The categories a filter definition makes safe: a FILTER_ constant, an options array
        (['filter' => FILTER_...]) or, for filter_input_array, every key's filter (all must agree)."""
        if depth > 3:
            return None
        name = self.const_name(op)
        if name:
            return set(FILTERS.get(name.lower(), ()))
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if isinstance(d, il.Build) and d.kind == "dict":
            n = self.fn.dict_sizes.get(op.name) or 0
            keys, vals = [self.cval(k) for k in d.parts[:n]], d.parts[n:]
            if "filter" in keys:
                return self._filter_spec(vals[keys.index("filter")], depth + 1)
            sets = [self._filter_spec(v, depth + 1) for v in vals]
            if sets and all(x is not None for x in sets):
                return set.intersection(*[set(x) for x in sets])
        return None

    def preg_replace(self, ins: il.Call) -> bool:
        """preg_replace('/[^a-z0-9]/', '', $x): what remains is letters and digits."""
        pat, rep = self.cval(ins.args[0]), self.cval(ins.args[1])
        if not isinstance(pat, str) or rep != "":
            return False
        m = re.fullmatch(r"(.)\[\^([^\]]*)\]([+*]?)\1([a-zA-Z]*)", pat)
        w = re.fullmatch(r"(.)(?:\\W|\[\\W\])([+*]?)\1([a-zA-Z]*)", pat)
        if w:
            kept = set(SAFE_CHARS)                      # /\W/: everything but word characters goes
        elif not m:
            return False
        else:
            kept = _class_chars(m.group(2), "i" in m.group(4))
        if kept is None:
            return False
        t = self.deep(ins.args[2])
        if t is not None:
            t = t.step(self.ts(ins.node, "through preg_replace()"))
            if kept <= SAFE_CHARS:
                t = t.sanitize(ALL_SAFE, ("preg_replace() keeping only safe characters", self.m.path, ins.line))
        self.bind(ins.dst, t)
        self.consts.pop(ins.dst, None)
        return True

    def const_name(self, op) -> Optional[str]:
        if isinstance(op, il.Var) and op.name.startswith("#const:"):
            return op.name[7:].rsplit("\\", 1)[-1]
        return None

    def cval(self, op):
        v = super().cval(op)
        if v is _NO and isinstance(op, il.Var) and op.name.startswith("#const:"):
            return {"php_eol": "\n", "true": True, "false": False, "null": None,
                    "directory_separator": "/"}.get(op.name[7:].rsplit("\\", 1)[-1], _NO)
        return v

    # -- checks ------------------------------------------------------------------------------

    def slot_of(self, op) -> Optional[str]:
        """The env key of a constant-keyed element (``$octet[0]``), so that a check on it
        applies to that element only; None for anything else."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        if not isinstance(d, il.LoadSub) or not isinstance(d.obj, il.Var) or d.obj.is_temp:
            return None
        if d.obj.name in self.p.model.superglobals:
            return None
        key, path = self.cval(d.index), self.slot_path(d.obj)
        if path is None or isinstance(key, bool) or not isinstance(key, (int, str)):
            return None
        return key_name(path, (key,))

    def guard_facts(self, cond, good: bool = True):
        out = list(super().guard_facts(cond, good))
        if not isinstance(cond, il.Var) or not cond.is_temp:
            return out
        d = self.fn.defs.get(cond.name)
        if isinstance(d, il.Compare) and len(d.ops) == 1 and d.ops[0] in ("==", "!="):
            # gettype($x) == "integer": $x is a number on the side where that holds
            for call, lit in ((d.operands[0], d.operands[1]), (d.operands[1], d.operands[0])):
                g = self.fn.defs.get(call.name) if isinstance(call, il.Var) and call.is_temp else None
                if isinstance(g, il.Call) and (g.method or "").lower() == "gettype" and g.args and \
                        self.cval(lit) in ("integer", "double", "boolean", "NULL"):
                    var = self.root(g.args[0])
                    if var:
                        return out + [(d.ops[0] == "==", var, ("sanitize", ALL_SAFE))]
        if isinstance(d, il.Compare) and len(d.ops) == 1 and d.ops[0] in ("==", "!=", ">", ">="):
            # preg_match(...) == 1, in_array(...) === true, filter_var(...) !== false
            a, b = d.operands
            for call, lit in ((a, b), (b, a)):
                c = self.cval(lit)
                if c is _NO or not isinstance(call, il.Var) or not call.is_temp or \
                        not isinstance(self.fn.defs.get(call.name), il.Call):
                    continue
                truthy = bool(c) if d.ops[0] in ("==", "!=") else (d.ops[0] == ">=" and bool(c)) or \
                    (d.ops[0] == ">" and c == 0)
                same = truthy if d.ops[0] in ("==", ">", ">=") else not truthy
                out += [(side if same else not side, v, f) for side, v, f in self.guard_facts(call, good)]
                break
            return out
        if not isinstance(d, il.Call) or d.receiver is not None:
            return out
        m = (d.method or "").lower()
        var = self.root(d.args[1]) if m in ("preg_match", "preg_match_all", "fnmatch") and len(d.args) >= 2 else \
            (self.root(d.args[0]) if d.args else None)
        if not var and d.args and (m in TYPE_CHECKS or m == "filter_var"):
            var = self.slot_of(d.args[0])  # is_numeric($octet[0]): that element
        if not var:
            return out
        if m == "in_array" and len(d.args) >= 2 and self.val(d.args[1]) is None:
            out.append((True, var, ("clean", None)))         # in_array($x, ['a', 'b']) / ($x, $allowed)
        elif m == "array_key_exists" and len(d.args) >= 2:
            pass
        elif m in TYPE_CHECKS:
            out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "fnmatch" and len(d.args) >= 2:
            pat = self.cval(d.args[0])                       # fnmatch("literal", $x): $x is that literal
            var = self.root(d.args[1])
            if var and isinstance(pat, str) and pat and set(pat) <= SAFE_CHARS:
                out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "preg_match_all" and len(d.args) >= 2:
            pat = self.cval(d.args[0])
            allowed = allowed_chars(pat) if isinstance(pat, str) else None
            var = self.root(d.args[1])
            if var and allowed is not None and allowed <= SAFE_CHARS:
                out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "preg_match" and len(d.args) >= 2:
            pat = self.cval(d.args[0])
            allowed = allowed_chars(pat) if isinstance(pat, str) else None
            if allowed is not None and allowed <= SAFE_CHARS:
                out.append((True, var, ("sanitize", ALL_SAFE)))
        elif m == "filter_var" and len(d.args) >= 2:
            cats = FILTERS.get(self.const_name(d.args[1]) or "")
            if cats:
                out.append((True, var, ("sanitize", cats)))
        return out


def _leading_int(s: str) -> int:
    m = re.match(r"\s*([+-]?\d+)", s)
    return int(m.group(1)) if m else 0


def _class_chars(body: str, icase: bool) -> Optional[set]:
    """The characters of a regex character class body (``a-z0-9_``), or None if it uses
    anything but ranges, literals and the escapes \\d \\w."""
    out, i = set(), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            e = body[i + 1]
            if e == "d":
                out |= set("0123456789")
            elif e == "w":
                out |= SAFE_CHARS
            elif e in "sSDWbB":
                return None
            else:
                out.add(e)
            i += 2
            continue
        if i + 2 < len(body) and body[i + 1] == "-":
            lo, hi = c, body[i + 2]
            if ord(lo) > ord(hi):
                return None
            out |= {chr(x) for x in range(ord(lo), ord(hi) + 1)}
            i += 3
            continue
        out.add(c)
        i += 1
    if icase:
        out |= {c.swapcase() for c in out}
    return out


def _in_js_string(js: str) -> bool:
    """Whether the end of a piece of JavaScript is inside a string literal."""
    state, prev = None, ""
    for ch in js[js.find(">") + 1:]:
        if state is None and ch in "'\"`":
            state = ch
        elif state == ch and prev != "\\":
            state = None
        prev = ch if not (prev == "\\" and ch == "\\") else ""
    return state is not None

