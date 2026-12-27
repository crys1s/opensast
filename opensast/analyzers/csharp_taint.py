"""C# taint engine (the only C# engine): tree-sitter parse, IL, the v2 solver.

This is the Java engine (``java_taint``) with C#'s meaning:

* **Names.** Types resolve through the enclosing namespaces, ``using`` namespace imports and
  aliases, nested classes, C#'s predefined names (``string`` is ``System.String``) and the
  types the packs know. A class name defined in several places resolves to the definition
  nearest the file that uses it.
* **Properties** are members like methods: ``Request.QueryString`` can be a source,
  ``cmd.CommandText = sql`` a sink, ``process.StartInfo`` has a type, and a project
  property with a getter body is summarised like a method. Members inherited from a
  library base class (``Request`` in a WebForms ``Page`` or an MVC ``Controller``) are
  typed from the packs.
* **Entry points.** ``Main(string[] args)``'s arguments are a local source
  (``--local-sources``); parameters of ASP.NET MVC / Web API controller actions and
  parameters bound with ``[FromQuery]``, ``[FromBody]`` and the like are request data.

The packs are in ``opensast/packs/csharp`` (``language = "csharp"``), built from GitHub
CodeQL's C# models and libraries (MIT licence).
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from ..ir import il
from ..ir import lower_csharp
from ..ir.lower_java import JavaClass, JavaMethod, JavaUnit, text
from .. import rules
from ..models import Confidence, Finding, TraceStep
from .java_taint import JavaFunctionAnalysis, JavaProject
from .python_analyzer import Taint

CONTROLLER_BASES = ("Microsoft.AspNetCore.Mvc.ControllerBase", "Microsoft.AspNetCore.Mvc.Controller",
                    "System.Web.Mvc.Controller", "System.Web.Http.ApiController", "System.Web.Mvc.ControllerBase")
NOT_ACTIONS = ("NonAction", "NonActionAttribute")
SIMPLE_PARAM_TYPES = {"System.String", "System.Object", "System.String[]"}


DESKTOP = re.compile(r"System\.Windows\b|Avalonia\b|Microsoft\.(?:UI\.Xaml|Maui)\b|Terminal\.Gui\b")
PARAMETER_BAGS = {"DynamicParameters"}                # Dapper.DynamicParameters, by simple name


# static classes of extension methods that the packs model under their own name
EXTENSION_TYPES = {"Dapper.SqlMapper"}


def extension_sinks(model) -> Dict[str, List[str]]:
    """method -> sink types that are static extension classes (named ...Extensions, or listed in
    EXTENSION_TYPES) and whose sinks of that method leave argument 0 (the extended object,
    ``this IDbConnection cnn``) alone. An instance method such as IHeaderDictionary.Add(key, value)
    also leaves argument 0 alone, so the class has to be known to hold extensions."""
    out: Dict[str, List[str]] = {}
    for (t, m), sinks in model.sinks.items():
        if not (t in EXTENSION_TYPES or t.rsplit(".", 1)[-1].endswith("Extensions")):
            continue
        if sinks and all(s.args != "all" and 0 not in s.args for s in sinks):
            out.setdefault(m, []).append(t)
    return {m: sorted(ts) for m, ts in out.items()}


class CSharpProject(JavaProject):
    LANG = "csharp"
    PRIMITIVES = {"var", "void"}
    LIST_TYPES = {"System.Collections.Generic.List", "System.Collections.Generic.IList",
                  "System.Collections.Generic.ICollection", "System.Collections.ArrayList",
                  "System.Collections.Generic.LinkedList", "System.Collections.ObjectModel.Collection"}
    MAP_TYPES = {"System.Collections.Generic.Dictionary", "System.Collections.Generic.IDictionary",
                 "System.Collections.Hashtable", "System.Collections.Concurrent.ConcurrentDictionary",
                 "System.Collections.Generic.SortedDictionary", "System.Collections.Specialized.NameValueCollection"}
    NUMERIC_TYPES = lower_csharp.NUMERIC
    NORMALISING = ("GetFullPath",)
    STRING_TYPE = "System.String"
    OBJECT_TYPE = "System.Object"
    PROPERTIES_TYPE = "System.Configuration.ConfigurationManager.AppSettings"   # (no .properties files in C#)
    EQUALS = ("Equals",)
    CONTAINS = ("Contains",)
    STRING_RESULTS = ("ToString", "Substring", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToUpper",
                      "ToLowerInvariant", "ToUpperInvariant", "Replace", "Format", "Join", "Concat", "Insert",
                      "Remove", "PadLeft", "PadRight", "Normalize", "ReadToEnd", "ReadLine")
    SPEC_EXT = ".cs"

    @property
    def extension_sinks(self) -> Dict[str, List[str]]:
        if getattr(self, "_extension_sinks", None) is None:
            self._extension_sinks = extension_sinks(self.model)
        return self._extension_sinks

    parse = staticmethod(lower_csharp.parse_unit)
    has_body = staticmethod(lower_csharp.has_body)

    # -- names -------------------------------------------------------------------------------

    COOKIE_TYPES = ("System.Web.HttpCookie", "Microsoft.Net.Http.Headers.SetCookieHeaderValue")

    def analyze(self):
        out = super().analyze()
        seen = {(f.rule.id, f.file, f.line) for f in out}
        for f in self.insecure_cookies():
            if (f.rule.id, f.file, f.line) not in seen:
                out.append(f)
        return out

    def insecure_cookies(self):
        """``new HttpCookie(...)`` added to the response (``Cookies.Add``, ``AppendCookie``,
        ``SetCookie``) in a method that never sets its ``Secure`` flag to true."""
        rule = rules.get("SAST-CONF-004")
        for m in self.methods():
            try:
                fn, types = m.fn, self.method_types(m)
            except Exception:                            # noqa: BLE001 - reported by the taint pass
                continue
            cookies, secured = set(), set()
            for ins in fn.instructions():
                if isinstance(ins, il.Assign) and isinstance(ins.src, il.Var) and \
                        (types.get(ins.src.name) or "").rsplit(".", 1)[-1] in ("HttpCookie", "SetCookieHeaderValue"):
                    d = fn.defs.get(ins.src.name)
                    if isinstance(d, il.Call) and d.new:
                        cookies.add(ins.dst)
                elif isinstance(ins, il.StoreAttr) and ins.attr == "Secure" and isinstance(ins.obj, il.Var) and \
                        not (isinstance(ins.src, il.Const) and ins.src.value is False):
                    secured.add(ins.obj.name)
            if not cookies - secured:
                continue
            unit = self.unit_of[id(m.cls)]
            for ins in fn.instructions():
                if isinstance(ins, il.Call) and ins.method in ("Add", "AppendCookie", "SetCookie", "Set") and \
                        ins.args and isinstance(ins.args[0], il.Var) and ins.args[0].name in cookies - secured:
                    line = ins.node.lineno if ins.node is not None else 1
                    snippet = unit.lines[line - 1].strip() if 0 < line <= len(unit.lines) else ""
                    yield Finding(rule, unit.path, line, getattr(ins.node, "col_offset", 0) + 1,
                                  f"Cookie '{ins.args[0].name}' is sent without the Secure flag; set "
                                  f"{ins.args[0].name}.Secure = true (and HttpOnly).", snippet, rule.severity,
                                  Confidence.MEDIUM)

    def _known(self, name: str) -> bool:
        return name in self.classes or name in self.model.known_types or name in self._impls

    def _resolve(self, unit: JavaUnit, cls: Optional[JavaClass], name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        name = name.replace("global::", "")
        if name.endswith("[]"):
            inner = self.resolve(unit, cls, name[:-2])
            return inner + "[]" if inner else None
        if name in self.PRIMITIVES:
            return name
        name = lower_csharp.PREDEFINED.get(name, name)
        head, _, rest = name.partition(".")
        if head in unit.aliases:                         # using Sql = System.Data.SqlClient
            name = unit.aliases[head] + ("." + rest if rest else "")
            head, _, rest = name.partition(".")
        c = cls
        while c is not None:                             # nested classes of the enclosing classes
            if f"{c.fqn}.{name}" in self.classes:
                return f"{c.fqn}.{name}"
            c = c.outer
        ns = cls.namespace if cls is not None else ""
        while True:                                      # N.M.X, then N.X, then X
            cand = f"{ns}.{name}" if ns else name
            if self._known(cand):
                return cand
            if not ns:
                break
            ns = ns.rpartition(".")[0]
        for w in unit.wildcards:                         # using System.Data.SqlClient;
            cand = f"{w}.{name}"
            if self._known(cand):
                return cand
        for w in IMPLICIT_USINGS:                        # .NET 6+ SDK global usings
            cand = f"{w}.{name}"
            if self._known(cand):
                return cand
        if rest:                                         # Outer.Inner through a using
            outer = self.resolve(unit, cls, head)
            if outer and outer != head and self._known(f"{outer}.{rest}"):
                return f"{outer}.{rest}"
        own = next((k for k in unit.classes if k.name == name), None)
        if own is not None:                              # a class of the caller's own file
            return own.fqn
        found = self.by_simple.get(name, [])
        if found:
            best = max(found, key=lambda k: len(_common(self.unit_of[id(k)].path, unit.path)))
            return best.fqn
        known = self.known_simple(name)
        if known and known.startswith("System.Web.") and any(DESKTOP.match(w) for w in unit.wildcards) and \
                not any(w.startswith("System.Web") for w in unit.wildcards):
            return name                                  # a TextBox of Windows Forms or WPF, not of a web page
        return known or name

    def static_class(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        if not isinstance(op, il.Var) or op.name in types:
            return None
        unit = self.unit_of[id(m.cls)]
        if op.is_temp:
            d = m.fn.defs.get(op.name)
            if isinstance(d, il.LoadAttr) and d.path and not self._is_value(m, d.path.split(".")[0], types):
                r = self.resolve(unit, m.cls, d.path)
                return r if r and self._known(r) else None
            return None
        if self._is_value(m, op.name, types) or self.inherited_type(m, op.name):
            return None
        r = self.resolve(unit, m.cls, op.name)
        return r if r and self._known(r) else None

    def inherited_type(self, m: JavaMethod, name: str) -> Optional[str]:
        """The type of a member inherited from a library base class (``Request`` in a Page)."""
        for anc in self.class_ancestors(m.cls):
            r = self.model.returns.get((anc, name))
            if r:
                return r
        return None

    def receiver_type(self, m: JavaMethod, op, types: Dict[str, str]) -> Optional[str]:
        t = super().receiver_type(m, op, types)
        if t is None and isinstance(op, il.Var) and not op.is_temp and op.name not in m.fn.decl_types:
            t = self.inherited_type(m, op.name)
        return t

    # -- entry points ------------------------------------------------------------------------

    def param_env(self, m: JavaMethod) -> Dict[str, Taint]:
        env: Dict[str, Taint] = {}
        path = self.unit_of[id(m.cls)].path
        node = m.node
        line = node.start_point[0] + 1 if node is not None else 1
        if m.name == "Main" and m.is_static and m.params and self.local_sources:
            label = "command-line argument (Main(string[] args))"
            env[m.params[0][0]] = Taint(label, (TraceStep(path, line, 1, f"source: {label}"),))
        for actual, p, ptype, route in getattr(m.fn, "lambda_params", ()):
            label = self.bound_label(m, p, ptype, f"minimal API {route} parameter '{actual.split('@')[0]}'", route)
            if label:
                env[actual] = Taint(label, (TraceStep(path, p.start_point[0] + 1, p.start_point[1] + 1,
                                                      f"source: {label}"),))
        if node is None or node.type != "method_declaration":
            return env
        attrs = _attributes(node)
        is_action = "public" in _mods(node) and "static" not in _mods(node) and \
            not any(a in NOT_ACTIONS for a in attrs) and \
            any(b in self.class_ancestors(m.cls) for b in CONTROLLER_BASES)
        ps = node.child_by_field_name("parameters")
        for p in (ps.named_children if ps is not None else []):
            if p.type != "parameter":
                continue
            pname = text(p.child_by_field_name("name"))
            label = None
            for a in _attributes(p):
                lab = self.model.param_sources.get(a) or self.model.param_sources.get(a.replace("Attribute", ""))
                if lab:
                    label = lab.replace("{param}", pname).replace("{annotation}", a)
            if label is None and is_action:
                ptype = self.resolve(self.unit_of[id(m.cls)], m.cls,
                                     lower_csharp.type_name(p.child_by_field_name("type")))
                own = self.class_for((ptype or "").rstrip("?"))
                if ptype not in self.NUMERIC_TYPES and not _not_bound(ptype) and (own is None or own.kind != "enum"):
                    label = f"HTTP request data (action parameter '{pname}')"
            if label:
                env[pname] = Taint(label, (TraceStep(path, p.start_point[0] + 1, p.start_point[1] + 1,
                                                     f"source: {label}"),))
        return env

    def bound_label(self, m: JavaMethod, p, written: str, what: str, route: str) -> Optional[str]:
        """A minimal API handler parameter the framework binds from the request: one with a
        [From*] attribute, a string, or (for a route with a body) a complex type that is not a
        service the container supplies."""
        attrs = _attributes(p) if p.type == "parameter" else []
        if any(a.replace("Attribute", "") in ("FromServices", "FromKeyedServices", "AsParameters__never") for a in attrs):
            return None
        ptype = self.resolve(self.unit_of[id(m.cls)], m.cls, written) if written != "var" else None
        if ptype in self.NUMERIC_TYPES or _not_bound(ptype):
            return None
        for a in attrs:
            lab = self.model.param_sources.get(a) or self.model.param_sources.get(a.replace("Attribute", ""))
            if lab:
                return lab.replace("{param}", what).replace("{annotation}", a)
        simple = (ptype or written).rsplit(".", 1)[-1]
        if simple in ("String", "string", "String[]", "string[]", "StringValues", "IFormFile", "IFormFileCollection",
                      "IFormCollection"):
            return f"HTTP request data ({what})"
        if written == "var" or simple in SERVICE_TYPES or simple.endswith(SERVICE_SUFFIXES) or \
                (len(simple) > 1 and simple[0] == "I" and simple[1].isupper()):
            return None
        if route in ("MapPost", "MapPut", "MapPatch") and simple[:1].isupper():
            return f"HTTP request body ({what})"
        return None

    def analysis(self, m: JavaMethod, env, summary_mode: bool) -> "CSharpFunctionAnalysis":
        return CSharpFunctionAnalysis(self, m, env, summary_mode)


class CSharpFunctionAnalysis(JavaFunctionAnalysis):
    # ASP.NET Identity answers with fixed texts: the code or password it was given is not in the IdentityResult
    IDENTITY = {"ConfirmEmailAsync", "ConfirmPhoneNumberAsync", "ResetPasswordAsync", "ChangePasswordAsync", "CheckPasswordAsync",
                "VerifyUserTokenAsync", "VerifyTwoFactorTokenAsync", "RedeemTwoFactorRecoveryCodeAsync"}

    def is_stream(self, op) -> bool:
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) else None
        while isinstance(d, il.Assign) and isinstance(d.src, il.Var):
            d = self.fn.defs.get(d.src.name)
        return isinstance(d, il.LoadAttr) and d.attr in ("Body", "InputStream") and isinstance(d.obj, il.Var) and \
            (self.p.receiver_type(self.method, d.obj, self.types) or "").rsplit(".", 1)[-1] in (
                "HttpRequest", "HttpRequestBase", "HttpRequestWrapper", "HttpListenerRequest")

    def library_call(self, ins: il.Call, receiver_t, arg_t):
        if ins.method in self.IDENTITY and ins.receiver is not None:
            return None
        if ins.method in UNTYPED_SQL and arg_t and arg_t[0] is not None and \
                not self.p.receiver_type(self.method, ins.receiver, self.types):
            t = arg_t[0]
            if "sql" not in t.sanitized and self.accepts("sql", t):
                self.sink_reached(t, "sql", f"{ins.method}()", ins.node)
        if ins.receiver is not None and ins.method in self.p.extension_sinks:
            self.extension_call(ins, receiver_t, arg_t)
        return super().library_call(ins, receiver_t, arg_t)

    def model_sinks(self, ancestors, member: str, arg_t, node, rt, ops=None):
        if ops:
            arg_t = [None if i < len(ops) and self.parameter_bag(ops[i]) else t for i, t in enumerate(arg_t)]
        if member == "<init>" and rt in ("System.IO.StreamReader", "System.IO.StreamWriter") and ops and arg_t and \
                arg_t[0] is not None and self.is_stream(ops[0]):
            arg_t = [None] + list(arg_t[1:])                 # new StreamReader(Request.Body): the bytes, not a file name
        return super().model_sinks(ancestors, member, arg_t, node, rt, ops)

    def parameter_bag(self, op) -> bool:
        """An anonymous object (``new { name }``) or a ``DynamicParameters``: values bound as query
        parameters, never the text a sink interprets."""
        if not isinstance(op, il.Var):
            return False
        if op.is_temp and self.fn.temp_types.get(op.name) == "<anonymous>":
            return True
        return (self.types.get(op.name) or "").rsplit(".", 1)[-1] in PARAMETER_BAGS   # unresolved when Dapper is not in the project

    def extension_call(self, ins: il.Call, receiver_t, arg_t):
        """``conn.QueryFirstAsync(sql)`` is ``SqlMapper.QueryFirstAsync(conn, sql)`` when the file
        imports the extension's namespace (``using Dapper;``): the receiver is argument 0. A call on
        a class name (a static call) is matched as it is written."""
        if self.p.static_class(self.method, ins.receiver, self.types):
            return
        unit = self.p.unit_of[id(self.method.cls)]
        imported = set(unit.wildcards) | set(IMPLICIT_USINGS)
        for t in self.p.extension_sinks[ins.method]:
            if t.rsplit(".", 1)[0] in imported:
                self.model_sinks([t], ins.method, [receiver_t, *arg_t], ins.node, t, [ins.receiver, *ins.args])
                return

    pure_methods = dict(JavaFunctionAnalysis.pure_methods)
    pure_methods.update({
        "Substring": lambda r: (lambda a, b=None: r[a:a + b] if b is not None else r[a:]),
        "ToUpper": lambda r: (lambda: r.upper()), "ToLower": lambda r: (lambda: r.lower()),
        "ToUpperInvariant": lambda r: (lambda: r.upper()), "ToLowerInvariant": lambda r: (lambda: r.lower()),
        "Trim": lambda r: (lambda *a: r.strip(*a)), "Contains": lambda r: (lambda x: x in r),
        "StartsWith": lambda r: (lambda x, *a: r.startswith(x)), "EndsWith": lambda r: (lambda x, *a: r.endswith(x)),
        "IndexOf": lambda r: (lambda x, *a: r.find(x)), "Equals": lambda r: (lambda x, *a: r == x),
        "Replace": lambda r: (lambda a, b: r.replace(a, b)), "ToString": lambda r: (lambda *a: r),
    })

    def container_call(self, ins: il.Call, arg_t):
        """C# collections: ``Add``/``Insert``/``RemoveAt`` on lists, ``Add(k, v)`` on dictionaries."""
        if ins.receiver is None or not ins.method or id(ins) in self.p.cg.calls:
            return False, None
        path = self.slot_path(ins.receiver)
        if not path:
            return False, None
        m, n = ins.method, len(ins.args)
        rt = self.p.receiver_type(self.method, ins.receiver, self.types)
        if m in ("Add", "Insert", "RemoveAt", "TryGetValue") and rt and rt not in self.p.LIST_TYPES and \
                rt not in self.p.MAP_TYPES and (rt in self.p.model.known_types or rt in self.p.classes):
            return False, None                   # Response.Headers.Add(...) is a sink, not a dictionary
        is_list = (path + "#len") in self.consts
        mapping = None
        if m == "Add" and is_list and n == 1:
            mapping = ("add", ins.args)
        elif m == "Add" and n == 2:
            mapping = ("put", ins.args)
        elif m == "Insert" and is_list and n == 2:
            mapping = ("add", ins.args)
        elif m == "RemoveAt" and is_list and n == 1:
            mapping = ("remove", ins.args)
        elif m in ("TryGetValue",):
            mapping = ("get", ins.args[:1])
        elif m == "Serialize" and n == 2:               # formatter.Serialize(stream, value): the stream holds it
            target = self.slot_path(ins.args[0])
            if target and arg_t[1] is not None:
                self.env[target] = merge_into(self.env.get(target),
                                              arg_t[1].step(self.ts(ins.node, f"serialised into {target}")))
            return False, None
        elif m in ("AddRange", "Push", "Enqueue", "Append", "AppendLine", "AppendFormat", "AddLast", "AddFirst",
                   "AddAfter", "AddBefore"):
            if m.startswith("Append"):                   # StringBuilder: the receiver gets the text
                kept = merge_into(*arg_t)
                if kept is not None:
                    self.env[path] = merge_into(self.env.get(path), kept.step(self.ts(ins.node, f"appended to {path}")))
                return False, None
            mapping = ("addAll", ins.args)
        if mapping is None:
            return super().container_call(ins, arg_t)
        ins2 = il.Call(ins.dst, ins.name, tuple(mapping[1]), receiver=ins.receiver, method=mapping[0], new=False)
        ins2.node = ins.node
        return super().container_call(ins2, arg_t[:len(mapping[1])])


def merge_into(*taints):
    from .python_analyzer import merge
    return merge(*taints)


def _common(a: str, b: str) -> str:
    import os
    return os.path.commonprefix([a, b])


# The global usings the .NET 6+ SDKs add to every file (Microsoft.NET.Sdk and Microsoft.NET.Sdk.Web).
IMPLICIT_USINGS = ("System", "System.IO", "System.Linq", "System.Net.Http", "System.Threading.Tasks",
                   "Microsoft.AspNetCore.Builder", "Microsoft.AspNetCore.Hosting", "Microsoft.AspNetCore.Http",
                   "Microsoft.AspNetCore.Routing", "Microsoft.Extensions.Configuration",
                   "Microsoft.Extensions.DependencyInjection", "Microsoft.Extensions.Hosting",
                   "Microsoft.Extensions.Logging")
# Methods distinctive enough to be a SQL sink on a receiver whose type is not known (a DbContext
# defined outside the scanned folder): Entity Framework Core's raw SQL entry points.
UNTYPED_SQL = {"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw"}

# Minimal API parameters the container or the framework supplies, never the client.
SERVICE_TYPES = {"HttpContext", "HttpRequest", "HttpResponse", "ClaimsPrincipal", "CancellationToken", "LinkGenerator",
                 "IServiceProvider", "WebApplication", "Stream", "PipeReader"}
SERVICE_SUFFIXES = ("Db", "DbContext", "Context", "Service", "Services", "Repository", "Repo", "Logger", "Factory",
                    "Options", "Client", "Manager", "Provider", "Store", "Handler", "Cache", "Settings", "Configuration")


def _not_bound(ptype: Optional[str]) -> bool:
    """Action parameters the framework supplies rather than binds from the request."""
    simple = (ptype or "").rsplit(".", 1)[-1]
    return simple.endswith("Exception") or simple in ("CancellationToken", "HttpContext", "ILogger",
                                                       "IFormFile__never")


def _mods(n) -> str:
    return " ".join(text(c) for c in n.named_children if c.type == "modifier")


def _attributes(n) -> List[str]:
    """Attribute names on a declaration or parameter: ``[FromQuery]`` -> ``FromQuery``."""
    out = []
    for al in n.named_children:
        if al.type != "attribute_list":
            continue
        for a in al.named_children:
            if a.type == "attribute":
                nm = a.child_by_field_name("name")
                if nm is not None:
                    out.append(text(nm).rsplit(".", 1)[-1])
    return out
