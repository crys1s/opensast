# Model packs

A model pack tells an engine what is a **source** (untrusted input), a **sink** (a
dangerous use), a **sanitiser** (a function that makes a value safe) and a **propagator**
(a function that passes a value through). Packs are TOML files. You can add your own
without touching engine code: a framework OpenSAST does not know yet, or your project's own
helpers.

```bash
opensast packs                          # list the built-in packs
opensast packs --models my-packs/ -v    # validate yours and list every entry
opensast scan . --models my-packs/      # scan with the built-in packs plus yours
opensast scan . --models a.toml --no-builtin-models   # test one pack on its own
```

Packs in `opensast/packs/coverage/` load only with `--profile coverage`. They hold sources that are
too broad for the default scan, such as environment variables and file contents, and their
findings are reported in the coverage tier.

The built-in packs are in `opensast/packs/python/`, one per library or framework:

| Pack | Covers |
|---|---|
| `stdlib.toml` | OS commands, `eval`, `pickle`, files, sockets, logging, `http.server`, local input (`input()`, `sys.argv`) |
| `flask.toml` | request data, responses, redirects, `send_file`, views that return HTML, `session` stores |
| `django.toml` | request data, raw SQL, responses, redirects, `request.session` stores |
| `starlette.toml`, `aiohttp.toml`, `web-other.toml` | other web frameworks |
| `http-clients.toml` | requests, httpx, urllib (SSRF) |
| `templates.toml` | Jinja2, Mako, MarkupSafe |
| `ldap.toml` | python-ldap and ldap3 search filters |
| `pymongo.toml` | MongoDB queries |
| `libraries.toml` | SQLAlchemy, pandas, NumPy, PyYAML, pickle-based loaders, bleach, memcache clients |

## A project pack

The most common use: your code has its own escaping helper, and its own wrapper around a
shell command.

```toml
[pack]
name = "myapp"
description = "Helpers in myapp.util"

[[sanitizer]]
name = "myapp.util.clean"          # the full dotted name the code imports
safe_for = ["cmd"]

[[sink]]
name = "myapp.util.run_job"
category = "cmd"
label = "job runner (runs a shell)"
```

A sanitiser declared in a pack wins over what the engine would infer from the function's
code. A sink declared in a pack is reported with its `label`.

## Reference

Every key is checked when the pack loads. A typo, an unknown category or a bad regular
expression stops the scan with the file name and the entry number, because a mistake in a
model would otherwise quietly weaken every scan.

### `[pack]` (required)

| Key | Meaning |
|---|---|
| `name` | required; shown by `opensast packs` and recorded on each sink |
| `language` | `"python"` (the default; the only one so far) |
| `description` | one line |
| `web_modules` | top-level packages that mark a module as web code, e.g. `["flask"]`. In web code a variable named `req` is taken for the incoming request |

### `[request]`: the incoming request object

| Key | Meaning |
|---|---|
| `objects` | variable names that hold the request, e.g. `["request", "req"]` |
| `attrs` | attributes of it that carry user data, e.g. `["args", "form", "cookies"]` |
| `calls` | methods of `request` that return user data, e.g. aiohttp's `["post", "read"]` |
| `handler_attrs` | attributes of `self` that are input inside `do_GET`/`do_POST` methods (`http.server`) |

### `[routes]`

| Key | Meaning |
|---|---|
| `decorators` | last part of a decorator that makes a function an HTTP handler (`route`, `get`, ...); its parameters are then untrusted |
| `returns_html` | `true` if a string returned from a view is the HTML response body (Flask). Needs `web_modules` |
| `response_calls` | calls that return a response object, so returning one is not returning an HTML string |

### `[[source]]`: local input and model output

Web input is modelled in `[request]`. These are for local input, which only counts with
`--local-sources`, and for language-model output, which always counts.

| Key | Meaning |
|---|---|
| `call` or `attr` | e.g. `call = "input"` or `attr = "sys.argv"` |
| `label` | required: how findings describe the source |
| `threat` | `"local"` (default: only with `--local-sources`) or `"model"`: the call's result is what a language model returned, untrusted whatever the prompt was (a `call` only). `opensast/packs/python/llm.toml` lists the OpenAI, Anthropic, Bedrock, Google, Mistral, Ollama and LiteLLM calls |

### `[[sink]]`

| Key | Meaning |
|---|---|
| `name` / `names` | dotted calls after import aliases are resolved, e.g. `"subprocess.run"` |
| `method` / `methods` | method names on any object, e.g. `"execute"` for `cursor.execute(...)` |
| `category` | required: the kind of bug, which picks the rule (below) |
| `args` | dangerous argument positions; default `[0]` |
| `kwargs` | dangerous keyword arguments |
| `condition` | an extra check built into the engine (below) |
| `receiver` | regular expression the receiver's dotted name must match, e.g. `'(?:^\|\.)conn\w*$'`. Use it for common method names |
| `requires_import` | the module must import one of these packages, e.g. `["ldap3"]` |
| `label` | how findings describe the sink |

Conditions: `subprocess` (only the program name matters unless `shell=True`), `yaml_unsafe`
(only without a safe `Loader`), `receiver` (the object the method is called on is the
dangerous value, as in `path.read_text()`), `numeric` (only an attacker-chosen number is
dangerous), `markup` (the argument is built by concatenation or formatting around `<`, as XML
markup is), and `logger`, `memcache`, `socket`, `mongo`, which check that the receiver
looks like that kind of object.

### `[[store_sink]]`: dangerous subscript assignments

| Key | Meaning |
|---|---|
| `target` | last name of the container, e.g. `"session"` matches `session[...]`, `flask.session[...]` and `request.session[...]` |
| `category` | required |
| `key`, `value` | whether a tainted key or value is dangerous; both default to `true` |
| `requires_import`, `label` | as for sinks |

Only values that reach the store directly (through assignments and string operations)
count. A value looked up from a database with the user's input is derived from it, and
storing it is the normal case.

### `[[sanitizer]]`

| Key | Meaning |
|---|---|
| `name` / `names` | dotted calls |
| `safe_for` | a list of categories, or `"all"` for calls that turn the value into a non-string (`int`, `uuid.UUID`) |
| `numeric` | with `safe_for = "all"`: the result is still an attacker-chosen number, so size and delay sinks still count |

### `[propagators]`

| Key | Meaning |
|---|---|
| `calls`, `methods` | known string and path operations. Taint passes through them at full confidence; any other call passes it on at lower confidence |

### Categories

Each category is reported by one rule (`opensast rules` lists them):

| Category | Rule | | Category | Rule |
|---|---|---|---|---|
| `sql` | SQL injection | | `ssrf` | server-side request forgery |
| `nosql` | NoSQL injection | | `redirect` | open redirect |
| `cmd` | OS command injection | | `ldap` | LDAP injection |
| `code` | code injection (`eval`) | | `xpath` | XPath injection |
| `ssti` | template injection | | `header` | HTTP header / response splitting |
| `xss` | cross-site scripting | | `session` | trust boundary violation (CWE-501) |
| `path` | path traversal | | `log` | log injection |
| `deser` | unsafe deserialisation | | `regex` | regular-expression DoS |
| `fmt` | format string | | `weakrand` | predictable random value used as a secret (CWE-338) |
| `xxe` | XML external entities (JavaScript: libxmljs with `noent`) | | | |
| | | | `dest`, `mail`, `memcache`, `lib`, `dos`, `alloc` | see `opensast rules` |

## Java and C# packs

The Java and C# engines read
packs with `language = "java"` or `language = "csharp"` in `[pack]`; the format is the same.
C# packs are in `opensast/packs/csharp/` (`aspnet`, `ado`, `system`, `lang`). Type names also
resolve through the .NET SDK's implicit global usings (`System`, `System.Linq`,
`Microsoft.AspNetCore.Http` ...), and the handler lambda of a minimal API route
(`app.MapGet("/u", (string id, AppDb db) => ...)`) gets its request-bound parameters as sources:
`[From*]` attributes, strings, and for `MapPost`/`MapPut`/`MapPatch` a complex type that is not a
service (`HttpContext`, `*DbContext`, `*Service`, `I*` interfaces and `[FromServices]` are not). In C# a
property is a member like a method: `methods = ["QueryString"]` on `System.Web.HttpRequest`
is a source when read, `methods = ["CommandText"]` on `System.Data.IDbCommand` a sink when
assigned (argument 0 is the value), `"[]"` names an indexer (`Request["id"]`), and
`[[returns]]` gives a property's type. A `[[source]]` with `local = true` counts only with
`--local-sources` (the console, files, the environment, process output).

Java packs are in `opensast/packs/java/`; list any language's packs with
`opensast packs --language java|csharp|php`. `--models` takes packs of every language
together: each engine loads its own and skips the others. Java models are keyed by **type and method**, and a model for a type applies to its
subtypes, so a sink on `java.sql.Statement.executeQuery` also covers `PreparedStatement` and
`CallableStatement`.

| Pack | Covers |
|---|---|
| `servlet.toml` | request data, cookies, upload parts, Spring `@RequestParam` and friends; the response body, sessions, headers, redirects |
| `jdbc.toml` | JDBC `Statement`/`Connection`, Spring `JdbcTemplate`, JPA `EntityManager`, Hibernate |
| `java-io.toml` | `File`, file streams, `Paths`/`Path`/`Files`, Commons IO |
| `java-lang.toml` | `Runtime.exec`, `ProcessBuilder`; `String`, `StringBuilder`, collections and Base64 propagators |
| `xml-ldap.toml` | XPath, JNDI `DirContext.search` and `lookup` |
| `encoders.toml` | ESAPI, OWASP Java Encoder, Commons Text/Lang, Spring `HtmlUtils`, `URLEncoder`, number parsing |
| `crypto.toml` | weak hash, cipher and mode names (`MessageDigest`, `Cipher`, `KeyGenerator`, ...); `Math.random()`, `ThreadLocalRandom` and Commons random values used as cookie values or secret-named variables |

The entries follow GitHub CodeQL's models-as-data for Java (MIT licence,
`github.com/github/codeql`, `java/ql/lib/ext`), regrouped by library.

```toml
[pack]
name = "acme"
language = "java"

[[source]]                     # a method whose result is untrusted
types = ["com.acme.web.Request"]
methods = ["param", "header"]
label = "Acme request data ({method}())"

[[param_source]]               # parameters with this annotation are untrusted
annotations = ["AcmeParam"]
label = "Acme parameter '{param}'"

[[sink]]
types = ["com.acme.db.Db"]
methods = ["raw"]
args = [0]                     # argument positions, or "all"; "<init>" is a constructor
category = "sql"
label = "Db.{method}()"

[[sanitizer]]
types = ["com.acme.util.Html"]
methods = ["escape"]
safe_for = ["xss"]             # or "all"; numeric = true marks a number parser

[[propagator]]                 # passes taint through at full confidence
types = ["com.acme.util.Text"]
methods = ["wrap"]

[[returns]]                    # the type a call returns, so the next call can be matched
types = ["com.acme.web.Request"]
method = "db"
returns = "com.acme.db.Db"

[subtypes]
"com.acme.db.PooledDb" = ["com.acme.db.Db"]

[[value_check]]                # an argument whose value is known (a literal, a constant, the
types = ["com.acme.crypto.Hasher"]   # branch that runs, a .properties key) is checked
methods = ["create"]
arg = 0
pattern = '(?i)^(MD5|SHA-?1)$'
rule = "SAST-CRYPTO-001"       # any rule from `opensast rules`
message = "Weak hash {value!r}."
confidence = "high"            # high (default), medium or low

[[source]]                     # a source that only matters for some categories
types = ["com.acme.util.Dice"]
methods = ["roll"]
label = "predictable random value (Dice.roll())"
only_for = ["weakrand"]

[[name_sink]]                  # assigning such a value to a variable or field with this name
pattern = '(?i)(token|secret)'
exclude = '(?i)hashed'
category = "weakrand"
label = "a variable named like a secret"
```

A source with `only_for` is reported only by sinks of those categories, and sinks of those
categories report only such sources: request data in a cookie is not weak randomness, and a
random number shown on a page is not cross-site scripting. `Properties.getProperty("k")` and
`getProperty("k", "default")` return the value of `k` from the `.properties` files in the
scanned tree (or the default when no file defines `k`), so `[[value_check]]` sees algorithm
names kept in configuration.

Calls with no model and no project method behind them still pass taint on, at a lower
confidence; a `[[propagator]]` keeps the confidence. Methods of the scanned project are not
modelled in packs: the engine analyses and summarises them itself. Label placeholders are
`{method}` in sources and sinks, and `{annotation}` and `{param}` in parameter sources.

A `[[sanitizer]]` can also say which quotes it neutralises, for escapers that are only safe
inside a quoted literal:

```toml
[[sanitizer]]
functions = ["mysql_real_escape_string", "addslashes"]   # PHP; types/methods in Java and C#
escapes = ["'", "\""]
```

The value is then safe at a SQL, XPath or code sink only where every untrusted piece sits
inside quotes it cannot close (`"... WHERE n='" . $e . "'"`), and not elsewhere
(`"... WHERE id=" . $e`). Give `safe_for` too when the function is safe everywhere for some
categories (`htmlspecialchars`: `safe_for = ["xss"]` and `escapes`).

## PHP packs

The PHP engine reads packs with `language = "php"`, in
`opensast/packs/php/` (`web`, `data`, `laravel`). The format is the Java one with two additions, and
all names are lowercased (PHP names are case-insensitive). A source method named `{property}`
makes every property read on the type a source (Laravel's `$request->name`):

```toml
[pack]
name = "acme"
language = "php"

[[superglobal]]                 # untrusted in every function
names = ["_GET", "_POST"]
label = "HTTP request data (${name})"
# keys = ["REQUEST_URI"]       # only these keys are untrusted ($_SERVER)
# local = true                 # only with --local-sources ($_SESSION, $_ENV)

[[sink]]
functions = ["acme_query"]      # global functions
args = [0]
category = "sql"

[[sink]]
types = ["acme\\db"]            # class methods, by type
methods = ["raw"]
args = [0]
category = "sql"

[[sanitizer]]
functions = ["acme_clean"]
safe_for = ["xss"]
```

`echo`, `print`, `exit`, `include`, `require` (and `_once`), backticks (`shell_exec`) and
`eval` are names like any function, so a pack can make them sinks. The engine interprets
`sprintf`, `filter_var`, `preg_match`, `preg_replace`, `in_array`, `settype` and by-reference
outputs (`exec`, `preg_match`, `parse_str`) itself.

## Go packs

The Go engine (installed with `pip install "opensast[go]"`) reads packs with `language = "go"`,
in `opensast/packs/go/` (`stdlib`, `web`, `databases`). The format is the Java one. Types are
named by **import path**: a package's functions are methods of the package (`Command` on
`os/exec`, `Vars` on `github.com/gorilla/mux`), and its types are `<import path>.<Type>`
(`net/http.Request`, `github.com/labstack/echo/v4.Context`). A struct field read is a method
read, so `methods = ["URL", "Body"]` on `net/http.Request` makes `r.URL` and `r.Body` sources.
`[[returns]]` gives the type of a function's first result (`sql.Open` returns
`database/sql.DB`) and of a field (`Request` on a gin `Context` is a `net/http.Request`).

```toml
[pack]
name = "acme"
language = "go"

[[source]]
types = ["example.com/acme/web.Ctx"]
methods = ["Param", "Body"]
label = "Acme request data (c.{method})"

[[sink]]
types = ["example.com/acme/db"]          # the package function db.Raw(q)
methods = ["Raw"]
args = [0]
category = "sql"

[[sanitizer]]
types = ["example.com/acme/safe"]
methods = ["HTML"]
safe_for = ["xss"]
```

The project's own packages are not modelled: the engine reads them, finds a package by the
directory its files are in, and summarises its functions. `fmt.Fprintf(w, ...)` and
`io.WriteString(w, s)` are cross-site scripting sinks only when `w` is an `http.ResponseWriter`;
the engine checks that itself.

## JavaScript packs

The JavaScript/TypeScript engine reads packs with `language = "javascript"`, in
`opensast/packs/javascript/` (`node`, `express`, `databases`, `http-clients`, `templates`,
`browser`, `sanitizers`, `web-standard`). `web-standard` models the Fetch API on the server
(`Request`, `Response`, Next.js `next/server` and `next/navigation`, SvelteKit, Hono), which also
covers Remix, Cloudflare Workers, Deno and Bun handlers. The format is the Java one; types are of three kinds:

- **modules**, named as they are required: `child_process`, `fs`, `express`, `@prisma/client`.
  A member of the module is a method of that type (`exec` on `child_process` matches
  `require("child_process").exec(x)` and `exec(x)` after `const {exec} = require(...)`), and
  a module that is called itself (`express()`, `axios(url)`) has the method `()`; `new M()`
  of a module is `[[returns]]` method `new`.
- **values** the modules hand out, named `module.Type` (`express.Request`), reached through
  `[[returns]]`, `new M.Type()`, TypeScript annotations or the two sections below.
- `<any>`: a receiver whose type is not known, for names distinctive enough to be a sink on
  anything. A property assignment matches only `innerHTML`, `outerHTML` and `srcdoc` there.

```toml
[pack]
name = "acme"
language = "javascript"

[[returns]]
types = ["acme-db"]
method = "connect"
returns = "acme-db.Client"

[[sink]]
types = ["acme-db.Client"]
methods = ["raw"]
args = [0]
category = "sql"

[[sink]]
functions = ["runScript"]        # a global function (pseudo-type <js>)
args = [0]
category = "code"

[[source]]                       # a property or a method of a typed value
types = ["acme-web.Request"]
methods = ["query", "body"]
label = "HTTP request data (req.{method})"

[[param_type]]                   # a parameter with this name and no type annotation
names = ["areq"]
type = "acme-web.Request"

[[global]]                       # a free variable with this name (not declared in the file)
names = ["acmeDocument"]
type = "Document"

[[sanitizer]]
types = ["acme-escape"]
methods = ["()", "html"]
safe_for = ["xss"]
```

A property assignment is a sink with the property's name (`ctx.body = x` is `body` on
`koa.Context`). The engine itself handles MongoDB query objects (`$where`, request values as
fields), JSON and non-HTML responses, constant URL hosts, libxmljs's `noent` option and
`includes()`/`startsWith()` checks.

## TOML support

On Python 3.11 and later packs are read with the standard library's `tomllib`. On 3.9 and
3.10 OpenSAST uses a small built-in reader (`opensast/packs/toml_lite.py`) for the subset
packs need: tables, arrays of tables, strings, numbers, booleans and arrays. It rejects
multi-line strings and inline tables with a clear message, and the test suite checks that
it reads every shipped pack exactly as `tomllib` does.
