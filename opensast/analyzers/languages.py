"""Rule packs for the non-Python languages handled by :mod:`generic_analyzer`.

Each pack lists sources, sinks, sanitisers and pattern rules as regular expressions.
Sink and source regexes run on the *masked* view (no comments, no string contents), so
they must not depend on what is inside string literals. Pattern rules run on the
comment-free view, where string contents are still visible.
Call-style sink regexes must end at the opening parenthesis of the call.
"""
from __future__ import annotations

import re

from ..models import Confidence as C, Severity as S
from .generic_analyzer import LangSpec, PatternRule as P, Sanitizer, Sink, TypedSink
from .lexer import LexConfig

I, M = re.I, re.M


def rx(p, flags=0):
    return re.compile(p, flags)


def san(p, *cats, flags=0):
    return Sanitizer(rx(p, flags), frozenset(cats))


TOKEN_CTX = r"(?:token|secret|password|passwd|nonce|salt|otp|session|api_?key|csrf|reset)\w*"

# ----------------------------------------------------------------------------------------------
# JavaScript / TypeScript
# ----------------------------------------------------------------------------------------------
JAVASCRIPT = LangSpec(
    name="javascript",
    extensions=(".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"),
    lex=LexConfig(("//",), True, "\"'`", rx(r"\$\{[^}]*\}")),
    sources=[
        (rx(r"\b(?:req|request)\.(?:query|body|params|cookies|signedCookies|headers|files?|hostname|originalUrl|url|path)\b"),
         "HTTP request data (req.*)"),
        (rx(r"\bctx\.(?:query|params|request\.body|request\.query|cookies|headers)\b"), "HTTP request data (ctx.*)"),
        (rx(r"\b(?:document\.(?:URL|documentURI|cookie|referrer|baseURI)|(?:window\.)?location\.(?:hash|search|href|pathname)|window\.name)\b"),
         "DOM input (location/document)"),
        (rx(r"\b(?:searchParams|useSearchParams\(\))\.get\s*\("), "URL query parameters"),
    ],
    local_sources=[
        (rx(r"\bprocess\.argv\b"), "command-line arguments (process.argv)"),
    ],
    param_sources=[
        (rx(r"@(?:Query|Param|Body|Headers|Req)\s*\([^)]*\)\s*(?P<name>\w+)"), "request parameter '{name}'"),
    ],
    sanitizers=[
        san(r"\b(?:parseInt|parseFloat|Number|Boolean|Math\.\w+)\s*\("),
        san(r"\b(?:escapeHtml|escapeHTML|_\.escape|validator\.escape|DOMPurify\.sanitize|sanitizeHtml|xss|he\.encode|encodeURIComponent|encodeURI)\s*\(", "xss"),
        san(r"\bpath\.basename\s*\(", "path"),
        san(r"\b(?:mysql|connection|pool|db|SqlString|sqlstring)\.escape\s*\(", "sql"),
        san(r"\b(?:shellEscape|shellescape|shellQuote|quote)\s*\(", "cmd"),
    ],
    sinks=[
        Sink(rx(r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe|whereRaw|knexRaw)\s*\("), "sql",
             "SQL query", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"(?<![\w.$])(?:exec|execSync)\s*\(|\b(?:child_process|cp|childProcess)\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("),
             "cmd", "child_process.exec()", fallback="SAST-CMDI-002"),
        Sink(rx(r"(?<![\w.$])(?:spawn|spawnSync|execFile|execFileSync)\s*\("), "cmd", "child_process.spawn()"),
        Sink(rx(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\("),
             "code", "eval()/Function()"),
        Sink(rx(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)"), "xss", "element.innerHTML", kind="stmt"),
        Sink(rx(r"\bdocument\.(?:write|writeln)\s*\(|\.insertAdjacentHTML\s*\(|\.html\s*\("), "xss", "HTML injection sink"),
        Sink(rx(r"\bdangerouslySetInnerHTML\s*="), "xss", "dangerouslySetInnerHTML", kind="stmt"),
        Sink(rx(r"\bres\.(?:send|write|end)\s*\("), "xss", "res.send() (reflected)",
             require=rx(r"[`+]|<|^\s*[\w.$\[\]'\"]+\s*$")),
        Sink(rx(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|open|openSync|stat|statSync)\s*\("),
             "path", "fs file access"),
        Sink(rx(r"\bres\.(?:sendFile|download)\s*\("), "path", "res.sendFile()"),
        Sink(rx(r"(?<![\w.$])require\s*\((?!\s*['\"])"), "code", "dynamic require()"),
        Sink(rx(r"(?<![\w.$])fetch\s*\(|\baxios(?:\.(?:get|post|put|patch|delete|request|head))?\s*\(|\b(?:https?|needle|superagent)\.(?:get|post|request)\s*\(|(?<![\w.$])got\s*\("),
             "ssrf", "outbound HTTP request"),
        Sink(rx(r"\bres\.redirect\s*\(|\blocation\.(?:assign|replace)\s*\("), "redirect", "redirect"),
        Sink(rx(r"\b(?:window\.)?location(?:\.href)?\s*=(?!=)"), "redirect", "location assignment", kind="stmt"),
        Sink(rx(r"\b(?:serialize\.)?unserialize\s*\("), "deser", "node-serialize unserialize()"),
    ],
    patterns=[
        P(rx(r"createHash\(\s*['\"](?:md5|md4|sha1)['\"]", I), "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
        P(rx(r"createCipher(?:iv)?\(\s*['\"](?:des|des-ede3?|rc4|rc2|bf|blowfish|[\w-]*-ecb)[\w-]*['\"]", I),
          "SAST-CRYPTO-002", "Weak cipher or ECB mode."),
        P(rx(r"\bcrypto\.createCipher\s*\("), "SAST-CRYPTO-002",
          "crypto.createCipher() derives keys weakly and uses no IV; use createCipheriv with AES-GCM.", C.MEDIUM),
        P(rx(TOKEN_CTX + r"\s*[:=][^;\n]*Math\.random\(\)", I), "SAST-CRYPTO-003", "Math.random() for a security value."),
        P(rx(r"rejectUnauthorized\s*:\s*false"), "SAST-CRYPTO-004", "rejectUnauthorized: false disables TLS checks."),
        P(rx(r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0"), "SAST-CRYPTO-004", "TLS verification disabled globally."),
        P(rx(r"Access-Control-Allow-Origin['\"]\s*,\s*['\"]\*|\borigin\s*:\s*['\"]\*['\"]|\bcors\(\s*\)"),
          "SAST-CONF-003", "CORS allows any origin.", C.MEDIUM),
        P(rx(r"(?<![\w.$])eval\s*\(\s*(?![\s'\"`)])(?![^()\n]*\)\s*\{)"), "SAST-CODE-002", "eval() on a dynamic expression.", C.MEDIUM,
          view="masked"),
        P(rx(r"require\(\s*['\"]node-serialize['\"]\s*\)"), "SAST-DESER-002", "node-serialize can execute code on unserialize."),
        P(rx(r"\.listen\(\s*\w+\s*,\s*['\"]0\.0\.0\.0['\"]"), "SAST-CONF-002", "Server listens on all interfaces.", C.MEDIUM),
        P(rx(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", I), "SAST-CRYPTO-002", "JWT 'none' algorithm accepted."),
    ],
    assignments=[
        rx(r"^[ \t]*(?:export\s+)?(?:const|let|var)\s+(?P<lhs>[\w$]+)\s*(?::\s*[^=;\n]+?)?\s*(?P<op>=)(?![=>])\s*(?P<rhs>)", M),
        rx(r"^[ \t]*(?:const|let|var)\s*\{(?P<lhs>[^}]*)\}\s*(?P<op>=)\s*(?P<rhs>)", M),
        rx(r"^[ \t]*(?:const|let|var)\s*\[(?P<lhs>[^\]]*)\]\s*(?P<op>=)\s*(?P<rhs>)", M),
        rx(r"^[ \t]*(?P<lhs>[\w$]+(?:\.[\w$]+)*)\s*(?P<op>\+=|=)(?![=>])\s*(?P<rhs>)", M),
    ],
    dynamic=rx(r"\+|\$\{"),
    scope_reset=rx(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|^(?:app|router|server)\.(?:get|post|put|patch|delete|all|use)\s*\(", M),
)

# ----------------------------------------------------------------------------------------------
# Java (and JSP scriptlets)
# ----------------------------------------------------------------------------------------------
_JAVA_ASSIGN = rx(r"^[ \t]*(?:final\s+)?(?:[\w.]+(?:<[^>;=]*>)?(?:\[\])*\s+)?(?P<lhs>[A-Za-z_]\w*)\s*(?P<op>\+=|=)(?!=)\s*(?P<rhs>)", M)
_JAVA_SCOPE = rx(r"^[ \t]*(?:@\w+(?:\([^)\n]*\))?\s+)*(?:(?:public|private|protected|static|final|synchronized|abstract|async|override|virtual)\s+)+[\w<>\[\],.? ]+?\s+\w+\s*\(", M)

JAVA = LangSpec(
    name="java",
    extensions=(".java", ".jsp", ".kt", ".kts", ".scala", ".groovy"),
    lex=LexConfig(("//",), True, "\"'", None),
    sources=[
        (rx(r"\b\w*[rR]equest\.(?:getParameter(?:Values|Map|Names)?|getHeaders?|getCookies|getQueryString|getInputStream|getReader|getRequestURI|getRequestURL|getPathInfo|getPart)\s*\("),
         "HTTP request data (request.getParameter)"),
    ],
    local_sources=[
        (rx(r"\bnew\s+Scanner\s*\(\s*System\.in\s*\)|\bSystem\.console\(\)\.readLine|\bBufferedReader\s*\(\s*new\s+InputStreamReader\s*\(\s*System\.in"), "stdin"),
        (rx(r"\bargs\s*\[\s*\d+\s*\]"), "command-line argument"),
    ],
    param_sources=[
        (rx(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam|HeaderParam)\b(?:\s*\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\], ?]+?\s+(?P<name>\w+)\s*[,)]"),
         "request parameter '{name}'"),
    ],
    sanitizers=[
        san(r"\b(?:Integer\.parseInt|Integer\.valueOf|Long\.parseLong|Long\.valueOf|Double\.parseDouble|UUID\.fromString|Boolean\.parseBoolean)\s*\("),
        san(r"\b(?:ESAPI\.encoder\(\)\.encodeFor\w+|StringEscapeUtils\.escapeHtml\d?|HtmlUtils\.htmlEscape|Encode\.forHtml\w*)\s*\(", "xss"),
        san(r"\bFilenameUtils\.getName\s*\(|\.getFileName\(\)", "path"),
    ],
    sinks=[
        Sink(rx(r"\.(?:executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryForObject|queryForList|queryForMap|nativeQuery)\s*\("),
             "sql", "SQL query", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\("), "cmd", "Runtime.exec()/ProcessBuilder",
             fallback="SAST-CMDI-002"),
        Sink(rx(r"\b\w*[eE]ngine\.eval\s*\(|\.parseExpression\s*\("), "code", "script/expression evaluation"),
        Sink(rx(r"\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|PrintWriter)\s*\(|\b(?:Paths\.get|Path\.of)\s*\(|\bFiles\.(?:readAllBytes|readAllLines|readString|newInputStream|newOutputStream|newBufferedReader|write|writeString|delete|deleteIfExists|copy|move|lines)\s*\("),
             "path", "file system access"),
        Sink(rx(r"\.getWriter\(\)\.(?:print|println|write|printf|append|format)\s*\(|\bout\.(?:print|println|write)\s*\("), "xss",
             "servlet response writer"),
        Sink(rx(r"\bnew\s+URL\s*\(|\brestTemplate\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange)\s*\(|\bURI\.create\s*\(|\bWebClient\.create\s*\("),
             "ssrf", "outbound HTTP request"),
        Sink(rx(r"\.sendRedirect\s*\("), "redirect", "response.sendRedirect()"),
        Sink(rx(r"\bnew\s+(?:ObjectInputStream|XMLDecoder)\s*\(|\.fromXML\s*\("), "deser", "Java deserialisation"),
        Sink(rx(r"\b(?:ctx|context|dirContext|ldapContext|ldapTemplate)\.search\s*\("), "ldap", "LDAP search"),
        Sink(rx(r"\bxpath\.(?:evaluate|compile)\s*\("), "xpath", "XPath query"),
        Sink(rx(r"\bXPathFactory\.newInstance\(\)\.newXPath\(\)\.(?:evaluate|compile)\s*\("), "xpath", "XPath query"),
    ],
    patterns=[
        P(rx(r"MessageDigest\.getInstance\(\s*\"(?:MD5|MD4|MD2|SHA-?1|SHA)\"", I), "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
        P(rx(r"Cipher\.getInstance\(\s*\"(?:DES|DESede|TripleDES|RC4|RC2|ARCFOUR|Blowfish)[^\"]*\"", I), "SAST-CRYPTO-002", "Weak cipher."),
        P(rx(r"Cipher\.getInstance\(\s*\"(?!RSA)[^\"]*/ECB/[^\"]*\""), "SAST-CRYPTO-002", "ECB mode leaks plaintext patterns."),
        P(rx(r"Cipher\.getInstance\(\s*\"AES\"\s*\)"), "SAST-CRYPTO-002", "Cipher \"AES\" defaults to ECB mode.", C.MEDIUM),
        P(rx(r"\bnew\s+Random\s*\(\s*\)"), "SAST-CRYPTO-003", "java.util.Random is predictable; use SecureRandom for secrets.",
          C.LOW, S.LOW),
        P(rx(r"\bnew\s+ObjectInputStream\s*\("), "SAST-DESER-002", "ObjectInputStream deserialisation can execute gadget chains."),
        P(rx(r"\bnew\s+XMLDecoder\s*\("), "SAST-DESER-002", "XMLDecoder can instantiate arbitrary objects."),
        P(rx(r"\.initialize\(\s*(?:512|768|1024)\s*[,)]"), "SAST-CRYPTO-005", "Key size below 2048 bits."),
        P(rx(r"ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|setHostnameVerifier\(\s*\([^)]*\)\s*->\s*true|TrustAllCerts|X509TrustManager\s*\(\s*\)\s*\{"),
          "SAST-CRYPTO-004", "Certificate or hostname verification disabled.", C.MEDIUM),
        P(rx(r"(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\(\)"),
          "SAST-XXE-001", "XML parser created without disabling DTDs/external entities.", C.MEDIUM,
          unless=rx(r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SUPPORT_DTD|ACCESS_EXTERNAL_DTD")),
        P(rx(r"@CrossOrigin\(\s*(?:origins\s*=\s*)?\"\*\"|allowedOrigins\(\s*\"\*\"|addAllowedOrigin\(\s*\"\*\""), "SAST-CONF-003",
          "CORS allows any origin."),
    ],
    assignments=[_JAVA_ASSIGN],
    dynamic=rx(r"\+|String\.format|\.formatted\(|\.concat\("),
    scope_reset=_JAVA_SCOPE,
    # `new java.io.File(` -> `new File(`: lowercase package path before a class name
    qualified_prefix=re.compile(r"(?<![\w.])(?:java|javax|jakarta|org|com|net|io)\.(?:[a-z_]\w*\.)*(?=[A-Z])"),
    typed_sinks=[
        TypedSink("XPath", "evaluate|compile|evaluateExpression", "xpath", "XPath query", ("xpath",)),
        TypedSink("(?:Initial)?(?:Ldap|Dir)Context|LdapTemplate|DirContextOperations", "search|lookup|list|bind",
                  "ldap", "LDAP query", ("ctx", "context", "dirContext", "ldapContext", "ldapTemplate")),
    ],
)

# ----------------------------------------------------------------------------------------------
# C#
# ----------------------------------------------------------------------------------------------
CSHARP = LangSpec(
    name="csharp",
    extensions=(".cs", ".cshtml", ".razor"),
    lex=LexConfig(("//",), True, "\"'", rx(r"\{[^}\"]*\}")),
    sources=[
        (rx(r"\bRequest\.(?:QueryString|Form|Params|Cookies|Headers|Query|Body|RouteValues|Path|RawUrl|Url)\b|\bRequest\s*\["),
         "HTTP request data (Request.*)"),
    ],
    local_sources=[
        (rx(r"\bConsole\.ReadLine\s*\("), "stdin"),
    ],
    param_sources=[
        (rx(r"\[(?:FromQuery|FromBody|FromRoute|FromForm|FromHeader)[^\]]*\]\s*[\w.<>\[\]?]+\s+(?P<name>\w+)"), "request parameter '{name}'"),
    ],
    sanitizers=[
        san(r"\b(?:int|long|Guid|Int32|Int64|decimal|double)\.(?:Parse|TryParse)\s*\(|\bConvert\.ToInt\d*\s*\("),
        san(r"\b(?:HttpUtility\.HtmlEncode|WebUtility\.HtmlEncode|HtmlEncoder\.Default\.Encode|AntiXssEncoder\.\w+|Encoder\.HtmlEncode)\s*\(", "xss"),
        san(r"\bPath\.GetFileName\s*\(", "path"),
    ],
    sinks=[
        Sink(rx(r"\bnew\s+(?:SqlCommand|OleDbCommand|OdbcCommand|MySqlCommand|NpgsqlCommand|SqliteCommand|SQLiteCommand)\s*\(|\.(?:ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteSqlCommand|FromSqlRaw|SqlQuery|ExecuteQuery|Query|Execute)\s*\("),
             "sql", "SQL command", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"\.CommandText\s*=(?!=)"), "sql", "SqlCommand.CommandText", kind="stmt", fallback="SAST-SQLI-002"),
        Sink(rx(r"\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\("), "cmd", "Process.Start()", fallback="SAST-CMDI-002"),
        Sink(rx(r"\.(?:Arguments|FileName)\s*=(?!=)"), "cmd", "ProcessStartInfo", kind="stmt"),
        Sink(rx(r"\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|Open|OpenRead|OpenWrite|Delete|Copy|Move)\s*\(|\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo)\s*\(|\bPhysicalFile\s*\("),
             "path", "file system access"),
        Sink(rx(r"\bResponse\.Write\s*\(|\bHtml\.Raw\s*\(|\bnew\s+HtmlString\s*\("), "xss", "raw HTML output"),
        Sink(rx(r"(?<![\w.])Redirect(?:Permanent)?\s*\(|\bResponse\.Redirect\s*\("), "redirect", "Redirect()"),
        Sink(rx(r"\.(?:GetAsync|PostAsync|GetStringAsync|GetStreamAsync|SendAsync|DownloadString|DownloadFile)\s*\(|\bWebRequest\.Create\s*\("),
             "ssrf", "outbound HTTP request"),
        Sink(rx(r"\.Filter\s*=(?!=)"), "ldap", "DirectorySearcher.Filter", kind="stmt"),
    ],
    patterns=[
        P(rx(r"\b(?:MD5|SHA1)\.Create\s*\(|\bnew\s+(?:MD5CryptoServiceProvider|SHA1CryptoServiceProvider|SHA1Managed)\s*\("),
          "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
        P(rx(r"\b(?:DES|TripleDES|RC2)\.Create\s*\(|\bnew\s+(?:DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\s*\(|CipherMode\.ECB"),
          "SAST-CRYPTO-002", "Weak cipher or ECB mode."),
        P(rx(r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s*\("),
          "SAST-DESER-002", "This formatter can execute code during deserialisation."),
        P(rx(r"TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)"), "SAST-DESER-002",
          "Json.NET TypeNameHandling enables gadget-chain attacks."),
        P(rx(r"(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback)\s*\+?=[^;]*=>\s*true|DangerousAcceptAnyServerCertificateValidator"),
          "SAST-CRYPTO-004", "Certificate validation disabled."),
        P(rx(r"\bnew\s+Random\s*\("), "SAST-CRYPTO-003", "System.Random is predictable; use RandomNumberGenerator.", C.LOW, S.LOW),
        P(rx(r"\.AllowAnyOrigin\s*\("), "SAST-CONF-003", "CORS allows any origin."),
        P(rx(r"XmlResolver\s*=\s*new\s+XmlUrlResolver|DtdProcessing\s*=\s*DtdProcessing\.Parse"), "SAST-XXE-001",
          "XML parser resolves external entities."),
    ],
    assignments=[_JAVA_ASSIGN],
    dynamic=rx(r"\+|\$\"|[Ss]tring\.Format|\.Concat\("),
    scope_reset=_JAVA_SCOPE,
)

# ----------------------------------------------------------------------------------------------
# PHP
# ----------------------------------------------------------------------------------------------
PHP = LangSpec(
    name="php",
    extensions=(".php", ".phtml", ".php5", ".php7", ".inc"),
    lex=LexConfig(("//", "#"), True, "\"'", rx(r"\$\w+(?:->\w+|\[[^\]\"]*\])?|\{\$[^}]*\}")),
    sources=[
        (rx(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"), "HTTP request data ($_GET/$_POST/...)"),
        (rx(r"\$_SERVER\s*\[\s*['\"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO|PATH_TRANSLATED)['\"]"),
         "HTTP request data ($_SERVER header/URI)"),
        (rx(r"\$request->(?:input|query|get|post|all|cookie|header|route|json)\s*\("), "HTTP request data ($request->input())"),
    ],
    local_sources=[
        (rx(r"\$argv\b"), "command-line arguments ($argv)"),
    ],
    sanitizers=[
        san(r"\b(?:intval|floatval|boolval|abs|count)\s*\(|\((?:int|float|bool)\)\s*\$"),
        san(r"\b(?:htmlspecialchars|htmlentities|strip_tags|esc_html|esc_attr|esc_url)\s*\(", "xss"),
        san(r"\b(?:escapeshellarg|escapeshellcmd)\s*\(", "cmd"),
        san(r"\b(?:mysqli_real_escape_string|mysql_real_escape_string|pg_escape_string|pg_escape_literal|sqlite_escape_string)\s*\(|->(?:quote|real_escape_string)\s*\(", "sql"),
        san(r"\bbasename\s*\(", "path"),
    ],
    sinks=[
        Sink(rx(r"\b(?:mysqli_query|mysqli_multi_query|pg_query|odbc_exec)\s*\("), "sql", "SQL query",
             fallback="SAST-SQLI-002", arg=1),
        Sink(rx(r"\b(?:mysql_query|sqlite_query|mssql_query)\s*\(|->(?:query|exec|multi_query|rawQuery|whereRaw|selectRaw|orderByRaw|havingRaw)\s*\(|\bDB::(?:select|statement|raw|unprepared|insert|update|delete)\s*\("),
             "sql", "SQL query", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"(?<![\w>$:])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\("), "cmd", "OS command",
             fallback="SAST-CMDI-002"),
        Sink(rx(r"(?<![\w>$:])(?:eval|assert|create_function)\s*\("), "code", "eval()"),
        Sink(rx(r"\b(?:include|require)(?:_once)?\b"), "path", "include/require (file inclusion)", kind="stmt"),
        Sink(rx(r"(?<![\w>$:])(?:fopen|file_get_contents|file_put_contents|readfile|file|unlink|copy|rename|opendir|scandir|mkdir|rmdir|move_uploaded_file|parse_ini_file|show_source|highlight_file)\s*\("),
             "path", "file system access"),
        Sink(rx(r"\bunserialize\s*\("), "deser", "unserialize()"),
        Sink(rx(r"\b(?:echo|print)\b"), "xss", "echo/print", kind="stmt"),
        Sink(rx(r"<\?="), "xss", "<?= output", kind="stmt"),
        Sink(rx(r"\bcurl_init\s*\("), "ssrf", "curl_init()"),
        Sink(rx(r"\bcurl_setopt\s*\((?=[^,]+,\s*CURLOPT_URL)"), "ssrf", "curl_setopt(CURLOPT_URL)"),
        Sink(rx(r"\bheader\s*\("), "redirect", "header() / Location redirect"),
        Sink(rx(r"\bldap_search\s*\("), "ldap", "ldap_search()"),
        Sink(rx(r"->(?:xpath|query)\s*\((?=\s*[\"'])"), "xpath", "XPath query"),
    ],
    patterns=[
        P(rx(r"(?:pass|pwd|token|secret)\w*[^;\n]*\b(?:md5|sha1)\s*\(", I), "SAST-CRYPTO-001", "MD5/SHA-1 used for a secret value."),
        P(rx(r"\bhash\(\s*['\"](?:md5|sha1|md4)['\"]", I), "SAST-CRYPTO-001", "MD5/SHA-1 hash.", C.MEDIUM),
        P(rx(r"\bmcrypt_\w+\s*\("), "SAST-CRYPTO-002", "mcrypt is obsolete and unmaintained."),
        P(rx(r"openssl_encrypt\([^,]+,\s*['\"](?:des|rc4|rc2|bf|[\w-]*ecb)[\w-]*['\"]", I), "SAST-CRYPTO-002", "Weak cipher or ECB mode."),
        P(rx(TOKEN_CTX + r"[^;\n]*=\s*[^;\n]*\b(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\(", I), "SAST-CRYPTO-003",
          "rand()/mt_rand()/uniqid() are predictable; use random_bytes()."),
        P(rx(r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b", I), "SAST-CRYPTO-004", "cURL TLS verification disabled."),
        P(rx(r"(?<![\w:>$])(?<!function )unserialize\s*\((?![^)]*allowed_classes)"), "SAST-DESER-002", "unserialize() without allowed_classes.", C.MEDIUM),
        P(rx(r"`[^`\n]*\$\w+[^`\n]*`"), "SAST-CMDI-002", "Backtick shell execution with a variable.", view="masked"),
        P(rx(r"(?<![\w>$:\\])eval\s*\(\s*(?=[^;\n]*\$\w)"), "SAST-CODE-002", "eval() on a dynamic expression.", C.MEDIUM),
        P(rx(r"\bpreg_replace\s*\(\s*['\"](.).*?\1[a-zA-Z]*e[a-zA-Z]*['\"]"), "SAST-CODE-002", "preg_replace /e modifier evaluates code."),
        P(rx(r"display_errors['\"]\s*,\s*['\"]?(?:1|on|true)", I), "SAST-CONF-001", "display_errors enabled.", C.MEDIUM),
    ],
    assignments=[rx(r"(?P<lhs>\$\w+)(?:\[[^\]\n]*\])*\s*(?P<op>\.=|=)(?![=>])\s*(?P<rhs>)")],
    dynamic=rx(r"\"[^\"\n]*\$\w+[^\"\n]*\"|['\"]\s*\.\s*\$|\$\w+(?:\[[^\]]*\])?\s*\.\s*['\"]"),
    scope_reset=rx(r"^[ \t]*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+\w+", M),
)

# ----------------------------------------------------------------------------------------------
# Go
# ----------------------------------------------------------------------------------------------
GO = LangSpec(
    name="go",
    extensions=(".go",),
    lex=LexConfig(("//",), True, "\"'`", None),
    sources=[
        (rx(r"\b(?:r|req|request)\.(?:URL|Form|PostForm|Body|Header|Cookie|Cookies|FormValue|PostFormValue|MultipartForm|FormFile|RequestURI)\b"),
         "HTTP request data (r.*)"),
        (rx(r"\b(?:c|ctx)\.(?:Query|DefaultQuery|Param|Params|PostForm|DefaultPostForm|GetHeader|Cookie|FormValue|QueryParam|QueryParams|PathParam|Bind\w*|ShouldBind\w*|Body)\s*\("),
         "HTTP request data (gin/echo context)"),
        (rx(r"\bmux\.Vars\s*\("), "URL path variables (mux.Vars)"),
    ],
    local_sources=[
        (rx(r"\bos\.Args\b"), "command-line arguments (os.Args)"),
    ],
    sanitizers=[
        san(r"\bstrconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)\s*\(|\buuid\.(?:Parse|MustParse)\s*\("),
        san(r"\b(?:html\.EscapeString|template\.HTMLEscapeString|template\.JSEscapeString|url\.QueryEscape|url\.PathEscape)\s*\(", "xss"),
        san(r"\b(?:filepath|path)\.Base\s*\(", "path"),
    ],
    sinks=[
        Sink(rx(r"\.(?:Query|QueryRow|Exec|Prepare|Raw)\s*\("), "sql", "SQL query", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"\.(?:QueryContext|QueryRowContext|ExecContext|PrepareContext)\s*\("), "sql", "SQL query",
             fallback="SAST-SQLI-002", arg=1),
        Sink(rx(r"\bexec\.Command(?:Context)?\s*\("), "cmd", "exec.Command()"),
        Sink(rx(r"\b(?:os\.(?:Open|OpenFile|Create|ReadFile|WriteFile|Remove|RemoveAll|Mkdir|MkdirAll|ReadDir)|ioutil\.(?:ReadFile|WriteFile|ReadDir))\s*\(|\bhttp\.ServeFile\s*\("),
             "path", "file system access"),
        Sink(rx(r"\bhttp\.(?:Get|Post|Head|PostForm|NewRequest|NewRequestWithContext)\s*\(|\bclient\.(?:Get|Post|Head)\s*\("), "ssrf",
             "outbound HTTP request"),
        Sink(rx(r"\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\("), "redirect", "redirect"),
        Sink(rx(r"\bfmt\.Fprint(?:f|ln)?\s*\((?=\s*w\b)|\bw\.Write\s*\(|\bio\.WriteString\s*\((?=\s*w\b)|\btemplate\.(?:HTML|JS|URL|HTMLAttr)\s*\("),
             "xss", "HTTP response writer"),
    ],
    patterns=[
        P(rx(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\("), "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
        P(rx(r"\b(?:des\.New(?:TripleDES)?Cipher|rc4\.NewCipher)\s*\("), "SAST-CRYPTO-002", "Weak cipher."),
        P(rx(r"InsecureSkipVerify\s*:\s*true"), "SAST-CRYPTO-004", "InsecureSkipVerify disables TLS verification."),
        P(rx(TOKEN_CTX + r"\s*:?=[^\n]*\brand\.(?:Int|Intn|Int31|Int63|Uint32|Read)\b", I), "SAST-CRYPTO-003",
          "math/rand is predictable; use crypto/rand.", unless=rx(r"\"crypto/rand\"")),
        P(rx(r"rsa\.GenerateKey\([^,]+,\s*(?:512|768|1024)\s*\)"), "SAST-CRYPTO-005", "RSA key below 2048 bits."),
        P(rx(r"exec\.Command(?:Context)?\([^)]*\"(?:/bin/)?(?:ba|z)?sh\"\s*,\s*\"-c\""), "SAST-CMDI-002", "Command run through sh -c.", C.MEDIUM),
        P(rx(r"ListenAndServe(?:TLS)?\(\s*\"0\.0\.0\.0:"), "SAST-CONF-002", "Server listens on all interfaces.", C.MEDIUM),
    ],
    assignments=[rx(r"^[ \t]*(?:var\s+)?(?P<lhs>\w+(?:\s*,\s*\w+)*)(?:\s+[\w.*\[\]]+)?\s*(?P<op>:=|=|\+=)(?!=)\s*(?P<rhs>)", M)],
    dynamic=rx(r"fmt\.Sprintf|\+"),
    scope_reset=rx(r"^func\b", M),
)

# ----------------------------------------------------------------------------------------------
# Ruby
# ----------------------------------------------------------------------------------------------
_RUBY_SQL_UNSAFE = rx(r"#\{|\+|%|^\s*[\w\[\]:@.]+\s*$")
RUBY = LangSpec(
    name="ruby",
    extensions=(".rb", ".erb", ".rake"),
    lex=LexConfig(("#",), False, "\"'`", rx(r"#\{[^}]*\}")),
    sources=[
        (rx(r"\bparams\b"), "HTTP request data (params)"),
        (rx(r"\brequest\.(?:params|query_string|body|headers|cookies|env|url|path|referer|user_agent|raw_post_data)\b|\bcookies\s*\["),
         "HTTP request data (request.*)"),
    ],
    local_sources=[
        (rx(r"\bARGV\b|(?<![\w.])gets\b|\bSTDIN\.read"), "command-line / stdin input"),
    ],
    sanitizers=[
        san(r"\.to_i\b|\.to_f\b|\bInteger\s*\(|\bFloat\s*\("),
        san(r"\bShellwords\.(?:escape|shellescape|join)|\.shellescape\b", "cmd"),
        san(r"\bERB::Util\.(?:html_escape|h)\b|\bCGI\.escapeHTML\b|(?<![\w.])h\s*\(|\bsanitize\s*\(", "xss"),
        san(r"\bFile\.basename\b", "path"),
        san(r"\bsanitize_sql\w*|\.quote\s*\(", "sql"),
    ],
    sinks=[
        Sink(rx(r"(?<![\w.:])(?:system|exec|spawn|syscall)\s*\(|\bIO\.popen\s*\(|\bOpen3\.\w+\s*\(|\bKernel\.(?:system|exec|spawn)\s*\("),
             "cmd", "OS command", fallback="SAST-CMDI-002"),
        Sink(rx(r"(?<![\w.:])(?:system|exec|spawn)\s+(?=[\"'%\w])"), "cmd", "OS command", kind="stmt", fallback="SAST-CMDI-002"),
        Sink(rx(r"(?<![\w.])(?:eval|instance_eval|class_eval|module_eval)\s*[( ]|\.(?:send|public_send)\b"),
             "code", "dynamic code evaluation", kind="stmt"),
        Sink(rx(r"\.(?:where|find_by_sql|order|group|having|select|joins|pluck|from|exists\?|execute|exec_query|select_all|select_value|count_by_sql)\s*\("),
             "sql", "ActiveRecord / SQL query", fallback="SAST-SQLI-002", require=_RUBY_SQL_UNSAFE, arg=0),
        Sink(rx(r"\bFile\.(?:open|read|write|readlines|delete|unlink|new|foreach|binread|binwrite)\s*\(|\bIO\.(?:read|readlines)\s*\(|\bDir\.(?:glob|entries|children)\s*\(|(?<![\w.:])send_file\b|(?<![\w.:])open\s*\("),
             "path", "file system access", kind="stmt"),
        Sink(rx(r"\bMarshal\.(?:load|restore)\s*\(|\bYAML\.(?:load|unsafe_load)\s*\(|\bOj\.load\s*\("), "deser", "Ruby deserialisation"),
        Sink(rx(r"\bredirect_to\b"), "redirect", "redirect_to", kind="stmt"),
        Sink(rx(r"(?<![\w.])raw\s*\(|\brender\s+(?:html|inline):"), "xss", "raw HTML output", kind="stmt"),
        Sink(rx(r"\b(?:Net::HTTP\.(?:get|get_response|post_form|start|new)|URI\.open|HTTParty\.(?:get|post|put)|RestClient\.(?:get|post)|Faraday\.(?:get|post|new))\s*\("),
             "ssrf", "outbound HTTP request"),
    ],
    patterns=[
        P(rx(r"\bDigest::(?:MD5|SHA1)\b|OpenSSL::Digest(?:::|\.new\(\s*['\"])(?:MD5|SHA1)"), "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
        P(rx(r"OpenSSL::Cipher(?:::\w+)?\.new\(\s*['\"](?:des|rc4|rc2|bf|[\w-]*ecb)", I), "SAST-CRYPTO-002", "Weak cipher or ECB mode."),
        P(rx(r"VERIFY_NONE"), "SAST-CRYPTO-004", "SSL verification disabled."),
        P(rx(TOKEN_CTX + r"\s*=[^\n]*(?:(?<![\w.])rand\s*\(|Random\.rand|\.shuffle)", I), "SAST-CRYPTO-003",
          "Kernel#rand is predictable; use SecureRandom."),
        P(rx(r"\bMarshal\.(?:load|restore)\s*\("), "SAST-DESER-002", "Marshal.load can instantiate arbitrary objects."),
        P(rx(r"\bYAML\.(?:load|unsafe_load)\s*\((?![^)]*permitted_classes)"), "SAST-DESER-002",
          "YAML.load may construct arbitrary objects (Psych < 4); use YAML.safe_load.", C.MEDIUM),
        P(rx(r"`[^`\n]*#\{[^}]+\}[^`\n]*`|%x\([^)\n]*#\{"), "SAST-CMDI-002", "Shell command built with interpolation.", view="masked"),
        P(rx(r"\.html_safe\b"), "SAST-XSS-001", "html_safe disables escaping; ensure the value is trusted.", C.LOW, S.MEDIUM),
        P(rx(r"consider_all_requests_local\s*=\s*true"), "SAST-CONF-001", "Detailed error pages enabled.", C.LOW),
    ],
    assignments=[rx(r"^[ \t]*(?P<lhs>[@$]?\w+(?:\s*,\s*[@$]?\w+)*)\s*(?P<op>\+=|=|\|\|=)(?![=~>])\s*(?P<rhs>)", M)],
    dynamic=rx(r"#\{|\+\s*\w"),
    scope_reset=rx(r"^[ \t]*def\b", M),
)

# ----------------------------------------------------------------------------------------------
# C / C++
# ----------------------------------------------------------------------------------------------
C_CPP = LangSpec(
    name="c",
    local_by_default=True,   # argv/stdin are the attack surface for native tools
    extensions=(".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"),
    lex=LexConfig(("//",), True, "\"'", None),
    sources=[
        (rx(r"\bargv\b"), "command-line arguments (argv)"),
        (rx(r"\bgetenv\s*\("), "environment variable (getenv)"),
    ],
    param_sources=[
        (rx(r"\b(?:fgets|gets|fread)\s*\(\s*(?P<name>[A-Za-z_]\w*)"), "external input read into '{name}'"),
        (rx(r"\b(?:read|recv|recvfrom)\s*\(\s*\w+\s*,\s*(?P<name>[A-Za-z_]\w*)"), "external input read into '{name}'"),
        (rx(r"\b(?:scanf|gets_s)\s*\(\s*\"[^\"]*\"\s*,\s*&?(?P<name>[A-Za-z_]\w*)"), "user input read into '{name}'"),
    ],
    sanitizers=[san(r"\b(?:atoi|atol|atof|strtol|strtoul|strtod)\s*\(")],
    sinks=[
        Sink(rx(r"\b(?:system|popen|execl|execlp|execle|execv|execvp|execvpe|WinExec|ShellExecute\w*|CreateProcess\w*)\s*\("), "cmd",
             "OS command", fallback="SAST-CMDI-002"),
        Sink(rx(r"\b(?:strcpy|strcat|sprintf|vsprintf|memcpy|wcscpy|wcscat)\s*\("), "mem", "unbounded buffer copy",
             taints_first_arg=True),
        Sink(rx(r"\b(?:strncpy|strncat|snprintf|strlcpy|strlcat)\s*\("), "none", "bounded copy", taints_first_arg=True),
        Sink(rx(r"\b(?:fopen|freopen|remove|unlink|rename)\s*\("), "path", "file access"),
        Sink(rx(r"\b(?:sqlite3_exec|sqlite3_prepare\w*|mysql_query|mysql_real_query|PQexec)\s*\("), "sql", "SQL query",
             fallback="SAST-SQLI-002", arg=1),
    ],
    patterns=[
        P(rx(r"\bgets\s*\("), "SAST-MEM-001", "gets() can never be used safely.", C.HIGH, S.CRITICAL),
        P(rx(r"\b(?:strcpy|strcat|wcscpy|wcscat|stpcpy|lstrcpy\w*|lstrcat\w*|v?sprintf)\s*\([^;\n]*,[^;\n]*\b(?:argv\s*\[|getenv\s*\()"),
          "SAST-MEM-001", "Program input is copied into a buffer without a length check.", C.HIGH),
        # strcpy(p, "null") and sprintf(p, "%d", n) write a length the programmer can count; without a
        # traced input the rest is a lead, not a proven overflow (the C engine reports those as HIGH)
        P(rx(r"\b(?:strcpy|strcat|wcscpy|wcscat|stpcpy|lstrcpy\w*|lstrcat\w*|StrCpy\w*|StrCat\w*)\s*\((?![^;\n]*,\s*\"[^\"\n]*\"\s*\)\s*[;)])|"
             r"\bv?sprintf\s*\((?!\s*[^;\"]*,\s*\"(?:[^\"%\n]|%%|%[-+ #0-9.lhzjtqL]*[diouxXcpfFeEgGaA])*\"\s*[,)])"),
          "SAST-MEM-001", "Unbounded string copy; use a length-checked alternative.", C.MEDIUM, S.MEDIUM),
        P(rx(r"\b(?:f|s)?scanf\s*\([^;]*\"[^\"]*%s"), "SAST-MEM-001", "scanf %s without a field width overflows buffers."),
        P(rx(r"\b(?:printf|vprintf)\s*\(\s*(?!\")[A-Za-z_][\w\[\]\->.]*\s*\)"), "SAST-MEM-002", "Non-literal format string."),
        P(rx(r"\b(?:fprintf|sprintf|vsprintf|syslog|dprintf|vfprintf)\s*\(\s*[^,\"]+,\s*(?!\")[A-Za-z_][\w\[\]\->.]*\s*\)"),
          "SAST-MEM-002", "Non-literal format string."),
        P(rx(r"\bsnprintf\s*\(\s*[^,]+,\s*[^,]+,\s*(?!\")[A-Za-z_][\w\[\]\->.]*\s*\)"), "SAST-MEM-002", "Non-literal format string."),
        P(rx(r"\b(?:MD5|MD5_Init|MD4|SHA1|SHA1_Init|EVP_md5|EVP_sha1)\s*\("), "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
        P(rx(r"\b(?:DES_\w+|EVP_des_\w+|EVP_rc4\w*|EVP_bf_\w+|EVP_aes_\d+_ecb)\s*\("), "SAST-CRYPTO-002", "Weak cipher or ECB mode."),
        P(rx(TOKEN_CTX + r"[^;\n]*=\s*[^;\n]*\b(?:rand|random)\s*\(\s*\)", I), "SAST-CRYPTO-003", "rand() is predictable."),
        P(rx(r"SSL_(?:CTX_)?set_verify\([^,]+,\s*SSL_VERIFY_NONE"), "SAST-CRYPTO-004", "TLS peer verification disabled."),
        P(rx(r"\b(?:tmpnam|tempnam|mktemp)\s*\("), "SAST-TEMP-001", "Race-prone temporary file name."),
    ],
    assignments=[rx(r"^[ \t]*(?:(?:const|static|unsigned|signed|struct|char|int|long|short|auto|size_t|std::\w+)\s+)*\**(?P<lhs>[A-Za-z_]\w*)(?:\[[^\]]*\])?\s*(?P<op>=)(?!=)\s*(?P<rhs>)", M)],
    dynamic=rx(r"^\s*[A-Za-z_]"),
    scope_reset=rx(r"^[A-Za-z_][\w \t\*:<>,]*\b\w+\s*\([^;{]*\)\s*(?:const\s*)?\{?\s*$", M),
)


# ==============================================================================================
# v0.3: wider CWE coverage (Mend SAST CWE list) for every language pack.
# Rules shared by several languages are built by small helpers; language-specific ones follow.
# ==============================================================================================
_LOCAL_HOST = r"(?!localhost\b|127\.|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net)\b)"
_SENSITIVE_PARAM = r"(?:price|amount|total|discount|role|isAdmin|is_admin|admin|userId|user_id|balance|credit)"
_SECRETISH = r"\w*(?:secret|signature|hmac|apiKey|api_key|csrf_?[tT]oken|auth_?[tT]oken|access_?[tT]oken|reset_?[tT]oken|csrf)\w*"
_NOT_LITERAL_RHS = r"(?!\s*(?:null|nil|None|undefined|true|false|0\b|['\"`]|string\.Empty|\"\"))"


def _common_patterns(q="\"'"):
    """Patterns that look the same in every C-like language (they run on the comment-free view)."""
    qq = re.escape(q)
    return [
        P(rx(rf"[{qq}][^{qq}\n]*[?&](?:password|passwd|pwd|token|secret|api_?key|apikey|access_token|auth)=[^{qq}\n]*[{qq}]", I),
          "SAST-WEB-002", "A secret is placed in a URL query string.", C.MEDIUM),
        P(rx(r"\((?:\?:)?(?:\\[wdsSW.]|\.|\[[^\]\n]+\]|\w)[+*]\)(?:[+*]|\{\d+,\d*\})"), "SAST-DOS-002",
          "Nested quantifier (e.g. (a+)+) can backtrack exponentially.", C.MEDIUM, view="code"),
    ]


def _timing(eq=r"===?|!==?"):
    return P(rx(rf"\b{_SECRETISH}\s*(?:{eq})\s*{_NOT_LITERAL_RHS}[\w$]", I), "SAST-CRYPTO-014",
             "Secret compared with ==; use a constant-time comparison.", C.LOW, view="masked")


# ----------------------------------------------------------------------------------------------
# JavaScript / TypeScript additions
# ----------------------------------------------------------------------------------------------
JAVASCRIPT.patterns[:] = [
    P(p.pattern, "SAST-AUTH-001", p.message, p.confidence) if p.message.startswith("JWT 'none'") else p
    for p in JAVASCRIPT.patterns
]
_NO_CALLBACK = rx(r"^(?![\s\S]*(?:=>|\bfunction\b))")
JAVASCRIPT.sinks += [
    Sink(rx(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate|distinct)\s*\("),
         "nosql", "MongoDB query", require=_NO_CALLBACK),
    Sink(rx(r"\bres\.(?:setHeader|set|header|append|writeHead|cookie)\s*\("), "header", "response header"),
    Sink(rx(r"\b(?:console|logger|log|winston|bunyan|pino)\.(?:log|info|warn|error|debug|trace)\s*\("), "log", "logger call"),
    Sink(rx(r"\bnew\s+RegExp\s*\(|(?<![\w.$])RegExp\s*\("), "regex", "RegExp constructor", arg=0),
    Sink(rx(r"\.repeat\s*\("), "dos", "String.repeat()"),
    Sink(rx(r"(?<![\w.$])(?:setTimeout|setInterval)\s*\("), "dos", "timer delay", arg=1),
    Sink(rx(r"\bBuffer\.(?:alloc|allocUnsafe|allocUnsafeSlow)\s*\(|\bnew\s+(?:Array|ArrayBuffer|Uint8Array|Buffer)\s*\("), "alloc",
         "buffer allocation", arg=0),
    Sink(rx(r"\b(?:ejs|pug|jade|nunjucks|handlebars|Handlebars|hbs|mustache|Mustache|doT|dot|_|lodash)\.(?:render|compile|renderString|template)\s*\("),
         "ssti", "template compilation", arg=0),
    Sink(rx(r"\butil\.format\s*\("), "fmt", "util.format()", arg=0),
    Sink(rx(r"\.search\s*\("), "ldap", "LDAP search", arg=1, require=rx(r"\bfilter\b")),
    Sink(rx(r"\bxpath\.(?:select|select1|evaluate|parse|useNamespaces\([^)]*\))\s*\(|\bdocument\.evaluate\s*\("), "xpath",
         "XPath query", arg=0),
    Sink(rx(r"\bnet\.(?:connect|createConnection)\s*\(|\btls\.connect\s*\("), "dest", "socket connection"),
    Sink(rx(r"\breq\.session\.[\w$.]+\s*=(?!=)"), "session", "req.session assignment", kind="stmt"),
    Sink(rx(r"(?<![\w.$])require\s*\((?!\s*['\"])"), "lib", "dynamic require()"),
]
JAVASCRIPT.patterns += _common_patterns("\"'`") + [
    _timing(),
    P(rx(r"(?<![\w)\]$])/(?!\^)(?:[^/\n\\]|\\.)+(?<!\$)/[gimsuy]*\.test\(\s*(?:req|request|ctx)\.", I), "SAST-VALID-001",
      "Validation regex is not anchored (^...$), so any input containing a match passes.", C.MEDIUM, view="code"),
    P(rx(r"['\"]?\$where['\"]?\s*:"), "SAST-NOSQL-001", "$where runs JavaScript inside MongoDB.", C.MEDIUM),
    P(rx(rf"\breq\.(?:body|query|params|cookies)\.{_SENSITIVE_PARAM}\b"), "SAST-DESIGN-003",
      "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(r"\bcsrf\s*:\s*false\b"), "SAST-AUTHZ-001", "CSRF protection is disabled.", C.MEDIUM),
    P(rx(r"\bfs\.\w+\s*\([^)\n]*\b0o?7[0-7][67]\b|\bfs\.\w+\s*\([^)\n]*\b0o?666\b|\bmode\s*:\s*0o?7[0-7][67]\b"),
      "SAST-AUTHZ-002", "World-writable file permissions."),
    P(rx(r"(?:cookie|session)[\s\S]{0,300}?\bsecure\s*:\s*false\b", I), "SAST-CONF-004",
      "Cookie configured with secure: false.", C.MEDIUM),
    P(rx(r"(?:cookie|session)[\s\S]{0,300}?\bhttpOnly\s*:\s*false\b", I), "SAST-CONF-007",
      "Cookie configured with httpOnly: false.", C.MEDIUM),
    P(rx(r"(?:path\.(?:join|resolve)|fs\.\w+|\.mv)\s*\([^)\n]*\.originalname\b"), "SAST-DESIGN-001",
      "The upload is stored under the client-supplied file name.", C.MEDIUM),
    P(rx(r"(?:path\.(?:join|resolve)|fs\.\w+|\.mv)\s*\([^)\n]*\b(?:\w*[fF]ile|\w*[uU]pload\w*|files(?:\.\w+|\[[^\]\n]+\]))\.name\b"),
      "SAST-DESIGN-001", "The upload is stored under the client-supplied file name.", C.MEDIUM,
      unless=rx(r"\breaddir(?:Sync)?\b|\bwithFileTypes\b")),        # the entries of a folder, not an upload
    P(rx(r"\.cookie\s*\((?![^\n]*(?:random|uuid|nanoid|crypto\.))\s*['\"][^'\"\n]*(?:sess|token|auth|sid\b|remember)"
         r"[^'\"\n]*['\"]\s*,[^\n]*\b(?:Date\.now\(\)|new\s+Date\(\)\.getTime\(\)|process\.hrtime|performance\.now\(\))",
         I), "SAST-SESS-001", "A session or token cookie is set from the clock: anyone can guess the next one. "
      "Use crypto.randomBytes() or crypto.randomUUID().", C.MEDIUM),
    P(rx(r"(?:\bres|\.status\([^)\n]*\))\.(?:send|json|write|end)\s*\(\s*(?:err|error|e|ex|exception)(?:\.(?:stack|message))?\s*\)|\bres\.\w+\([^)\n]*\.stack\b"),
      "SAST-DESIGN-002", "Error details are sent to the client.", C.MEDIUM),
    P(rx(r"\bres\.(?:send|json|jsonp)\s*\(\s*process\.env\b"), "SAST-INFO-001", "process.env is sent to the client."),
    P(rx(r"\b(?:new\s+\w+|\.create|\.insertOne|\.insertMany|\.update|\.updateOne|\.findByIdAndUpdate|\.findOneAndUpdate|Object\.assign|\.build|\.set)\s*\([^)\n]*\breq\.body\s*[,)]|\.\.\.req\.body\b"),
      "SAST-INTEG-004", "The whole request body is bound to a model.", C.MEDIUM),
    P(rx(r"\bignoreExpiration\s*:\s*true"), "SAST-AUTH-001", "JWT expiry is not checked.", C.MEDIUM),
    # Express res.cookie(name, value) with no options object: no Secure, HttpOnly or SameSite
    P(rx(r"\bres\.cookie\(\s*['\"`](?P<at>[^'\"`]*(?:sess|sid|token|auth|jwt|login|remember)[^'\"`]*)['\"`]\s*,"
         r"(?:[^,()]|\([^()]*\))+\)", I),
      "SAST-CONF-004", "A session cookie is set without options: no Secure, HttpOnly or SameSite flag.", C.MEDIUM),
    # CORS that reflects any origin and allows credentials: any site can make credentialed requests
    P(rx(r"(?:\bcors|\brequire\(\s*['\"]cors['\"]\s*\))\(\s*\{(?=[^}]*\bcredentials\s*:\s*true)(?=[^}]*\borigin\s*:\s*(?:true\b|\(|function\b|\w+\s*=>|"
         r"\[?\s*/\.\*/))[^}]*\}"),
      "SAST-CONF-003", "CORS reflects any origin and allows credentials, so any site can read authenticated responses."),
    P(rx(r"Access-Control-Allow-Origin['\"]\s*,\s*(?:req|request)\.(?:headers\.origin|header\(\s*['\"]origin)", I),
      "SAST-CONF-003", "The request's Origin is echoed in Access-Control-Allow-Origin.", C.MEDIUM),
    P(rx(r"\bjwt\.decode\s*\("), "SAST-AUTH-001", "jwt.decode() does not verify the signature; use jwt.verify().", C.LOW,
      S.MEDIUM, view="masked"),
    P(rx(r"\b(?:console|logger|log)\.\w+\([^;\n]*\b\w*(?:password|passwd|secret|token|apiKey|api_key)\w*\b", I), "SAST-LOG-002",
      "A secret is written to the log.", C.MEDIUM, view="masked"),
    P(rx(r"\bcatch\s*(?:\(\s*[\w$]*\s*\))?\s*\{\s*\}"), "SAST-LOG-003", "Empty catch block.", C.MEDIUM, view="masked"),
    P(rx(r"\bcreateCipheriv\s*\(\s*[^,]+,\s*(?:['\"`]|Buffer\.from\(\s*['\"`])"), "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\bcreateCipheriv\s*\(\s*[^,]+,\s*[^,]+,\s*(?:['\"`]|Buffer\.(?:alloc|from)\(\s*(?:\d|['\"`]|\[))"), "SAST-CRYPTO-012",
      "Constant IV."),
    P(rx(r"\bpadding\s*:\s*(?:crypto\.)?constants\.RSA_(?:PKCS1|NO)_PADDING"), "SAST-CRYPTO-011", "RSA without OAEP padding."),
    P(rx(r"createHash\(\s*['\"]\w+['\"]\s*\)\s*\.update\(\s*[\w.]*(?:password|passwd|pwd)", I), "SAST-CRYPTO-013",
      "Password hashed with a fast hash."),
    P(rx(r"\bpbkdf2(?:Sync)?\s*\([^,]+,[^,]+,\s*\d{1,4}\s*,"), "SAST-CRYPTO-013", "PBKDF2 with fewer than 10,000 iterations."),
    P(rx(r"\bbcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\((?:[^,()]+,)?\s*[1-9]\s*[,)]"), "SAST-CRYPTO-013", "bcrypt cost below 10.",
      C.MEDIUM),
    P(rx(r"checkServerIdentity\s*:\s*(?:\([^)]*\)\s*=>\s*(?:undefined|null|\{\s*\})|function\s*\([^)]*\)\s*\{\s*(?:return\s*(?:undefined|null)?;?\s*)?\})"),
      "SAST-CRYPTO-015", "TLS hostname check disabled."),
    P(rx(r"hostVerifier\s*:\s*(?:\([^)]*\)\s*=>\s*true|function[^{]*\{\s*return\s+true)"), "SAST-CRYPTO-008", "SSH host key not verified."),
    P(rx(r"modulusLength\s*:\s*(?:512|768|1024)\b"), "SAST-CRYPTO-005", "RSA key below 2048 bits."),
    P(rx(rf"(?:fetch|axios(?:\.\w+)?|https?\.(?:get|request)|got|request|superagent\.\w+|\$\.(?:ajax|get|post)|new\s+WebSocket|new\s+EventSource)\s*\(\s*['\"`](?:http|ws|ftp)://{_LOCAL_HOST}"),
      "SAST-NET-001", "Request sent over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"`]\w*(?:token|password|passwd|secret|jwt|api_?key|credential)", I),
      "SAST-STORE-001", "A secret is stored in web storage (readable by any script on the page)."),
    P(rx(r"\.postMessage\s*\([^;\n]*,\s*['\"`]\*['\"`]\s*\)"), "SAST-WEB-001", "postMessage targets any origin ('*')."),
    P(rx(r"(?:(?<![\w$.)\]])|\b(?:window|globalThis)\.)addEventListener\s*\(\s*['\"`]message['\"`]"), "SAST-WEB-001",
      "Message handler does not check event.origin.", C.MEDIUM,
      # a (service) worker gets messages from its own site only
      unless=rx(r"\.origin\b|skipWaiting|clients\.claim|importScripts|EventListener\s*\(\s*['\"`](?:fetch|install|activate)['\"`]")),
    P(rx(r"\bnew\s+Buffer\s*\("), "SAST-MEM-004", "new Buffer() is deprecated and may expose uninitialised memory; use Buffer.from/alloc."),
    P(rx(r"\bBuffer\.allocUnsafe(?:Slow)?\s*\("), "SAST-MEM-004", "Buffer.allocUnsafe() returns uninitialised memory.", C.LOW),
    P(rx(r"\bnoent\s*:\s*true"), "SAST-XXE-001", "XML parsing with entity substitution (noent) enables XXE."),
    P(rx(r"\bhuge\s*:\s*true|\bprocessEntities\s*:\s*true"), "SAST-XXE-002", "XML entity expansion is not limited.", C.MEDIUM),
    P(rx(r"\b(?:bodyParser|express)\.(?:json|urlencoded|text|raw)\s*\(\s*\{[^}]*limit\s*:\s*['\"`]\d{3,}\s*mb", I), "SAST-DOS-001",
      "Very large request body limit."),
]
JAVASCRIPT.sinks[:] = [s for s in JAVASCRIPT.sinks if s.label != "dynamic require()" or s.category == "lib"]

# ----------------------------------------------------------------------------------------------
# Java / Kotlin additions
# ----------------------------------------------------------------------------------------------
JAVA.sinks[:] = [Sink(rx(r"\b\w*[eE]ngine\.eval\s*\("), "code", "script engine eval()") if s.label == "script/expression evaluation"
                 else s for s in JAVA.sinks]
JAVA.patterns[:] = [
    P(rx(r"TrustAllCerts|X509TrustManager\s*\(\s*\)\s*\{"), "SAST-CRYPTO-004", "Certificate verification disabled.", C.MEDIUM)
    if p.rule_id == "SAST-CRYPTO-004" and "NoopHostnameVerifier" in p.pattern.pattern else p
    for p in JAVA.patterns
]
_JAVA_LOG = r"\b(?:log|logger|LOG|LOGGER|Log|Logger|log4j|slf4j)\.(?:info|debug|warn|warning|error|trace|fatal|severe|fine|finer|config)\s*\("
JAVA.sinks += [
    Sink(rx(r"\.(?:parseExpression|createValueExpression|createMethodExpression)\s*\(|\b(?:Ognl|OgnlUtil|MVEL)\.\w+\s*\(|\belProcessor\.eval\s*\("),
         "el", "expression-language evaluation"),
    Sink(rx(r"\.lookup\s*\("), "jndi", "JNDI lookup()"),
    Sink(rx(r"\bClass\.forName\s*\(|\.loadClass\s*\(|\.getMethod\s*\(|\.getDeclaredMethod\s*\(|\.getField\s*\("), "reflection",
         "reflection (Class.forName / getMethod)"),
    Sink(rx(r"\bString\.format\s*\(|\.printf\s*\(|\bMessageFormat\.format\s*\("), "fmt", "format string", arg=0),
    Sink(rx(r"\bSystem\.(?:load|loadLibrary)\s*\(|\bRuntime\.getRuntime\(\)\.(?:load|loadLibrary)\s*\("), "lib", "System.loadLibrary()"),
    Sink(rx(r"\bSystem\.setProperty\s*\(|\.setCatalog\s*\(|\.setSchema\s*\("), "setting", "System.setProperty()/setCatalog()"),
    Sink(rx(r"\.(?:setHeader|addHeader)\s*\(|\bnew\s+Cookie\s*\("), "header", "HTTP response header"),
    Sink(rx(_JAVA_LOG), "log", "logger call"),
    Sink(rx(r"\bPattern\.compile\s*\(|\.matches\s*\(|\.replaceAll\s*\(|\.replaceFirst\s*\("), "regex", "regular expression", arg=0),
    Sink(rx(r"\bnew\s+(?:byte|char|int|long|Object|String)\s*\["), "alloc", "array allocation", kind="index"),
    Sink(rx(r"\bByteBuffer\.allocate(?:Direct)?\s*\("), "alloc", "ByteBuffer.allocate()"),
    Sink(rx(r"\bThread\.sleep\s*\(|\bTimeUnit\.\w+\.sleep\s*\("), "dos", "Thread.sleep()"),
    Sink(rx(r"\bsession\.setAttribute\s*\(|\.getSession\([^)]*\)\.setAttribute\s*\(|\.putValue\s*\("), "session",
         "HttpSession.setAttribute()", arg=1),
    Sink(rx(r"\bnew\s+(?:Socket|DatagramSocket|InetSocketAddress)\s*\(|\bInetAddress\.getByName\s*\(|\bSocketChannel\.open\s*\("),
         "dest", "socket destination"),
    Sink(rx(r"\b(?:BasicDBObject|Document|BsonDocument)\.parse\s*\("), "nosql", "MongoDB query document"),
    Sink(rx(r"\bVelocity\.evaluate\s*\("), "ssti", "Velocity.evaluate()", arg=3),
    Sink(rx(r"\bnew\s+Template\s*\("), "ssti", "template constructed from a string"),
]
JAVA.patterns += _common_patterns("\"") + [
    _timing(r"==|!="),
    P(rx(rf"\b{_SECRETISH}\.equals\s*\(|\bArrays\.equals\s*\(\s*\w*(?:hmac|sig|signature|digest|mac)", I), "SAST-CRYPTO-014",
      "Secret compared with equals(); use MessageDigest.isEqual().", C.MEDIUM, view="masked"),
    P(rx(r"ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|setHostnameVerifier\(\s*\([^)]*\)\s*->\s*true|(?:boolean\s+)?verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true"),
      "SAST-CRYPTO-015", "Hostname verification disabled."),
    P(rx(r"\.csrf\(\s*\)\s*\.disable\(\)|\.csrf\(\s*(?:AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\(\))\s*\)|\bcsrf\s*\{\s*(?:it\.)?disable\(\)\s*\}"),
      "SAST-AUTHZ-001", "Spring Security CSRF protection disabled."),
    P(rx(r"\.anyRequest\(\)\s*\.permitAll\(\)|\.(?:requestMatchers|antMatchers|mvcMatchers)\(\s*\"/\*\*\"\s*\)\s*\.permitAll\(\)|\bweb\.ignoring\(\)\s*\.(?:anyRequest|antMatchers\(\s*\"/\*\*\")|@PreAuthorize\(\s*\"permitAll\(\)\"\s*\)"),
      "SAST-AUTHZ-003", "Authorization is disabled for every request."),
    P(rx(r"PosixFilePermissions\.fromString\(\s*\"[rwx-]{7}w[x-]\"|\.set(?:Writable|Readable|Executable)\(\s*true\s*,\s*false\s*\)|PosixFilePermission\.OTHERS_WRITE"),
      "SAST-AUTHZ-002", "File is made accessible to every user."),
    P(rx(r"\.setSecure\(\s*false\s*\)"), "SAST-CONF-004", "Cookie Secure flag is off."),
    P(rx(r"\.setHttpOnly\(\s*false\s*\)"), "SAST-CONF-007", "Cookie HttpOnly flag is off."),
    P(rx(r"\bnew\s+Cookie\s*\("), "SAST-CONF-007", "Cookie created without setHttpOnly(true).", C.LOW, unless=rx(r"setHttpOnly\s*\(\s*true|HttpOnly")),
    P(rx(r"(?:new\s+File|Paths\.get|Path\.of|\.resolve|\.transferTo)\s*\([^;]*(?:getOriginalFilename|getSubmittedFileName)\(\)"),
      "SAST-DESIGN-001", "The upload is stored under the client-supplied file name."),
    P(rx(r"\.printStackTrace\(\s*\)"), "SAST-DESIGN-002", "printStackTrace() exposes internals; log the exception instead.", C.LOW,
      view="masked"),
    P(rx(r"getWriter\(\)\.\w+\([^;]*\b(?:e|ex|exc|exception|t|err)\.(?:getMessage|getStackTrace|toString|getLocalizedMessage)\("),
      "SAST-DESIGN-002", "Exception details are written to the response."),
    P(rx(r"getWriter\(\)\.\w+\([^;]*System\.(?:getProperty|getenv)\("), "SAST-INFO-002", "System properties are written to the response."),
    P(rx(r"@EnableWebSecurity\(\s*debug\s*=\s*true"), "SAST-CONF-001", "Spring Security debug mode is on."),
    P(rx(rf"getParameter\(\s*\"{_SENSITIVE_PARAM}\"", I), "SAST-DESIGN-003", "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(_JAVA_LOG + r"[^;\n]*\b\w*(?:password|passwd|secret|token|apiKey|credential)\w*\b", I), "SAST-LOG-002",
      "A secret is written to the log.", C.MEDIUM, view="masked"),
    P(rx(r"\bcatch\s*\(\s*(?:final\s+)?(?:Exception|Throwable|RuntimeException|Error)\s+\w+\s*\)\s*\{\s*\}"), "SAST-LOG-003",
      "Broad exception caught and ignored.", C.MEDIUM, view="masked"),
    P(rx(r"\bnew\s+SecretKeySpec\s*\(\s*(?:\"[^\"]*\"\.getBytes|new\s+byte\[\]\s*\{)"), "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\bnew\s+(?:IvParameterSpec|GCMParameterSpec)\s*\((?:\s*\d+\s*,)?\s*(?:\"[^\"]*\"\.getBytes|new\s+byte\s*\[\s*\d+\s*\]|new\s+byte\[\]\s*\{)"),
      "SAST-CRYPTO-012", "Constant IV."),
    P(rx(r"Cipher\.getInstance\(\s*\"RSA(?:/(?:ECB|NONE)/(?:PKCS1Padding|NoPadding))?\"", I), "SAST-CRYPTO-011", "RSA without OAEP padding."),
    P(rx(r"\bKeyGenerator\.getInstance\s*\("), "SAST-CRYPTO-009", "KeyGenerator is used without init(keySize, SecureRandom).", C.MEDIUM,
      unless=rx(r"\.init\s*\(")),
    P(rx(r"\bnew\s+PBEKeySpec\s*\(\s*\w+\s*\)"), "SAST-CRYPTO-009", "PBEKeySpec without a salt or iteration count."),
    P(rx(r"\bnew\s+(?:Secure)?Random\s*\(\s*(?:\d+L?|System\.(?:currentTimeMillis|nanoTime)\(\))\s*\)|\.setSeed\s*\(\s*(?:\d+L?|System\.(?:currentTimeMillis|nanoTime)\(\)|\"[^\"]*\"\.getBytes\(\))\s*\)"),
      "SAST-CRYPTO-010", "Random generator seeded with a constant or the clock."),
    P(rx(r"\bnew\s+PBEKeySpec\s*\([^;]*,\s*\d{1,4}\s*[,)]"), "SAST-CRYPTO-013", "PBKDF2 with fewer than 10,000 iterations."),
    P(rx(r"\b(?:StandardPasswordEncoder|MessageDigestPasswordEncoder|Md5PasswordEncoder|ShaPasswordEncoder|LdapShaPasswordEncoder)\b|\bBCrypt\.gensalt\(\s*[1-9]\s*\)|\bnew\s+BCryptPasswordEncoder\(\s*[1-9]\s*\)"),
      "SAST-CRYPTO-013", "Weak password hashing."),
    P(rx(r"MessageDigest[^;\n]*\.digest\(\s*\w*(?:password|passwd|pwd)", I), "SAST-CRYPTO-013", "Password hashed with a fast hash."),
    P(rx(r"\bNoOpPasswordEncoder\.getInstance\s*\(|\"\{noop\}"), "SAST-STORE-002", "Passwords stored without hashing."),
    P(rx(r"\"StrictHostKeyChecking\"\s*,\s*\"no\"|\bnew\s+PromiscuousVerifier\s*\(|AcceptAllServerKeyVerifier"), "SAST-CRYPTO-008",
      "SSH host key not verified."),
    P(rx(rf"(?:\bnew\s+URL|\bURI\.create|getForObject|getForEntity|postForObject|postForEntity|exchange|\.uri)\s*\(\s*\"(?:http|ftp)://{_LOCAL_HOST}"),
      "SAST-NET-001", "Request sent over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"\bnew\s+Socket\s*\("), "SAST-NET-001", "Plain (non-TLS) socket.", C.LOW, view="masked"),
    P(rx(r"\.(?:putString|setProperty)\s*\(\s*\"\w*(?:password|passwd|token|secret)\w*\"", I), "SAST-STORE-001",
      "A secret is stored in cleartext preferences/properties.", C.MEDIUM),
    P(rx(r"\b(?:\w*[tT]hread|Thread\.currentThread\(\))\.(?:stop|suspend|resume)\s*\(\s*\)|\bRuntime\.runFinalizersOnExit|\bSystem\.runFinalizersOnExit|\bsun\.misc\.Unsafe\b"),
      "SAST-MEM-004", "Deprecated, unsafe API."),
    P(rx(r"(?<!final )\bString\s+\w*(?:password|passwd|pwd)\w*\s*=(?!=)", I), "SAST-MEM-012",
      "Password held in an immutable String; use char[] and clear it.", C.LOW, view="masked"),
    P(rx(r"\bnew\s+String\s*\(\s*\w+\.getPassword\(\)\s*\)"), "SAST-MEM-012", "Password copied into an immutable String."),
    P(rx(r"\bJwts\.parser\(\)[^;]*\.parse\s*\(|\bJWT\.decode\s*\(|\bAlgorithm\.none\s*\(\)"), "SAST-AUTH-001",
      "JWT parsed without signature verification.", C.MEDIUM),
    P(rx(r"@RequestBody\s+(?!@Valid|@Validated)(?:final\s+)?(?!String\b|Map\b|byte\b)[A-Z]\w*(?:<[^>]*>)?\s+\w+"), "SAST-VALID-001",
      "Request body is bound without @Valid.", C.LOW, S.LOW, view="masked"),
    P(rx(r"\.addJavascriptInterface\s*\("), "SAST-MOBILE-002", "A Java object is exposed to WebView JavaScript."),
]

# ----------------------------------------------------------------------------------------------
# C# additions (also used by the ASPX pack)
# ----------------------------------------------------------------------------------------------
_CS_LOG = r"\b(?:_?log(?:ger)?|_?Log(?:ger)?)\.(?:Log\w*|Info\w*|Debug\w*|Warn\w*|Error\w*|Trace\w*|Fatal\w*|Critical\w*|Verbose)\s*\("
CSHARP_EXTRA_SINKS = [
    Sink(rx(r"\bEngine\.Razor\.(?:RunCompile|Compile|AddTemplate)\s*\(|\bRazor\.Parse\s*\(|\bTemplate\.Parse\s*\("), "ssti",
         "template compiled from a string", arg=0),
    Sink(rx(r"\bCSharpScript\.(?:EvaluateAsync|RunAsync|Create)\s*\(|\.CompileAssemblyFromSource\s*\(|\bCSharpSyntaxTree\.ParseText\s*\("),
         "code", "runtime code compilation"),
    Sink(rx(r"\bType\.GetType\s*\(|\bActivator\.CreateInstance\s*\(|\bAssembly\.(?:Load|LoadFrom|LoadFile)\s*\(|\.GetMethod\s*\(|\.InvokeMember\s*\("),
         "reflection", "reflection (Type.GetType / Activator)"),
    Sink(rx(r"\bResponse\.(?:AddHeader|AppendHeader|SetCookie|AppendCookie)\s*\(|\.Headers\.(?:Add|Append|TryAddWithoutValidation)\s*\("),
         "header", "HTTP response header"),
    Sink(rx(r"\.Headers\s*\[[^\]\n]+\]\s*=(?!=)"), "header", "HTTP response header", kind="stmt"),
    Sink(rx(_CS_LOG), "log", "logger call"),
    Sink(rx(r"\bnew\s+Regex\s*\("), "regex", "Regex constructor", arg=0),
    Sink(rx(r"\bRegex\.(?:IsMatch|Match|Matches|Replace|Split)\s*\("), "regex", "Regex pattern", arg=1),
    Sink(rx(r"\.(?:SelectNodes|SelectSingleNode)\s*\(|\bXPathExpression\.Compile\s*\(|\b\w*[nN]av(?:igator)?\.(?:Evaluate|Select|Compile)\s*\("),
         "xpath", "XPath query", arg=0),
    Sink(rx(r"\bSession\s*\[[^\]\n]+\]\s*=(?!=)"), "session", "Session[...] assignment", kind="stmt"),
    Sink(rx(r"\.Session\.Set(?:String|Int32)?\s*\("), "session", "Session.SetString()", arg=1),
    Sink(rx(r"\bnew\s+(?:TcpClient|UdpClient|IPEndPoint)\s*\(|\bDns\.GetHostEntry\s*\(|\bIPAddress\.Parse\s*\("), "dest",
         "socket destination"),
    Sink(rx(r"\bThread\.Sleep\s*\(|\bTask\.Delay\s*\("), "dos", "Thread.Sleep()"),
    Sink(rx(r"\bnew\s+(?:byte|char|int|long|string|object)\s*\["), "alloc", "array allocation", kind="index"),
    Sink(rx(r"\bnew\s+DirectorySearcher\s*\("), "ldap", "DirectorySearcher"),
    Sink(rx(r"\bConfigurationManager\.AppSettings\s*\[[^\]\n]+\]\s*=(?!=)|\bEnvironment\.SetEnvironmentVariable\s*\("), "setting",
         "configuration setting"),
]
CSHARP_EXTRA_PATTERNS = [
    _timing(r"==|!="),
    P(rx(r"\b\w*(?:hmac|signature|digest|mac|hash)\w*\.SequenceEqual\s*\(", I), "SAST-CRYPTO-014",
      "MAC compared with SequenceEqual(); use CryptographicOperations.FixedTimeEquals().", C.MEDIUM, view="masked"),
    P(rx(r"\[IgnoreAntiforgeryToken\b|\.IgnoreAntiforgeryToken\s*\(|\.DisableAntiforgery\s*\("), "SAST-AUTHZ-001",
      "Anti-forgery (CSRF) validation is disabled."),
    P(rx(r"\[AllowAnonymous\]"), "SAST-AUTHZ-003", "Endpoint allows anonymous access; check it is meant to be public.", C.LOW, S.LOW),
    P(rx(r"\[ValidateInput\(\s*false\s*\)\]|\[AllowHtml\]|ValidateRequest\s*=\s*\"?false|requestValidationMode\s*=\s*\"2\.0\"", I),
      "SAST-VALID-001", "ASP.NET request validation is disabled."),
    P(rx(r"(?<![\w.])Secure\s*=\s*false\b|CookieSecurePolicy\.None\b|requireSSL\s*=\s*\"false\"", I), "SAST-CONF-004",
      "Cookie Secure flag is off."),
    P(rx(r"(?<![\w.])HttpOnly\s*=\s*false\b|HttpOnlyPolicy\.None\b|httpOnlyCookies\s*=\s*\"false\"", I), "SAST-CONF-007",
      "Cookie HttpOnly flag is off."),
    P(rx(r"\.UseDeveloperExceptionPage\s*\("), "SAST-DESIGN-002", "The developer exception page shows stack traces to clients.",
      unless=rx(r"IsDevelopment\s*\(")),
    P(rx(r"(?:Response\.Write|return\s+(?:BadRequest|StatusCode|Content|Ok|Problem|Json))\s*\([^;]*\b(?:ex|e|exc|exception|err)\.(?:Message|StackTrace|ToString\(\))"),
      "SAST-DESIGN-002", "Exception details are returned to the client."),
    P(rx(r"(?:Response\.Write|(?:return|=>)\s*(?:Ok|Json|Content))\s*\([^;]*Environment\.(?:GetEnvironmentVariables?|MachineName|UserName)\b|(?:Response\.Write|(?:return|=>)\s*(?:Ok|Json|Content))\s*\([^;]*\bConfiguration\s*\[\s*\"ConnectionStrings"),
      "SAST-INFO-001", "Server environment or configuration data is returned to the client."),
    P(rx(r"\bLog\.(?:Debug|Info|Verbose)\s*\([^;]*\b\w*(?:password|token|ssn|creditcard|cardnumber)\w*\b", I), "SAST-INFO-001",
      "Sensitive value written to the device log (readable by other apps on old Android versions).", C.MEDIUM, view="masked"),
    P(rx(r"\.SaveAs\s*\([^;]*\.FileName\b|Path\.Combine\s*\([^;]*\.FileName\b(?!\s*\()(?![^;]*(?:GetFileName|GetRandomFileName))"),
      "SAST-DESIGN-001", "The upload is stored under the client-supplied file name."),
    P(rx(rf"Request\.(?:Form|QueryString|Query|Cookies)\s*\[\s*\"{_SENSITIVE_PARAM}\"", I), "SAST-DESIGN-003",
      "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(_CS_LOG + r"[^;\n]*\b\w*(?:password|passwd|secret|token|apiKey|credential)\w*\b", I), "SAST-LOG-002",
      "A secret is written to the log.", C.MEDIUM, view="masked"),
    P(rx(r"\bcatch\s*(?:\(\s*(?:System\.)?Exception(?:\s+\w+)?\s*\))?\s*\{\s*\}"), "SAST-LOG-003", "Broad exception caught and ignored.",
      C.MEDIUM, view="masked"),
    P(rx(r"\.Key\s*=\s*(?:Encoding\.\w+\.GetBytes\(\s*\"|new\s+byte\[\]\s*\{|Convert\.FromBase64String\(\s*\")|\bCreate(?:En|De)cryptor\s*\(\s*(?:Encoding\.\w+\.GetBytes\(\s*\"|new\s+byte\[\]\s*\{)"),
      "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\.IV\s*=\s*(?:new\s+byte\s*\[|Encoding\.\w+\.GetBytes\(\s*\")|\bCreate(?:En|De)cryptor\s*\([^,()]+,\s*(?:new\s+byte|Encoding\.\w+\.GetBytes\(\s*\")"),
      "SAST-CRYPTO-012", "Constant IV."),
    P(rx(r"\.Encrypt\s*\([^,()]+,\s*(?:false|RSAEncryptionPadding\.Pkcs1)\s*\)"), "SAST-CRYPTO-011", "RSA without OAEP padding."),
    P(rx(r"\bnew\s+(?:RSA|DSA)CryptoServiceProvider\s*\(\s*(?:512|768|1024)\s*\)|\bRSA\.Create\s*\(\s*(?:512|768|1024)\s*\)|\.KeySize\s*=\s*(?:512|768|1024)\b"),
      "SAST-CRYPTO-005", "Key below 2048 bits."),
    P(rx(r"\bnew\s+Random\s*\(\s*(?:\d+|Environment\.TickCount\w*|DateTime\.\w+\.\w+|\(int\)\s*DateTime\.\w+\.\w+)\s*\)"), "SAST-CRYPTO-010",
      "Random seeded with a constant or the clock."),
    P(rx(r"\bnew\s+Rfc2898DeriveBytes\s*\([^;]*,\s*\d{1,4}\s*[,)]|Rfc2898DeriveBytes\.Pbkdf2\s*\([^;]*,\s*\d{1,4}\s*,"), "SAST-CRYPTO-013",
      "PBKDF2 with fewer than 10,000 iterations."),
    P(rx(r"(?:password|passwd|pwd)\w*[^;\n]*\b(?:SHA256|SHA1|MD5|SHA512|SHA384)\.(?:Create|HashData)\b|\b(?:SHA256|SHA1|MD5|SHA512)\.HashData\s*\([^;]*(?:password|passwd|pwd)", I),
      "SAST-CRYPTO-013", "Password hashed with a fast hash."),
    P(rx(r"\bBCrypt\.(?:HashPassword|GenerateSalt)\s*\((?:[^;,()]+,)?\s*[1-9]\s*\)"), "SAST-CRYPTO-013", "bcrypt work factor below 10.", C.MEDIUM),
    P(rx(rf"\bnew\s+Uri\s*\(\s*\"http://{_LOCAL_HOST}|\.(?:GetAsync|PostAsync|GetStringAsync|GetStreamAsync|DownloadString|DownloadFile|OpenRead)\s*\(\s*\"(?:http|ftp)://{_LOCAL_HOST}|WebRequest\.Create\s*\(\s*\"(?:http|ftp)://{_LOCAL_HOST}"),
      "SAST-NET-001", "Request sent over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"\bEnableSsl\s*=\s*false\b"), "SAST-NET-001", "SMTP without TLS."),
    P(rx(r"\b(?:Preferences|Settings)\.Set\s*\(\s*\"\w*(?:password|token|secret)", I), "SAST-STORE-001",
      "A secret is stored in cleartext preferences.", C.MEDIUM),
    P(rx(r"\bunsafe\s*\{|\bstackalloc\b|\bMarshal\.(?:Copy|PtrToStructure|AllocHGlobal|ReadIntPtr|WriteIntPtr)\s*\("), "SAST-MEM-004",
      "Unsafe memory access.", C.LOW, view="masked"),
    P(rx(r"(?<!const )\bstring\s+\w*(?:password|passwd|pwd)\w*\s*=(?!=)", I), "SAST-MEM-012",
      "Password held in an immutable string that cannot be cleared.", C.LOW, view="masked"),
    P(rx(r"MaxCharactersFromEntities\s*=\s*0\b"), "SAST-XXE-002", "Entity expansion is unlimited."),
    P(rx(r"\bnew\s+Regex\s*\((?![^;]*TimeSpan)"), "SAST-DOS-002", "Regex without a match timeout.", C.LOW, S.LOW, view="masked"),
    P(rx(r"MaxRequestBodySize\s*=\s*null|\[DisableRequestSizeLimit\]|maxRequestLength\s*=\s*\"\d{7,}\"|maxAllowedContentLength\s*=\s*\"\d{10,}\""),
      "SAST-DOS-001", "Request size limit removed."),
    P(rx(r"\b(?:ValidateIssuerSigningKey|RequireSignedTokens|ValidateLifetime|RequireExpirationTime)\s*=\s*false\b"), "SAST-AUTH-001",
      "JWT validation is weakened."),
    P(rx(r"\b(?:ValidateAudience|ValidateIssuer)\s*=\s*false\b"), "SAST-JWT-005", "JWT audience/issuer is not checked.", C.MEDIUM),
    P(rx(r"\bAddJavascriptInterface\s*\("), "SAST-MOBILE-002", "A .NET object is exposed to WebView JavaScript."),
] + _common_patterns("\"")
CSHARP.sinks += CSHARP_EXTRA_SINKS
CSHARP.patterns += CSHARP_EXTRA_PATTERNS

# ----------------------------------------------------------------------------------------------
# PHP additions
# ----------------------------------------------------------------------------------------------
PHP.sinks[:] = [
    Sink(rx(r"\b(?:include|require)(?:_once)?\b"), "include", "include/require (file inclusion)", kind="stmt")
    if s.label.startswith("include/require") else
    Sink(s.pattern, "redirect", s.label, require=rx(r"^\s*[\"']\s*location\s*:", I)) if s.label.startswith("header()") else s
    for s in PHP.sinks
]
PHP.sinks += [
    Sink(rx(r"\bheader\s*\("), "header", "header()", require=rx(r"^(?!\s*[\"']\s*location\s*:)", I)),
    Sink(rx(r"\b(?:setcookie|setrawcookie)\s*\("), "header", "setcookie()", arg=1),
    Sink(rx(r"\b(?:preg_match|preg_match_all|preg_replace|preg_split|preg_grep)\s*\("), "regex", "preg_* pattern", arg=0),
    Sink(rx(r"\b(?:sleep|usleep|str_repeat|range)\s*\("), "dos", "sleep()/str_repeat()"),
    Sink(rx(r"\b(?:fsockopen|pfsockopen|stream_socket_client|socket_connect)\s*\("), "dest", "socket destination"),
    Sink(rx(r"\$_SESSION\s*\[[^\]\n]*\]\s*=(?!=)"), "session", "$_SESSION assignment", kind="stmt"),
    Sink(rx(r"\bsession_id\s*\("), "session_id", "session_id()"),
    Sink(rx(r"\b(?:mail|mb_send_mail)\s*\("), "mail", "mail() recipients/headers"),
    Sink(rx(r"->(?:find|findOne|aggregate|updateOne|updateMany|deleteOne|deleteMany|count)\s*\("), "nosql", "MongoDB query"),
    Sink(rx(r"->(?:createTemplate|render)\s*\(|\bTwig_Template\b|\bnew\s+\\?Twig\\Loader\\ArrayLoader\s*\("), "ssti",
         "template compiled from a string", arg=0, require=rx(r"^\s*\$")),
    Sink(rx(r"\b(?:error_log|syslog)\s*\(|->(?:info|debug|warning|error|notice|critical|alert|emergency|log)\s*\("), "log", "logger call"),
    Sink(rx(r"\b(?:ini_set|putenv|set_include_path)\s*\("), "setting", "ini_set()/putenv()"),
    Sink(rx(r"\b(?:call_user_func|call_user_func_array|forward_static_call)\s*\("), "reflection", "call_user_func()", arg=0),
    Sink(rx(r"\bnew\s+(?=\$)"), "reflection", "new $class", kind="stmt"),
    Sink(rx(r"\b(?:dl|ffi_load|FFI::(?:cdef|load))\s*\("), "lib", "native library load"),
    Sink(rx(r"\b(?:printf|sprintf|vsprintf|vprintf)\s*\("), "fmt", "format string", arg=0),
    Sink(rx(r"\$(?:mc|memcache\w*|memcached|cache)->(?:set|add|replace|get|delete|increment|decrement)\s*\("), "memcache", "memcache key",
         arg=0),
]
PHP.patterns += _common_patterns() + [
    _timing(r"===?|!==?"),
    P(rx(r"\bsession_start\s*\("), "SAST-AUTH-003", "Session is never regenerated after login (no session_regenerate_id).", C.LOW,
      unless=rx(r"session_regenerate_id|session\.use_strict_mode")),
    P(rx(r"session\.use_only_cookies['\"]\s*,\s*['\"]?(?:0|off|false)|session\.use_trans_sid['\"]\s*,\s*['\"]?(?:1|on|true)", I),
      "SAST-AUTH-003", "Session id accepted from the URL."),
    P(rx(r"\bsetcookie\s*\((?:[^,()]+,){5}\s*false\b"), "SAST-CONF-004", "setcookie() with secure=false."),
    P(rx(r"\bsetcookie\s*\((?:[^,()]+,){6}\s*false\b|session\.cookie_httponly['\"]\s*,\s*['\"]?(?:0|off|false)|['\"]httponly['\"]\s*=>\s*false", I),
      "SAST-CONF-007", "Cookie without HttpOnly."),
    P(rx(r"\bsetcookie\s*\(\s*['\"][^'\"]*['\"]\s*,[^;]*\)\s*;"), "SAST-CONF-007", "setcookie() without the httponly argument.", C.LOW,
      unless=rx(r"httponly|session\.cookie_httponly", I)),
    P(rx(r"session\.cookie_secure['\"]\s*,\s*['\"]?(?:0|off|false)|['\"]secure['\"]\s*=>\s*false", I), "SAST-CONF-004", "Cookie without Secure."),
    P(rx(r"\bmove_uploaded_file\s*\([^;]*\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]"), "SAST-DESIGN-001",
      "The upload is stored under the client-supplied file name."),
    P(rx(r"\b(?:echo|print|print_r|var_dump|die|exit)\b[^;]*\$\w+->(?:getMessage|getTraceAsString|getTrace)\s*\("), "SAST-DESIGN-002",
      "Exception details are sent to the client."),
    P(rx(r"\bphpinfo\s*\(|expose_php\s*=\s*on", I), "SAST-INFO-002", "PHP configuration/version is exposed."),
    P(rx(rf"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]{_SENSITIVE_PARAM}['\"]", I), "SAST-DESIGN-003",
      "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(r"\bchmod\s*\([^;]*\b0?7[0-7][67]\b|\bmkdir\s*\([^;]*\b0?777\b|\bumask\s*\(\s*0+\s*\)"), "SAST-AUTHZ-002", "World-writable permissions."),
    P(rx(r"protected\s+\$except\s*=\s*\[\s*['\"]\*['\"]"), "SAST-AUTHZ-001", "CSRF verification disabled for every route."),
    P(rx(r"\$\w+->(?:fill|update|create|forceFill)\s*\(\s*\$request->all\s*\(\s*\)|::create\s*\(\s*\$request->all\s*\(\s*\)|\$guarded\s*=\s*\[\s*\]"),
      "SAST-INTEG-004", "All request fields are mass-assigned."),
    P(rx(r"\bcatch\s*\(\s*\\?(?:Exception|Throwable|Error)\s+\$\w+\s*\)\s*\{\s*\}"), "SAST-LOG-003", "Broad exception caught and ignored.",
      C.MEDIUM, view="masked"),
    P(rx(r"\bopenssl_encrypt\s*\([^,]+,[^,]+,\s*['\"]"), "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\bopenssl_encrypt\s*\((?:[^,]+,){4}\s*(?:['\"]|str_repeat\s*\(\s*['\"]\\?0|\"\\0)"), "SAST-CRYPTO-012", "Constant IV."),
    P(rx(r"\bopenssl_(?:public_encrypt|private_decrypt)\s*\((?:[^,()]+,){2}[^,()]+\)|OPENSSL_PKCS1_PADDING|OPENSSL_NO_PADDING"),
      "SAST-CRYPTO-011", "RSA without OAEP padding (pass OPENSSL_PKCS1_OAEP_PADDING).", C.MEDIUM),
    P(rx(r"['\"]private_key_bits['\"]\s*=>\s*(?:512|768|1024)\b"), "SAST-CRYPTO-005", "RSA key below 2048 bits."),
    P(rx(r"\b(?:mt_srand|srand)\s*\(\s*(?:\d+|time\s*\(\s*\)|microtime\s*\([^)]*\))\s*\)"), "SAST-CRYPTO-010", "PRNG seeded with a constant or the clock."),
    P(rx(r"\b(?:md5|sha1|hash)\s*\([^;]*\$\w*(?:password|passwd|pwd)", I), "SAST-CRYPTO-013", "Password hashed with a fast hash."),
    P(rx(r"password_hash\s*\([^;]*['\"]cost['\"]\s*=>\s*[1-9]\b"), "SAST-CRYPTO-013", "bcrypt cost below 10."),
    P(rx(rf"\b(?:file_get_contents|fopen|curl_init|get_headers)\s*\(\s*['\"](?:http|ftp)://{_LOCAL_HOST}"), "SAST-NET-001",
      "Request sent over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"\b(?:mysql_\w+|ereg\w*|split|eregi|create_function|each)\s*\(|\bextract\s*\(\s*\$_|\bparse_str\s*\(\s*[^,()]+\)"), "SAST-MEM-004",
      "Removed/dangerous PHP function.", C.MEDIUM, view="masked"),
    P(rx(r"\b(?:libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT|LIBXML_DTDLOAD)"), "SAST-XXE-001", "XML external entities enabled."),
    P(rx(r"\bset_time_limit\s*\(\s*0\s*\)|memory_limit['\"]\s*,\s*['\"]-1"), "SAST-DOS-001", "Execution time/memory limits removed.", C.MEDIUM),
    P(rx(r"allow_url_include['\"]?\s*[,=]\s*['\"]?(?:1|on|true)", I), "SAST-INCL-001", "allow_url_include enables remote file inclusion."),
]

# ----------------------------------------------------------------------------------------------
# Go additions
# ----------------------------------------------------------------------------------------------
GO.sinks += [
    Sink(rx(r"\bw\.Header\(\)\.(?:Set|Add)\s*\(|\b\w+\.Header\(\)\.(?:Set|Add)\s*\(|\bhttp\.SetCookie\s*\(|\bc\.(?:Header|SetCookie)\s*\("),
         "header", "HTTP response header"),
    Sink(rx(r"\blog\.(?:Print|Printf|Println|Fatal|Fatalf|Fatalln|Panic|Panicf)\s*\(|\b(?:logger|logrus|log|zap|slog|sugar)\.(?:Info|Infof|Warn|Warnf|Error|Errorf|Debug|Debugf|With\w*)\s*\("),
         "log", "logger call"),
    Sink(rx(r"\bldap\.NewSearchRequest\s*\("), "ldap", "ldap.NewSearchRequest()", arg=6),
    Sink(rx(r"\b(?:xmlquery|htmlquery|xpath)\.(?:Find|FindOne|QueryAll|Query|Compile|MustCompile)\s*\("), "xpath", "XPath query"),
    Sink(rx(r"\btemplate\.(?:New\([^)]*\)\.)?Parse\s*\(|\.New\([^)]*\)\.Parse\s*\("), "ssti",
         "template parsed from a string"),
    Sink(rx(r"\bnet\.(?:Dial|DialTimeout|DialTCP|DialUDP)\s*\("), "dest", "net.Dial()", arg=1),
    Sink(rx(r"\btime\.Sleep\s*\(|\bstrings\.Repeat\s*\("), "dos", "time.Sleep()/strings.Repeat()"),
    Sink(rx(r"\bmake\s*\((?=\s*\[\])"), "alloc", "make([]T, n)"),
    Sink(rx(r"\bsession\.Values\s*\[[^\]\n]+\]\s*=(?!=)"), "session", "session.Values assignment", kind="stmt"),
]
GO.patterns += _common_patterns("\"`") + [
    _timing(r"==|!="),
    P(rx(r"\bbytes\.Equal\s*\(\s*\w*(?:mac|hmac|sig|signature|digest|token)", I), "SAST-CRYPTO-014",
      "MAC compared with bytes.Equal; use hmac.Equal / subtle.ConstantTimeCompare.", C.MEDIUM),
    P(rx(r"\bregexp\.MatchString\(\s*[`\"](?!\^)[^`\"\n]*(?<!\$)[`\"]\s*,\s*\w+\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get|Query|Param)\b"),
      "SAST-VALID-001", "Validation regex is not anchored (^...$), so any input containing a match passes.", C.MEDIUM),
    P(rx(r"\bssh\.InsecureIgnoreHostKey\s*\(\s*\)|HostKeyCallback\s*:\s*func\([^)]*\)\s*error\s*\{\s*return\s+nil"), "SAST-CRYPTO-008",
      "SSH host key not verified."),
    P(rx(r"\bos\.(?:Chmod|WriteFile|OpenFile|Mkdir|MkdirAll)\s*\([^)\n]*\b0o?7[0-7][67]\b|\bos\.(?:Chmod|WriteFile|OpenFile)\s*\([^)\n]*\b0o?666\b|\bsyscall\.Umask\s*\(\s*0\s*\)"),
      "SAST-AUTHZ-002", "World-writable permissions."),
    P(rx(r"\bos\.(?:Create|OpenFile|WriteFile)\s*\(\s*\"/(?:var/)?tmp/"), "SAST-PATH-003", "Predictable file name in a shared temp directory."),
    P(rx(r"\bos\.(?:Create|OpenFile|WriteFile)\s*\(\s*(?:filepath|path)\.Join\s*\(\s*os\.TempDir\(\)"), "SAST-TEMP-001",
      "Fixed file name under os.TempDir(); use os.CreateTemp.", C.MEDIUM),
    P(rx(r"\bSecure\s*:\s*false\b"), "SAST-CONF-004", "Cookie Secure flag is off.", C.MEDIUM),
    P(rx(r"\bHttpOnly\s*:\s*false\b"), "SAST-CONF-007", "Cookie HttpOnly flag is off."),
    P(rx(r"\bhttp\.Cookie\s*\{(?![^}]*HttpOnly\s*:\s*true)[^}]*\}"), "SAST-CONF-007", "Cookie created without HttpOnly.", C.LOW),
    P(rx(r"\bhttp\.Error\s*\(\s*\w+\s*,\s*err\.Error\(\)"), "SAST-DESIGN-002", "Internal error text is sent to the client.", C.LOW),
    P(rx(r"(?:os\.Create|filepath\.Join|path\.Join)\s*\([^)\n]*\.Filename\b"), "SAST-DESIGN-001",
      "The upload is stored under the client-supplied file name."),
    P(rx(rf"\bFormValue\s*\(\s*\"{_SENSITIVE_PARAM}\"", I), "SAST-DESIGN-003", "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(r"\blog\.\w+\([^\n]*\b\w*(?:password|passwd|secret|token|apiKey|credential)\w*\b", I), "SAST-LOG-002",
      "A secret is written to the log.", C.MEDIUM, view="masked"),
    P(rx(r"\bif\s+err\s*!=\s*nil\s*\{\s*\}"), "SAST-LOG-003", "Error is checked but ignored.", C.MEDIUM, view="masked"),
    P(rx(r"\baes\.NewCipher\s*\(\s*\[\]byte\s*\(\s*\""), "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\b(?:iv|nonce)\s*:?=\s*(?:\[\]byte\s*\(\s*\"|make\s*\(\s*\[\]byte\s*,\s*(?:aes\.BlockSize|\d+|gcm\.NonceSize\(\))\s*\)\s*$)", M | I),
      "SAST-CRYPTO-012", "IV/nonce is constant (never filled from crypto/rand).", C.MEDIUM, unless=rx(r"\b(?:rand\.Read|io\.ReadFull\(\s*rand\.Reader)")),
    P(rx(r"\brsa\.(?:EncryptPKCS1v15|DecryptPKCS1v15)\s*\("), "SAST-CRYPTO-011", "RSA PKCS#1 v1.5 encryption; use rsa.EncryptOAEP."),
    P(rx(r"\brand\.Seed\s*\(\s*(?:\d+|time\.Now\(\)\.\w+\(\))\s*\)|\brand\.New\s*\(\s*rand\.NewSource\s*\(\s*(?:\d+|time\.Now\(\)\.\w+\(\))"),
      "SAST-CRYPTO-010", "math/rand seeded with a constant or the clock."),
    P(rx(r"\bbcrypt\.GenerateFromPassword\s*\([^,]+,\s*(?:[1-9]|bcrypt\.MinCost)\s*\)|\bpbkdf2\.Key\s*\([^,]+,[^,]+,\s*\d{1,4}\s*,"),
      "SAST-CRYPTO-013", "Weak password hashing parameters."),
    P(rx(r"\b(?:md5|sha1|sha256|sha512)\.Sum\w*\s*\(\s*\[\]byte\s*\(\s*\w*(?:password|passwd|pwd)", I), "SAST-CRYPTO-013",
      "Password hashed with a fast hash."),
    P(rx(r"\b(?:rsa\.GenerateKey|dsa\.GenerateParameters)\s*\([^,]+,\s*(?:512|768|1024)\b"), "SAST-CRYPTO-005", "Key below 2048 bits."),
    P(rx(r"MinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)|MaxVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)"), "SAST-CRYPTO-006",
      "Obsolete TLS version allowed."),
    P(rx(rf"\bhttp\.(?:Get|Post|Head|NewRequest)\s*\((?:\s*\"[A-Z]+\"\s*,)?\s*\"(?:http|ftp)://{_LOCAL_HOST}"), "SAST-NET-001",
      "Request sent over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"\bhttp\.ListenAndServe\s*\("), "SAST-NET-001", "HTTP server without TLS.", C.LOW, S.LOW),
    P(rx(r"\bhttp\.ListenAndServe(?:TLS)?\s*\("), "SAST-DOS-001", "http.ListenAndServe has no timeouts (Slowloris); use http.Server{ReadHeaderTimeout: ...}.",
      C.LOW, unless=rx(r"ReadHeaderTimeout|ReadTimeout")),
    P(rx(r"\b(?:io|ioutil)\.ReadAll\s*\(\s*(?:r|req|request|c\.Request)\.Body\s*\)"), "SAST-DOS-001", "Unbounded read of the request body.",
      C.MEDIUM, unless=rx(r"MaxBytesReader|LimitReader")),
    P(rx(r"\bunsafe\.Pointer\b|\breflect\.(?:SliceHeader|StringHeader)\b"), "SAST-MEM-004", "unsafe pointer manipulation.", C.LOW, view="masked"),
    P(rx(r"\bpassword\s*:?=\s*\w+\.(?:FormValue|PostFormValue)\s*\(", I), "SAST-MEM-012", "Password kept in an immutable string.", C.LOW, S.LOW),
    P(rx(r"\.(?:Listen|ListenAndServe)\s*\(\s*\":\d+\""), "SAST-CONF-002", "Server listens on all interfaces.", C.LOW),
    P(rx(r"\bcsrf\.Secure\s*\(\s*false\s*\)"), "SAST-CONF-004", "CSRF cookie Secure flag off."),
    P(rx(rf"\b{_SECRETISH}\s*==\s*\w+\.(?:Header\.Get|FormValue)\s*\(", I), "SAST-CRYPTO-014", "Secret compared with ==.", C.MEDIUM),
]

# ----------------------------------------------------------------------------------------------
# Ruby additions
# ----------------------------------------------------------------------------------------------
RUBY.sinks += [
    Sink(rx(r"\bresponse\.headers\s*\[[^\]\n]+\]\s*=(?!=)|\bheaders\s*\[[^\]\n]+\]\s*=(?!=)"), "header", "response header", kind="stmt"),
    Sink(rx(r"\b(?:Rails\.)?logger\.(?:info|debug|warn|error|fatal)\b|\blogger\.\w+\s*\("), "log", "logger call", kind="stmt"),
    Sink(rx(r"\bRegexp\.new\s*\(|\bRegexp\.compile\s*\("), "regex", "Regexp.new()", arg=0),
    Sink(rx(r"\bsession\s*\[[^\]\n]+\]\s*=(?!=)"), "session", "session assignment", kind="stmt"),
    Sink(rx(r"\b(?:Object\.)?const_get\s*\(|\bObject\.const_get\b"), "reflection", "const_get()", kind="stmt"),
    Sink(rx(r"\.(?:safe_)?constantize\b"), "reflection", "constantize", kind="receiver"),
    Sink(rx(r"\bERB\.new\s*\(|\bLiquid::Template\.parse\s*\(|\bHaml::Engine\.new\s*\(|\bSlim::Template\.new\s*\("), "ssti",
         "template compiled from a string", arg=0),
    Sink(rx(r"(?<![\w.])sleep\s*\("), "dos", "sleep()"),
    Sink(rx(r"\bTCPSocket\.(?:new|open)\s*\(|\bSocket\.tcp\s*\("), "dest", "TCPSocket.new()"),
    Sink(rx(r"\bNet::LDAP::Filter\.construct\s*\(|\.search\s*\(\s*(?=[^)]*filter:)"), "ldap", "LDAP filter"),
    Sink(rx(r"\.xpath\s*\(|\.at_xpath\s*\(|\bREXML::XPath\.(?:first|match|each)\s*\("), "xpath", "XPath query"),
]
RUBY.patterns += _common_patterns() + [
    _timing(r"==|!="),
    P(rx(r"\bskip_before_action\s+:verify_authenticity_token|\bprotect_from_forgery\s+with:\s*:null_session|allow_forgery_protection\s*=\s*false"),
      "SAST-AUTHZ-001", "CSRF protection is disabled."),
    P(rx(r"\bskip_before_action\s+:(?:authenticate\w*|require_login|authorize\w*)\b(?![^\n]*\bonly:)"), "SAST-AUTHZ-003",
      "Authentication is skipped for every action.", C.MEDIUM),
    P(rx(r"\.permit!|\.new\s*\(\s*params\s*\[[^\]]+\]\s*\)|\.(?:update|update_attributes|assign_attributes|create)\s*\(\s*params\s*\[[^\]]+\]\s*\)|attr_accessible\s+:\w+[^\n]*:(?:admin|role)\b"),
      "SAST-INTEG-004", "Request parameters are mass-assigned."),
    P(rx(r"\bsecure:\s*false\b|config\.force_ssl\s*=\s*false"), "SAST-CONF-004", "Cookie/HTTPS Secure flag off.", C.MEDIUM),
    P(rx(r"\bhttponly:\s*false\b"), "SAST-CONF-007", "Cookie HttpOnly flag off."),
    P(rx(r"\.original_filename\b"), "SAST-DESIGN-001", "The upload's client-supplied file name is used.", C.MEDIUM),
    P(rx(r"\brender\s+(?:plain|text|json|html):\s*(?:e|ex|exception|error)\.(?:message|backtrace|full_message)"), "SAST-DESIGN-002",
      "Exception details are sent to the client."),
    P(rx(rf"\bparams\s*\[\s*:{_SENSITIVE_PARAM}\s*\]|\bparams\s*\[\s*['\"]{_SENSITIVE_PARAM}['\"]\s*\]", I), "SAST-DESIGN-003",
      "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(r"\b(?:File|FileUtils)\.(?:chmod|chmod_R|mkdir_p|mkdir)\s*\(?\s*(?:mode:\s*)?0o?7[0-7][67]\b|\bFile\.chmod\s*\(\s*0o?666\b"),
      "SAST-AUTHZ-002", "World-writable permissions."),
    P(rx(r"\b(?:File\.(?:open|write|new)|FileUtils\.\w+|IO\.write)\s*\(\s*['\"]/(?:var/)?tmp/"), "SAST-PATH-003",
      "Predictable file name in a shared temp directory."),
    P(rx(r"\bFile\.symlink\s*\(|\bFileUtils\.ln_s\s*\("), "SAST-PATH-003", "Symlink created; check the target cannot be attacker-controlled.", C.LOW),
    P(rx(r"\brescue(?:\s+(?:Exception|StandardError))?(?:\s*=>\s*\w+)?\s*(?:\n\s*|;\s*)end\b|\brescue\s+nil\b"), "SAST-LOG-003", "Exception rescued and ignored.",
      C.MEDIUM, view="masked"),
    P(rx(r"\blogger\.\w+\b[^\n]*\b\w*(?:password|passwd|secret|token|api_key)\w*\b", I), "SAST-LOG-002", "A secret is written to the log.",
      C.MEDIUM, view="masked"),
    P(rx(r"\b(?:cipher|aes|decipher|crypt\w*)\.key\s*=\s*['\"]", I), "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\.iv\s*=\s*(?:['\"]|\"\\0|\[0\])"), "SAST-CRYPTO-012", "Constant IV."),
    P(rx(r"\.public_encrypt\s*\((?![^)\n]*OAEP)|::PKCS1_PADDING\b|::NO_PADDING\b"), "SAST-CRYPTO-011", "RSA without OAEP padding.", C.MEDIUM),
    P(rx(r"\bOpenSSL::PKey::RSA\.(?:new|generate)\s*\(\s*(?:512|768|1024)\b"), "SAST-CRYPTO-005", "RSA key below 2048 bits."),
    P(rx(r"\bBCrypt::Password\.create\s*\([^)\n]*cost:\s*[1-9]\b|\bBCrypt::Engine\.cost\s*=\s*[1-9]\b|Digest::(?:MD5|SHA1|SHA256|SHA512)\.\w+\s*\(\s*\w*(?:password|passwd|pwd)", I),
      "SAST-CRYPTO-013", "Weak password hashing."),
    P(rx(r"\bsrand\s*\(\s*(?:\d+|Time\.now\.\w+)\s*\)|\bRandom\.new\s*\(\s*(?:\d+|Time\.now\.\w+)\s*\)"), "SAST-CRYPTO-010",
      "PRNG seeded with a constant or the clock."),
    P(rx(r"verify_host_key:\s*(?::never|false)|paranoid:\s*false"), "SAST-CRYPTO-008", "SSH host key not verified."),
    P(rx(rf"\b(?:Net::HTTP\.get|URI\.open|URI\.parse|HTTParty\.\w+|RestClient\.\w+|Faraday\.new)\s*\(\s*['\"](?:http|ftp)://{_LOCAL_HOST}"),
      "SAST-NET-001", "Request sent over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"(?<![\w.:])open\s*\(\s*(?![\"'])"), "SAST-MEM-004", "Kernel#open runs a command when the name starts with '|'; use File.open.",
      C.LOW, view="masked"),
    P(rx(r"\bnoent\b|Nokogiri::XML::ParseOptions::(?:NOENT|DTDLOAD)"), "SAST-XXE-001", "XML entity substitution enabled.", C.MEDIUM),
    P(rx(r"\bpassword\s*=\s*params\s*\[", I), "SAST-MEM-012", "Password kept in an immutable String.", C.LOW, S.LOW),
]

# ----------------------------------------------------------------------------------------------
# C / C++ additions: memory safety CWEs
# ----------------------------------------------------------------------------------------------
C_CPP.patterns[:] = [P(p.pattern, "SAST-MEM-003", p.message, p.confidence, p.severity) if p.message.startswith("gets()") else p
                     for p in C_CPP.patterns]
_C_STOP = r"\b\1\s*=[^=]|^\}|\}[ \t]*\n[ \t]*\n|\boperator\b|\btemplate\s*<|\breturn\b|\bgoto\b|\bbreak\b|\bcontinue\b|\belse\b|\bexit\s*\(|\babort\s*\("
C_CPP.decl_prefix = rx(r"^\s*#|^\s*(?!(?:return|else|case|do|goto|sizeof|delete|throw)\b)(?:(?:extern|static|inline|const|unsigned|signed|struct|enum|volatile|__\w+)\s+)*[A-Za-z_][\w:<>]*(?:\s+__\w+(?:\([^)]*\))?)*[\s*&]+$")
C_CPP.sinks += [
    Sink(rx(r"\b(?:dlopen|LoadLibrary\w*)\s*\("), "lib", "dlopen()/LoadLibrary()", arg=0),
    Sink(rx(r"\b(?:malloc|alloca|valloc|_alloca)\s*\("), "alloc", "malloc() size", arg=0),
    Sink(rx(r"\brealloc\s*\("), "alloc", "realloc() size", arg=1),
    Sink(rx(r"\bcalloc\s*\("), "alloc", "calloc() size"),
    Sink(rx(r"\bnew\s+[A-Za-z_][\w:]*\s*\["), "alloc", "new T[n]", kind="index"),
    Sink(rx(r"(?<=[\w)\]])[ \t]*[/%](?![/*=])"), "div", "division", kind="stmt"),
    Sink(rx(r"(?<![\w.>])[A-Za-z_]\w*\s*\[(?=[^\]\n]*\]\s*=(?!=))"), "oobw", "array write", kind="index"),
    Sink(rx(r"(?<![\w.>])[A-Za-z_]\w*\s*\[(?![^\]\n]*\]\s*=(?!=))"), "oobr", "array read", kind="index"),
    Sink(rx(r"\b(?:memcpy|memmove|memset|strncpy|strncat|read|recv|fread)\s*\("), "oobw", "copy length", arg=2),
    Sink(rx(r"\b(?:printf|vprintf)\s*\("), "fmtc", "printf() format", arg=0),
    Sink(rx(r"\b(?:fprintf|vfprintf|dprintf|sprintf|vsprintf|syslog)\s*\("), "fmtc", "printf-family format", arg=1),
    Sink(rx(r"\b(?:snprintf|vsnprintf)\s*\("), "fmtc", "snprintf() format", arg=2),
    Sink(rx(r"\bldap_search(?:_ext)?(?:_s|_st)?\s*\("), "ldap", "ldap_search()", arg=3),
    Sink(rx(r"\bxmlXPathEval(?:Expression)?\s*\("), "xpath", "xmlXPathEval()", arg=0),
    Sink(rx(r"\bcurl_easy_setopt\s*\((?=[^,]+,\s*CURLOPT_URL)"), "ssrf", "curl CURLOPT_URL", arg=2),
    Sink(rx(r"\b(?:getaddrinfo|gethostbyname)\s*\("), "dest", "host lookup", arg=0),
]
C_CPP.patterns += [
    P(rx(r"\b(?:strtok|alloca|_alloca|getwd|getpass|vfork|wcstok|_mbscpy|StrTok)\s*\("), "SAST-MEM-004", "Dangerous function.", C.MEDIUM),
    P(rx(r"\b(?:atoi|atol|atoll|atof)\s*\("), "SAST-MEM-004", "ato*() cannot report errors; use strtol().", C.LOW, S.LOW),
    P(rx(r"\bstd::auto_ptr\b"), "SAST-MEM-004", "std::auto_ptr is removed in C++17; use std::unique_ptr.", C.MEDIUM, view="masked"),
    P(rx(r"\b(?:malloc|alloca|realloc)\s*\([^;]*\b(?!sizeof\b)[A-Za-z_]\w*\s*\*\s*sizeof\b|\b(?:malloc|alloca|realloc)\s*\([^;]*\bsizeof\s*\(?[^)]*\)?\s*\*\s*\(?\s*(?!\d)[A-Za-z_]\w*"),
      "SAST-MEM-005", "Allocation size n * sizeof(T) can overflow; use calloc() or check n.", C.MEDIUM),
    P(rx(r"\[\s*strlen\s*\([^)]*\)\s*-\s*1\s*\]|\bsize_t\s+\w+\s*=\s*[^;]*\bstrlen\s*\([^)]*\)\s*-\s*\d"), "SAST-MEM-006",
      "strlen(s) - 1 underflows for an empty string.", C.MEDIUM),
    P(rx(r"[/%]\s*atoi\s*\("), "SAST-MEM-007", "Division by a parsed number that may be zero."),
    P(rx(rf"\bfree\s*\(\s*([A-Za-z_][\w.\->]*)\s*\)\s*;(?:(?!{_C_STOP})[\s\S]){{0,800}}?(?P<at>\bfree\s*\(\s*\1\s*\))", M),
      "SAST-MEM-008", "Pointer freed twice.", C.MEDIUM),
    P(rx(rf"\bdelete\s+(?:\[\]\s*)?([A-Za-z_]\w*)\s*;(?:(?!{_C_STOP})[\s\S]){{0,800}}?(?P<at>\bdelete\s+(?:\[\]\s*)?\1\s*;)", M),
      "SAST-MEM-008", "Object deleted twice.", C.MEDIUM),
    P(rx(r"\b(?:free\s*\(\s*([A-Za-z_]\w*)\s*\)|delete\s+(?:\[\]\s*)?([A-Za-z_]\w*))\s*;(?:(?!\b(?:\1|\2)\s*=[^=]|^\}|\}[ \t]*\r?\n[ \t]*\r?\n|\breturn\b|\bgoto\b|\bbreak\b|\bcontinue\b|\belse\b|\bexit\s*\(|\babort\s*\()[\s\S]){0,800}?(?P<at>\b(?:\1|\2)\s*(?:->|\[)|\b(?:str\w+|mem\w+|printf|puts|fputs|fprintf|sprintf|snprintf|fwrite)\s*\([^;]*\b(?:\1|\2)\b)", M),
      "SAST-MEM-009", "Pointer used after free/delete.", C.MEDIUM),
    P(rx(r"\b(\w+)\s*\[\s*sizeof\s*\(?\s*\1\s*\)?\s*\]\s*=(?!=)"), "SAST-MEM-011", "Write one past the end of the buffer (index == size)."),
    P(rx(r"\b(\w+)\s*\[\s*sizeof\s*\(?\s*\1\s*\)?\s*\](?!\s*=(?!=))"), "SAST-MEM-010", "Read one past the end of the buffer (index == size)."),
    P(rx(r"\bfor\s*\([^;]*;\s*\w+\s*<=\s*(?:sizeof\s*\(|strlen\s*\()"), "SAST-MEM-010", "Loop bound <= size runs one element past the end.",
      C.MEDIUM),
    P(rx(r"\bstrncat\s*\(\s*(\w+)\s*,[^;]*\bsizeof\s*\(?\s*\1\s*\)?\s*\)|\b(?:memcpy|memmove)\s*\(\s*\w+\s*,\s*(\w+)\s*,\s*strlen\s*\(\s*\2\s*\)"),
      "SAST-MEM-011", "Length is taken from the source, not the destination buffer."),
    P(rx(r"\bfree\s*\(\s*\w*(?:pass|pwd|secret|key|token)\w*\s*\)", I), "SAST-MEM-012", "Secret freed without being wiped.", C.MEDIUM,
      unless=rx(r"explicit_bzero|memset_s|SecureZeroMemory|OPENSSL_cleanse|sodium_memzero|explicit_memset")),
    P(rx(r"\b(?:access|stat|lstat)\s*\(\s*([A-Za-z_][\w\[\]\->.]*)\s*,[\s\S]{0,400}?(?P<at>\b(?:fopen|open|creat|unlink|chmod|chown|rename|execv?\w*)\s*\(\s*\1(?![\w\[]))"),
      "SAST-RACE-001", "File checked then opened by name (TOCTOU).", C.MEDIUM),
    P(rx(r"\b(?:fopen|open|creat)\s*\(\s*\"/(?:var/)?tmp/"), "SAST-PATH-003", "Predictable file name in a shared temp directory."),
    P(rx(r"\b(?:chmod|fchmod|mkdir)\s*\([^;]*\b0[0-7]{2}[2367]\b|\bumask\s*\(\s*0+\s*\)"), "SAST-AUTHZ-002", "World-writable permissions."),
    P(rx(r"\bRSA_generate_key\s*\(\s*(?:512|768|1024)\b|\bRSA_generate_key_ex\s*\([^,]+,\s*(?:512|768|1024)\b|EVP_PKEY_CTX_set_rsa_keygen_bits\s*\([^,]+,\s*(?:512|768|1024)\s*\)"),
      "SAST-CRYPTO-005", "RSA key below 2048 bits."),
    P(rx(r"\bsrand\s*\(\s*(?:\d+|time\s*\(\s*(?:NULL|0|nullptr)?\s*\)|\(\s*unsigned(?:\s+int)?\s*\)\s*time\s*\([^)]*\))\s*\)"), "SAST-CRYPTO-010",
      "srand() seeded with a constant or the clock."),
    P(rx(r"\bRSA_(?:PKCS1|NO)_PADDING\b"), "SAST-CRYPTO-011", "RSA without OAEP padding."),
    P(rx(r"\bEVP_\w*(?:Encrypt|Decrypt|Cipher)Init(?:_ex2?)?\s*\([^;]*,\s*(?:\([^)]*\)\s*)?\"[^\"]*\"\s*\)"), "SAST-CRYPTO-012", "Literal IV."),
    P(rx(r"\bAES_set_(?:en|de)crypt_key\s*\(\s*(?:\([^)]*\)\s*)?\""), "SAST-CRYPTO-007", "Literal encryption key."),
    P(rx(r"\bPKCS5_PBKDF2_HMAC(?:_SHA1)?\s*\((?:[^,]+,){4}\s*\d{1,4}\s*,"), "SAST-CRYPTO-013", "PBKDF2 with fewer than 10,000 iterations."),
    P(rx(r"\bcurl_easy_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,\s*\"(?:http|ftp)://"), "SAST-NET-001", "Request over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"CURLOPT_SSL_VERIFYPEER\s*,\s*0"), "SAST-CRYPTO-004", "curl certificate verification disabled."),
    P(rx(r"CURLOPT_SSL_VERIFYHOST\s*,\s*0"), "SAST-CRYPTO-015", "curl hostname verification disabled."),
    P(rx(r"\bINADDR_ANY\b"), "SAST-CONF-002", "Socket bound to all interfaces.", C.LOW, view="masked"),
    P(rx(r"\bsetuid\s*\(\s*0\s*\)|\bseteuid\s*\(\s*0\s*\)"), "SAST-PRIV-001", "Process switches to root."),
]

# ----------------------------------------------------------------------------------------------
# Rust
# ----------------------------------------------------------------------------------------------
RUST = LangSpec(
    name="rust",
    extensions=(".rs",),
    lex=LexConfig(("//",), True, "\"", None),   # ' starts lifetimes, so only " delimits strings
    sources=[
        (rx(r"\b(?:req|request)\.(?:query_string|match_info|headers|uri|path|cookie|cookies|connection_info)\s*\("), "HTTP request data (req.*)"),
        (rx(r"\b(?:req|request)\.(?:uri|headers)\b"), "HTTP request data (req.*)"),
    ],
    local_sources=[
        (rx(r"\b(?:std::)?env::args(?:_os)?\s*\(|\bstdin\s*\(\s*\)|\bread_line\s*\("), "command-line / stdin input"),
    ],
    param_sources=[
        (rx(r"\b(?P<name>\w+)\s*:\s*(?:web::|axum::extract::|extract::)?(?:Query|Path|Form|Json|Bytes)\s*<"), "request parameter '{name}'"),
        (rx(r"\b(?:web::|axum::extract::|extract::)?(?:Query|Path|Form|Json)\s*\(\s*(?:mut\s+)?(?P<name>\w+)\s*\)\s*:"), "request parameter '{name}'"),
    ],
    sanitizers=[
        san(r"\.parse::<\s*(?:[iu](?:8|16|32|64|128|size)|f32|f64|bool|Uuid)\s*>|\bUuid::parse_str\s*\("),
        san(r"\b(?:html_escape::encode\w*|encode_text|encode_safe|ammonia::clean|askama::\w*escape\w*|v_htmlescape::escape)\s*\(", "xss"),
        san(r"\.file_name\s*\(\s*\)", "path"),
        san(r"\b(?:shell_escape::escape|shlex::(?:quote|try_quote))\s*\(", "cmd"),
    ],
    sinks=[
        Sink(rx(r"\bCommand::new\s*\("), "cmd", "Command::new()"),
        Sink(rx(r"\.args?\s*\("), "cmd", "Command argument"),
        Sink(rx(r"\bsqlx::query(?:_as|_scalar)?(?:::<[^>]*>)?\s*\(|\bsql_query\s*\(|\.(?:execute|query|query_row|query_one|query_opt|prepare|query_map|batch_execute|simple_query)\s*\("),
             "sql", "SQL query", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"\b(?:std::|tokio::|async_std::)?fs::(?:read|read_to_string|read_dir|write|remove_file|remove_dir|remove_dir_all|create_dir|create_dir_all|copy|rename|metadata|File::open|File::create)\s*\(|\bFile::(?:open|create)\s*\(|\bNamedFile::open\w*\s*\("),
             "path", "file system access"),
        Sink(rx(r"\breqwest::(?:blocking::)?get\s*\(|\b(?:client|http_client|http)\.(?:get|post|put|delete|patch|head|request)\s*\(|\b(?:ureq|surf|isahc|attohttpc)::(?:get|post|put|delete)\s*\("),
             "ssrf", "outbound HTTP request"),
        Sink(rx(r"\bRedirect::(?:to|temporary|permanent|see_other)\s*\("), "redirect", "Redirect"),
        Sink(rx(r"\.(?:append_header|insert_header)\s*\("), "redirect", "Location header", require=rx(r"LOCATION|[Ll]ocation")),
        Sink(rx(r"\.(?:append_header|insert_header)\s*\("), "header", "response header", require=rx(r"^(?![\s\S]*(?:LOCATION|[Ll]ocation))")),
        Sink(rx(r"\.(?:search|streaming_search)\s*\("), "ldap", "LDAP search", arg=2),
        Sink(rx(r"\bevaluate_xpath\s*\(|\.(?:findnodes|findvalue|findvalues)\s*\(|\bFactory::new\(\)\.build\s*\("), "xpath", "XPath query"),
        Sink(rx(r"\bHttpResponse::\w+\(\)(?:\.content_type\([^)]*\))?\.body\s*\(|(?<![\w:])Html\s*\("), "xss", "raw HTML response"),
        Sink(rx(r"\b(?:log::)?(?:info|warn|error|debug|trace)!\s*\("), "log", "log macro"),
        Sink(rx(r"\b(?:Vec|String)::with_capacity\s*\("), "alloc", "with_capacity()"),
        Sink(rx(r"\bvec!\s*\["), "alloc", "vec![x; n]", kind="index"),
        Sink(rx(r"\b(?:std::)?thread::sleep\s*\(|\btokio::time::sleep\s*\(|\.repeat\s*\("), "dos", "sleep()/repeat()"),
        Sink(rx(r"\b(?:TcpStream|UdpSocket)::(?:connect|bind)\s*\("), "dest", "socket destination"),
        Sink(rx(r"\b(?:libloading::)?Library::new\s*\("), "lib", "Library::new()"),
    ],
    patterns=_common_patterns("\"") + [
        _timing(r"==|!="),
        P(rx(r"\bunsafe\s*\{"), "SAST-MEM-004", "unsafe block: memory safety is not checked by the compiler.", C.LOW, view="masked"),
        P(rx(r"\bmem::(?:transmute|uninitialized|zeroed)\b|\bptr::(?:read|write)(?:_unaligned)?\s*\(|\b(?:from_raw_parts(?:_mut)?|get_unchecked(?:_mut)?|from_utf8_unchecked|set_len)\s*\("),
          "SAST-MEM-004", "Unchecked memory operation.", C.MEDIUM, view="masked"),
        P(rx(r"danger_accept_invalid_certs\s*\(\s*true\s*\)|SslVerifyMode::NONE|\.dangerous\(\)\.set_certificate_verifier"), "SAST-CRYPTO-004",
          "TLS certificate verification disabled."),
        P(rx(r"danger_accept_invalid_hostnames\s*\(\s*true\s*\)|verify_hostname\s*\(\s*false\s*\)|use_server_name_indication\s*\(\s*false"),
          "SAST-CRYPTO-015", "TLS hostname verification disabled."),
        P(rx(r"\bmd5::compute\s*\(|\b(?:Md5|Md4|Sha1)::(?:new|digest)\b|\bMessageDigest::(?:md5|sha1)\s*\(|\bsha1::Sha1\b"), "SAST-CRYPTO-001",
          "MD5/SHA-1 hash."),
        P(rx(r"\b(?:Des|TdesEde3|Rc4|Blowfish)\b(?:::new)?|\becb::(?:Encryptor|Decryptor)\b|\bCipher::(?:des_\w+|rc4|bf_\w+|aes_\d+_ecb)\s*\("),
          "SAST-CRYPTO-002", "Weak cipher or ECB mode.", C.MEDIUM, view="masked"),
        P(rx(TOKEN_CTX + r"[^;\n]*=\s*[^;\n]*\b(?:fastrand::\w+|SmallRng|XorShiftRng|oorandom)", I), "SAST-CRYPTO-003",
          "Non-cryptographic RNG for a security value."),
        P(rx(r"\b(?:StdRng|SmallRng|ChaCha\w*Rng|Pcg\w*)::seed_from_u64\s*\(\s*\d+|\bfrom_seed\s*\(\s*\[\s*\d"), "SAST-CRYPTO-010",
          "RNG seeded with a constant."),
        P(rx(r"\bRsa::generate\s*\(\s*(?:512|768|1024)\s*\)|\bRsaPrivateKey::new\s*\([^,]+,\s*(?:512|768|1024)\s*\)"), "SAST-CRYPTO-005",
          "RSA key below 2048 bits."),
        P(rx(r"\b(?:Key|GenericArray)(?:::<[^>]*>)?::(?:from_slice|clone_from_slice)\s*\(\s*b\"|\bAes\d+(?:Gcm)?::new(?:_from_slice)?\s*\(\s*&?\s*b\""),
          "SAST-CRYPTO-007", "Literal encryption key."),
        P(rx(r"\bNonce(?:::<[^>]*>)?::from_slice\s*\(\s*b\"|\b(?:nonce|iv)\s*(?::\s*[^=;\n]+)?=\s*(?:\[\s*0(?:u8)?\s*;|b\")", I), "SAST-CRYPTO-012",
          "Constant nonce/IV."),
        P(rx(r"\bpbkdf2(?:_hmac)?(?:::<[^>]*>)?\s*\((?:[^,]+,){2}\s*\d{1,4}\s*,|\bbcrypt::hash\s*\([^,]+,\s*[1-9]\s*\)"), "SAST-CRYPTO-013",
          "Weak password hashing parameters."),
        P(rx(r"\bPermissions::from_mode\s*\(\s*0o[0-7]{2}[2367]\b|\.mode\s*\(\s*0o[0-7]{2}[2367]\s*\)|\bset_mode\s*\(\s*0o[0-7]{2}[2367]\b"),
          "SAST-AUTHZ-002", "World-writable permissions."),
        P(rx(r"\.bind\s*\(\s*\(?\s*\"0\.0\.0\.0"), "SAST-CONF-002", "Server listens on all interfaces.", C.MEDIUM),
        P(rx(r"\.secure\s*\(\s*false\s*\)"), "SAST-CONF-004", "Cookie Secure flag off."),
        P(rx(r"\.http_only\s*\(\s*false\s*\)"), "SAST-CONF-007", "Cookie HttpOnly flag off."),
        P(rx(r"Command::new\s*\(\s*\"(?:/bin/)?(?:ba|z)?sh\"\s*\)\s*\.args?\s*\(\s*(?:\"-c\"|\[\s*\"-c\")|Command::new\s*\(\s*\"cmd(?:\.exe)?\"\s*\)\s*\.args?\s*\(\s*(?:\"/C\"|\[\s*\"/C\")", I),
          "SAST-CMDI-002", "Command run through a shell.", C.MEDIUM),
        P(rx(r"\binsecure_disable_signature_validation\s*\(|\bdangerous_insecure_decode\w*\s*\(|\bvalidate_exp\s*=\s*false"), "SAST-AUTH-001",
          "JWT signature or expiry not validated."),
        P(rx(rf"\b(?:reqwest::(?:blocking::)?get|client\.(?:get|post)|ureq::get)\s*\(\s*\"(?:http|ftp)://{_LOCAL_HOST}"), "SAST-NET-001",
          "Request over an unencrypted protocol.", C.MEDIUM),
        P(rx(r"\bErr\s*\(\s*_\w*\s*\)\s*=>\s*(?:\{\s*\}|\(\s*\))"), "SAST-LOG-003", "Error ignored.", C.MEDIUM, view="masked"),
        P(rx(r"InternalServerError\(\)\s*\.body\s*\([^;]*\b(?:e|err|error)\b"), "SAST-DESIGN-002", "Error details are sent to the client.", C.MEDIUM),
        P(rx(r"\b(?:info|warn|error|debug|trace|println|eprintln)!\s*\([^;]*\b\w*(?:password|passwd|secret|token|api_key)\w*\b", I), "SAST-LOG-002",
          "A secret is written to the log.", C.MEDIUM, view="masked"),
        P(rx(r"\bFile::create\s*\(\s*\"/(?:var/)?tmp/|\bOpenOptions::new\(\)[^;]*\.open\s*\(\s*\"/(?:var/)?tmp/"), "SAST-PATH-003",
          "Predictable file name in a shared temp directory."),
        P(rx(r"\bserde_yaml::from_\w+\s*\(|\bbincode::deserialize\s*\("), "SAST-DESER-002", "Untrusted binary/YAML deserialisation; validate size limits and types.",
          C.LOW, S.LOW),
    ],
    assignments=[rx(r"^[ \t]*(?:let\s+(?:mut\s+)?)?(?P<lhs>[A-Za-z_]\w*)(?:\s*:\s*[^=;\n]+?)?\s*(?P<op>=|\+=)(?![=>])\s*(?P<rhs>)", M)],
    dynamic=rx(r"format!|\+\s*&|\.push_str\s*\(|concat!"),
    scope_reset=rx(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+\w+", M),
)

# ----------------------------------------------------------------------------------------------
# ASP.NET Web Forms (.aspx/.ascx/...) with C# or VB inline code, and VB.NET / classic ASP
# ----------------------------------------------------------------------------------------------
_VB_SOURCES = [
    (rx(r"\bRequest\.(?:QueryString|Form|Cookies|ServerVariables|Params|Headers|Item|RawUrl|Url|Path|Files)\b|\bRequest\s*[(\[]", I),
     "HTTP request data (Request.*)"),
]
_ASPX_PATTERNS = [
    P(rx(r"<%@\s*Page\b[^%]*\bValidateRequest\s*=\s*\"false\"", I), "SAST-VALID-001", "Request validation is disabled for this page."),
    P(rx(r"<%@\s*Page\b[^%]*\bEnableEventValidation\s*=\s*\"false\"", I), "SAST-VALID-001", "Event validation is disabled.", C.MEDIUM),
    P(rx(r"<%@\s*Page\b[^%]*\bEnableViewStateMac\s*=\s*\"false\"", I), "SAST-DESIGN-003",
      "ViewState is not MAC-protected, so clients can tamper with it."),
    P(rx(r"<%@\s*Page\b[^%]*\bViewStateEncryptionMode\s*=\s*\"Never\"", I), "SAST-STORE-001", "ViewState is never encrypted.", C.MEDIUM),
    P(rx(r"<%@\s*Page\b[^%]*\bTrace\s*=\s*\"true\"", I), "SAST-INFO-002", "Page tracing exposes request and server details."),
    P(rx(r"<%@\s*Page\b[^%]*\bDebug\s*=\s*\"true\"", I), "SAST-CONF-001", "Page compiled in debug mode."),
    P(rx(r"<%=\s*Request\b", I), "SAST-XSS-001", "Request data written with <%= (not encoded); use <%: or Server.HtmlEncode."),
    P(rx(r"<%#\s*Eval\s*\(", I), "SAST-XSS-001", "Data-binding <%# Eval() %> output is not HTML-encoded; use <%#: Eval() %>.", C.LOW, S.MEDIUM),
    P(rx(r"<asp:\w+[^>]*\bValidateRequestMode\s*=\s*\"Disabled\"", I), "SAST-VALID-001", "Request validation disabled for a control."),
]
_VB_ASSIGN = rx(r"^[ \t]*(?:(?:Dim|Set|Private|Public|Protected|Friend|Const|Static|Shared|ReadOnly)\s+)*(?P<lhs>[A-Za-z_]\w*)(?:\s+As\s+(?:New\s+)?[\w.]+(?:\([^)]*\))?)?\s*(?P<op>=|&=|\+=)(?!=)\s*(?P<rhs>)", M | I)
_VB_SCOPE = rx(r"^[ \t]*(?:(?:Public|Private|Protected|Friend|Shared|Overrides|Overridable|Async|Static)\s+)*(?:Sub|Function)\s+\w+", M | I)
_VB_SINKS = [
    Sink(rx(r"\b\w+\.Execute\b", I), "sql", "Connection.Execute", kind="stmt", fallback="SAST-SQLI-002"),
    Sink(rx(r"\b\w*(?:rs|Recordset)\.Open\b", I), "sql", "Recordset.Open", kind="stmt", fallback="SAST-SQLI-002"),
    Sink(rx(r"\bNew\s+(?:SqlCommand|OleDbCommand|OdbcCommand|MySqlCommand|SqlDataAdapter|OleDbDataAdapter)\s*\(", I), "sql", "SQL command",
         fallback="SAST-SQLI-002", arg=0),
    Sink(rx(r"\.CommandText\s*=(?!=)", I), "sql", "CommandText", kind="stmt", fallback="SAST-SQLI-002"),
    Sink(rx(r"\b(?:Shell|Interaction\.Shell|Process\.Start)\s*\(", I), "cmd", "Shell()/Process.Start()", fallback="SAST-CMDI-002"),
    Sink(rx(r"\b\w*[sS]hell\w*\.(?:Run|Exec)\b", I), "cmd", "WScript.Shell.Run", kind="stmt", fallback="SAST-CMDI-002"),
    Sink(rx(r"(?<![\w.])(?:Eval|Execute|ExecuteGlobal)\b", I), "code", "Eval/Execute", kind="stmt"),
    Sink(rx(r"\bResponse\.Write\b", I), "xss", "Response.Write", kind="stmt"),
    Sink(rx(r"<%="), "xss", "<%= output", kind="stmt"),
    Sink(rx(r"\.(?:OpenTextFile|CreateTextFile|DeleteFile|DeleteFolder|GetFile|CopyFile|MoveFile|LoadFromFile|SaveToFile)\b|\bServer\.MapPath\b|\bResponse\.(?:WriteFile|TransmitFile)\b|\bFile\.(?:ReadAllText|ReadAllBytes|WriteAllText|Open|OpenRead|Delete|Copy|Move)\b", I),
         "path", "file system access", kind="stmt"),
    Sink(rx(r"\bResponse\.Redirect\b", I), "redirect", "Response.Redirect", kind="stmt"),
    Sink(rx(r"\bResponse\.(?:AddHeader|AppendHeader)\b|\bResponse\.Cookies\s*\([^)]*\)\s*(?:\.Value)?\s*=(?!=)", I), "header", "response header",
         kind="stmt"),
    Sink(rx(r"\b\w*(?:xml|http)\w*\.Open\b", I), "ssrf", "XMLHTTP.Open", kind="stmt"),
    Sink(rx(r"\.(?:DownloadString|DownloadData|DownloadFile|OpenRead)\s*\(|\bWebRequest\.Create\s*\(", I), "ssrf", "outbound HTTP request"),
    Sink(rx(r"\.(?:SelectNodes|SelectSingleNode)\b", I), "xpath", "XPath query", kind="stmt"),
    Sink(rx(r"\.Filter\s*=(?!=)", I), "ldap", "DirectorySearcher.Filter", kind="stmt"),
    Sink(rx(r"\bSession\s*\([^)\n]*\)\s*=(?!=)", I), "session", "Session(...) assignment", kind="stmt"),
    Sink(rx(r"\b(?:_?log(?:ger)?)\.(?:Info|Debug|Warn|Error|Fatal|Trace|Log\w*)\b", I), "log", "logger call", kind="stmt"),
    Sink(rx(r"\bNew\s+Regex\s*\(", I), "regex", "Regex constructor", arg=0),
    Sink(rx(r"\.Pattern\s*=(?!=)", I), "regex", "RegExp.Pattern", kind="stmt"),
    Sink(rx(r"\bNew\s+TcpClient\s*\(", I), "dest", "TcpClient"),
    Sink(rx(r"\b(?:Thread\.Sleep|Task\.Delay)\s*\(", I), "dos", "Thread.Sleep()"),
    Sink(rx(r"\bNew\s+(?:Byte|Char|Integer|String|Object)\s*\(", I), "alloc", "array allocation"),
    Sink(rx(r"\bType\.GetType\s*\(|\bActivator\.CreateInstance\s*\(|\bCreateObject\s*\(", I), "reflection", "CreateObject()/Type.GetType()"),
]
_VB_PATTERNS = [
    P(rx(TOKEN_CTX + r"(?:\s+As\s+\w+)?\s*=[^\n]*\bRnd\b", I), "SAST-CRYPTO-003", "Rnd() is predictable; use RandomNumberGenerator."),
    P(rx(r"\bNew\s+Random\s*\(", I), "SAST-CRYPTO-003", "System.Random is predictable.", C.LOW, S.LOW),
    P(rx(r"\b(?:Const|Dim)\s+\w*(?:password|passwd|pwd|secret|apikey|api_key|token)\w*\s+As\s+String\s*=\s*\"[^\"\s]{4,}\"", I),
      "SAST-SECRET-001", "Hard-coded credential."),
    P(rx(r"\bRandomize\s+\d+|\bNew\s+Random\s*\(\s*\d+\s*\)", I), "SAST-CRYPTO-010", "PRNG seeded with a constant."),
    P(rx(r"\b(?:MD5|SHA1)\.Create\b|\bMD5CryptoServiceProvider\b|\bSHA1(?:Managed|CryptoServiceProvider)\b", I), "SAST-CRYPTO-001", "MD5/SHA-1 hash."),
    P(rx(r"\b(?:DES|TripleDES|RC2)\.Create\b|\b(?:DES|TripleDES|RC2)CryptoServiceProvider\b|\bCipherMode\.ECB\b", I), "SAST-CRYPTO-002",
      "Weak cipher or ECB mode."),
    P(rx(r"\bNew\s+RSACryptoServiceProvider\s*\(\s*(?:512|768|1024)\s*\)|\.KeySize\s*=\s*(?:512|768|1024)\b", I), "SAST-CRYPTO-005", "Key below 2048 bits."),
    P(rx(r"\bNew\s+Rfc2898DeriveBytes\s*\([^\n]*,\s*\d{1,4}\s*[,)]", I), "SAST-CRYPTO-013", "PBKDF2 with fewer than 10,000 iterations."),
    P(rx(r"(?:password|pwd)\w*[^\n]*\b(?:SHA256|SHA1|MD5)\.Create\b", I), "SAST-CRYPTO-013", "Password hashed with a fast hash."),
    P(rx(r"ServerCertificateValidationCallback\s*=[^\n]*(?:\bTrue\b|AddressOf)", I), "SAST-CRYPTO-004", "Certificate validation overridden.", C.MEDIUM),
    P(rx(r"\bNew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\b", I), "SAST-DESER-002",
      "This formatter can execute code during deserialisation."),
    P(rx(r"XmlResolver\s*=\s*New\s+XmlUrlResolver|DtdProcessing\s*=\s*DtdProcessing\.Parse|ProhibitDtd\s*=\s*False", I), "SAST-XXE-001",
      "XML parser resolves external entities."),
    P(rx(r"\bOn\s+Error\s+Resume\s+Next\b", I), "SAST-LOG-003", "On Error Resume Next hides every error.", C.MEDIUM),
    P(rx(r"\bCatch\b[^\n]*\n\s*End\s+Try\b", I), "SAST-LOG-003", "Empty Catch block.", C.MEDIUM, view="masked"),
    P(rx(r"Response\.Write\s*\(?[^\n]*\b(?:ex|e|err|exc)\.(?:Message|Description|StackTrace|ToString)\b", I), "SAST-DESIGN-002",
      "Error details are written to the response."),
    P(rx(r"\.SaveAs\s*\(?[^\n]*\.FileName\b", I), "SAST-DESIGN-001", "The upload is stored under the client-supplied file name."),
    P(rx(rf"Request(?:\.(?:Form|QueryString|Cookies))?\s*[(\[]\s*\"{_SENSITIVE_PARAM}\"", I), "SAST-DESIGN-003",
      "A security-relevant value is read from the request.", C.MEDIUM),
    P(rx(r"<ValidateInput\(\s*False\s*\)>|<AllowHtml\(\)?>", I), "SAST-VALID-001", "Request validation is disabled."),
    P(rx(r"\.Secure\s*=\s*False\b", I), "SAST-CONF-004", "Cookie Secure flag off."),
    P(rx(r"\.HttpOnly\s*=\s*False\b", I), "SAST-CONF-007", "Cookie HttpOnly flag off."),
    P(rx(r"(?:\.Open\s*\(?\s*\"(?:GET|POST)\"\s*,\s*|DownloadString\s*\(\s*|WebRequest\.Create\s*\(\s*)\"(?:http|ftp)://(?!localhost|127\.)", I),
      "SAST-NET-001", "Request over an unencrypted protocol.", C.MEDIUM),
    P(rx(r"<AllowAnonymous\(\)?>", I), "SAST-AUTHZ-003", "Endpoint allows anonymous access.", C.LOW, S.LOW),
    P(rx(r"\bServer\.CreateObject\s*\(\s*\"WScript\.Shell\"|\bDeclare\s+(?:Function|Sub)\b", I), "SAST-MEM-004",
      "Dangerous COM object / native declaration.", C.MEDIUM),
    P(rx(r"Response\.Cookies\s*\(\s*\"\w*(?:password|pwd)", I), "SAST-STORE-001", "Password stored in a cookie."),
    P(rx(r"\bDim\s+\w*(?:password|passwd|pwd)\w*\s+As\s+String\b", I), "SAST-MEM-012", "Password held in an immutable String.", C.LOW, S.LOW),
    P(rx(r"(?:\bIf\b|\bAndAlso\b|\bOrElse\b)[^\n]*\b\w*(?:token|secret|signature|hmac)\w*\s*(?:=|<>)\s*(?!\"|Nothing\b)\w", I), "SAST-CRYPTO-014",
      "Secret compared with =; use a constant-time comparison.", C.LOW, view="masked"),
] + _common_patterns("\"")

ASPX = LangSpec(
    name="aspx",
    extensions=(".aspx", ".ascx", ".master", ".asmx", ".ashx", ".asax", ".svc"),
    lex=LexConfig(("//",), True, "\"", None),
    sources=CSHARP.sources + _VB_SOURCES,
    local_sources=[],
    param_sources=CSHARP.param_sources,
    sanitizers=CSHARP.sanitizers + [
        san(r"\b(?:Server\.HtmlEncode|Server\.UrlEncode|HttpUtility\.HtmlEncode|AntiXssEncoder\.HtmlEncode|Encoder\.HtmlEncode)\s*\(", "xss", flags=I),
        san(r"\b(?:CInt|CLng|CDbl|CBool|Int32\.Parse|Integer\.Parse)\s*\(", flags=I),
    ],
    sinks=CSHARP.sinks + _VB_SINKS,
    patterns=CSHARP.patterns + _ASPX_PATTERNS + [p for p in _VB_PATTERNS if p.rule_id not in ("SAST-WEB-002", "SAST-DOS-002")],
    assignments=[_JAVA_ASSIGN, _VB_ASSIGN],
    dynamic=rx(r"\+|&|\$\"|[Ss]tring\.Format|\.Concat\("),
    scope_reset=rx(_JAVA_SCOPE.pattern + "|" + _VB_SCOPE.pattern.replace("^", "^", 1), M | I),
)

VBNET = LangSpec(
    name="vb",
    extensions=(".vb", ".asp", ".vbs", ".vbhtml"),
    lex=LexConfig(("'",), False, "\"", None, backslash_escapes=False),
    sources=_VB_SOURCES + [(rx(r"\bHttpContext\.Current\.Request\b", I), "HTTP request data (HttpContext.Request)")],
    local_sources=[(rx(r"\bConsole\.ReadLine\s*\(|\bWScript\.Arguments\b|\bCommand\s*\(\s*\)", I), "command-line / stdin input")],
    param_sources=[(rx(r"<(?:FromQuery|FromBody|FromRoute|FromForm|FromHeader)[^>]*>\s*(?:ByVal\s+)?(?P<name>\w+)\s+As\b", I), "request parameter '{name}'")],
    sanitizers=[
        san(r"\b(?:CInt|CLng|CDbl|CBool|CDate|Int32\.Parse|Integer\.Parse|Integer\.TryParse|Guid\.Parse)\s*\(", flags=I),
        san(r"\b(?:Server\.HtmlEncode|HttpUtility\.HtmlEncode|WebUtility\.HtmlEncode|AntiXssEncoder\.HtmlEncode)\s*\(", "xss", flags=I),
        san(r"\bPath\.GetFileName\s*\(", "path", flags=I),
        san(r"\bReplace\s*\([^)]*\"'\"\s*,\s*\"''\"", "sql", flags=I),
    ],
    sinks=_VB_SINKS + [
        Sink(rx(r"\.(?:ExecuteSqlRaw|FromSqlRaw|ExecuteQuery|SqlQuery)\s*\(", I), "sql", "raw SQL", fallback="SAST-SQLI-002", arg=0),
        Sink(rx(r"\bHtml\.Raw\s*\(|\bNew\s+HtmlString\s*\(", I), "xss", "raw HTML output"),
    ],
    patterns=_VB_PATTERNS,
    assignments=[_VB_ASSIGN],
    dynamic=rx(r"&|\+"),
    scope_reset=_VB_SCOPE,
)


ALL = [JAVASCRIPT, JAVA, CSHARP, PHP, GO, RUBY, C_CPP, RUST, ASPX, VBNET]
BY_EXTENSION = {ext: spec for spec in ALL for ext in spec.extensions}


# ----------------------------------------------------------------------------------------------
# JWT and OAuth (plan G6.9): signing keys, algorithms, claims, lifetimes, state/PKCE, redirect URIs
# ----------------------------------------------------------------------------------------------
_SENSITIVE_CLAIM = r"(?:password|passwd|pwd|password_?hash|passwordHash|hash|salt|ssn|social_?security|credit_?card|card_?number|cardNumber|cvv|pin|secret|api_?key|apiKey)"
_LONG_DAYS = r"(?:[3-9]\d|\d{3,})\s*(?:d|days?)|\d+\s*(?:y|yrs?|years?)|(?:[5-9]|\d{2,})\s*(?:w|weeks?)|(?:[7-9]\d{2}|\d{4,})\s*(?:h|hrs?|hours?)"
_WILDCARD_REDIRECT = r"redirect[_-]?ur[il]s?['\"]?\s*[:=]\s*\[?[^\]\n;]*['\"`][a-z][\w+.-]*://[^'\"`\n]*\*"
_OAUTH_COMMON = [
    P(rx(_WILDCARD_REDIRECT, I), "SAST-OAUTH-002", "An OAuth redirect URI contains a wildcard.", C.MEDIUM, view="code"),
]
JAVASCRIPT.patterns += _OAUTH_COMMON + [
    P(rx(r"\bjwt\.verify\s*\((?![^;]{0,400}\balgorithms\b)"), "SAST-JWT-001",
      "jwt.verify() is called without an algorithms list.", C.LOW, view="code"),
    P(rx(r"\balgorithms\s*:\s*\[(?=[^\]]*['\"`]HS\d{3}['\"`])(?=[^\]]*['\"`](?:RS|ES|PS)\d{3}['\"`])[^\]]*\]"), "SAST-JWT-001",
      "The allowed JWT algorithms mix HMAC and public-key algorithms (algorithm confusion).", C.HIGH, view="code"),
    P(rx(r"\bjwt\.(?:sign|verify)\s*\(\s*(?:\{[^{}]*\}|[^,;()]+(?:\([^()]*\))?)\s*,\s*['\"`][^'\"`\n]{1,64}['\"`]"), "SAST-JWT-002",
      "The JWT key is a string literal.", C.HIGH, view="code"),
    P(rx(r"\bprocess\.env\.(?!\w*(?:URL|URI|ENDPOINT|ISSUER|EXPIR|TTL|COOKIE|HEADER))\w*(?:JWT|TOKEN|SECRET|SIGNING)\w*\s*(?:\|\||\?\?)\s*['\"`](?!['\"`]|(?:\.{0,2}/|https?://)[a-z][\w./:\-]*['\"`])", I), "SAST-JWT-002",
      "The JWT secret falls back to a literal when the variable is unset.", C.MEDIUM, view="code"),
    P(rx(r"\bnew\s+SignJWT\b[\s\S]{0,300}?\.sign\s*\(\s*new\s+TextEncoder\(\)\.encode\s*\(\s*['\"`]"), "SAST-JWT-002",
      "The JWT key is a string literal.", C.HIGH, view="code"),
    P(rx(rf"\bjwt\.sign\s*\(\s*\{{[^}}]{{0,400}}?\b{_SENSITIVE_CLAIM}\b\s*[:,}}]", I), "SAST-JWT-003",
      "A sensitive field is put into the JWT payload.", C.MEDIUM, view="masked"),
    P(rx(r"\bjwt\.sign\s*\(\s*(?:user|account|profile|member|customer)(?:\.(?:toJSON|get|dataValues|_doc)(?:\(\s*\))?)?\s*,", I),
      "SAST-JWT-003", "A whole user object, which may include the password hash, is put into the JWT payload.", C.LOW,
      view="masked"),
    P(rx(rf"\bexpiresIn\s*:\s*(?:['\"`]\s*(?:{_LONG_DAYS})\s*['\"`]|(?:\d{{8,}}|[3-9]\d{{6}})\b)", I), "SAST-JWT-004",
      "The token lifetime is longer than 30 days.", C.HIGH, view="code"),
    P(rx(r"\b(?:passport\.use|new\s+\w*Strategy)\b[\s\S]{0,600}?\bstate\s*:\s*false\b"), "SAST-OAUTH-001",
      "The OAuth state check is disabled.", C.HIGH, view="code"),
    P(rx(r"\bpkce\s*:\s*false\b|\bcode_?[cC]hallenge_?[mM]ethod\s*:\s*['\"`]plain['\"`]"), "SAST-OAUTH-001",
      "PKCE is disabled or uses the plain method.", C.HIGH, view="code"),
    P(rx(r"\bresponse_?[tT]ype\s*:\s*['\"`](?:id_token\s+)?token(?:\s+id_token)?['\"`]"), "SAST-OAUTH-001",
      "The OAuth implicit flow returns tokens in the URL fragment.", C.MEDIUM, S.LOW, view="code"),
]
JAVA.patterns += _OAUTH_COMMON + [
    P(rx(r"\b(?:Keys\.hmacShaKeyFor|Algorithm\.HMAC(?:256|384|512))\s*\(\s*\"[^\"]*\""), "SAST-JWT-002",
      "The JWT key is a string literal.", C.HIGH, view="code"),
    P(rx(r"\.(?:signWith|setSigningKey|verifyWith)\s*\((?:\s*SignatureAlgorithm\.\w+\s*,)?\s*\"[^\"]*\"(?:\.getBytes\([^)]*\))?\s*\)"),
      "SAST-JWT-002", "The JWT key is a string literal.", C.HIGH, view="code"),
    P(rx(r"@Value\s*\(\s*\"\$\{\s*[\w.-]*(?:jwt|token|secret|signing)[\w.-]*\s*:\s*[^}\"]{4,}\}\"\s*\)", I), "SAST-JWT-002",
      "The JWT secret property has a literal default value.", C.MEDIUM, view="code"),
    P(rx(rf"\.(?:claim|withClaim)\s*\(\s*\"{_SENSITIVE_CLAIM}\"", I), "SAST-JWT-003",
      "A sensitive value is put into a JWT claim.", C.MEDIUM, view="code"),
    P(rx(r"AuthorizationGrantType\.IMPLICIT\b"), "SAST-OAUTH-001", "The OAuth implicit flow is enabled.", C.MEDIUM, S.LOW),
]
CSHARP.patterns += _OAUTH_COMMON + [
    P(rx(r"\bnew\s+SymmetricSecurityKey\s*\(\s*Encoding\.\w+\.GetBytes\s*\(\s*\"[^\"]*\"\s*\)"), "SAST-JWT-002",
      "The JWT key is a string literal.", C.HIGH, view="code"),
    P(rx(rf"\bnew\s+Claim\s*\(\s*\"{_SENSITIVE_CLAIM}\"", I), "SAST-JWT-003", "A sensitive value is put into a JWT claim.",
      C.MEDIUM, view="code"),
    P(rx(r"\bExpires\s*=\s*DateTime(?:Offset)?\.(?:Utc)?Now\s*\.\s*Add(?:Days\s*\(\s*(?:[3-9]\d|\d{3,})|Years\s*\(|"
         r"Months\s*\(\s*(?:[2-9]|\d{2,})|Hours\s*\(\s*(?:[7-9]\d{2}|\d{4,}))"), "SAST-JWT-004",
      "The token lifetime is longer than 30 days.", C.HIGH),
    P(rx(r"\bClockSkew\s*=\s*TimeSpan\.From(?:Days|Hours)\s*\("), "SAST-JWT-004", "Token clock skew of an hour or more.", C.MEDIUM),
    P(rx(r"\bUsePkce\s*=\s*false\b"), "SAST-OAUTH-001", "PKCE is disabled.", C.HIGH),
    P(rx(r"\bResponseType\s*=\s*(?:OpenIdConnectResponseType\.(?:IdToken|IdTokenToken)\b|\"(?:id_token(?:\s+token)?|token)\")"),
      "SAST-OAUTH-001", "The OpenID Connect implicit flow is used.", C.MEDIUM, S.LOW, view="code"),
]
PHP.patterns += _OAUTH_COMMON + [
    P(rx(r"\bJWT::(?:encode|decode)\s*\([^,;]+,\s*['\"][^'\"\n]{1,64}['\"]|\bnew\s+Key\s*\(\s*['\"][^'\"\n]{1,64}['\"]"),
      "SAST-JWT-002", "The JWT key is a string literal.", C.HIGH, view="code"),
    P(rx(rf"\bJWT::encode\s*\(\s*\[[^\]]{{0,400}}?['\"]{_SENSITIVE_CLAIM}['\"]\s*=>", I), "SAST-JWT-003",
      "A sensitive field is put into the JWT payload.", C.MEDIUM, view="code"),
]
GO.patterns += _OAUTH_COMMON + [
    P(rx(r"\bjwt\.Parse(?:WithClaims)?\s*\((?![\s\S]{0,600}?(?:\.Method\b|WithValidMethods|SigningMethodHMAC|SigningMethodRSA|SigningMethodECDSA))"),
      "SAST-JWT-001", "The key function does not check the token's signing method.", C.LOW, view="code"),
    P(rx(r"\.SignedString\s*\(\s*\[\]byte\s*\(\s*\"[^\"]*\"\s*\)|return\s+\[\]byte\s*\(\s*\"[^\"]+\"\s*\)\s*,\s*nil"),
      "SAST-JWT-002", "The JWT key is a string literal.", C.HIGH, view="code"),
]
RUBY.patterns += _OAUTH_COMMON + [
    P(rx(r"\bJWT\.(?:encode|decode)\s*\(?\s*[^,\n]+,\s*['\"][^'\"\n]{1,64}['\"]"), "SAST-JWT-002", "The JWT key is a string literal.",
      C.HIGH, view="code"),
    P(rx(r"\bJWT\.decode\s*\(?\s*[^,\n]+,\s*[^,\n]+,\s*false\b"), "SAST-AUTH-001", "JWT.decode() with verification off.", C.HIGH),
]


# ----------------------------------------------------------------------------------------------
# docs/COVERAGE_PLAN.md 4.3/4.4: headers, request limits, static roots, reset links, raw-path checks
# ----------------------------------------------------------------------------------------------
_RESET_CTX = r"(?:reset|recover|forgot|verify|confirm|activat|magic|invite)"
_RESET_MSG = "A reset or verification link is built from the Host header, which the client controls."
_RAW_PATH_MSG = "Access is decided on the raw request path; encoded or doubled slashes can slip past this check."
_ADMIN_PREFIX = r"['\"`]/(?:admin|internal|manage|api/admin|private|actuator)"


def _reset(host):
    """The Host header and a reset or verification word on one line, in either order."""
    return rx(rf"{_RESET_CTX}[^\n]*(?:{host})|(?:{host})[^\n]*{_RESET_CTX}", I)
JAVASCRIPT.patterns += [
    P(rx(r"\bhelmet\s*\(\s*\{[^)]*\b(?:frameguard|xFrameOptions)\s*:\s*false"), "SAST-HDR-001",
      "helmet's X-Frame-Options protection is turned off.", C.HIGH),
    P(rx(r"\bhelmet\s*\(\s*\{[^)]*\b(?:contentSecurityPolicy|hsts|strictTransportSecurity|noSniff|xContentTypeOptions)\s*:\s*false"),
      "SAST-HDR-002", "A helmet security header is turned off.", C.HIGH),
    P(rx(r"\b(?:express|serve)\.static\s*\(\s*(?:__dirname|['\"`]\.{1,2}/?['\"`]|process\.cwd\(\))\s*[,)]"), "SAST-CONF-009",
      "The project folder is served as static files.", C.HIGH),
    P(rx(r"\b(?:fileSize|maxFileSize|maxFieldsSize)\s*:\s*(?:Infinity|Number\.MAX_SAFE_INTEGER)\b"), "SAST-DOS-003",
      "The upload size limit is removed.", C.HIGH),
    P(_reset(r"req\.headers\s*(?:\.host|\[\s*['\"`](?:host|x-forwarded-host)['\"`]\s*\])|req\.get\s*\(\s*['\"`]"
             r"(?:host|x-forwarded-host)['\"`]\s*\)|req\.hostname\b"), "SAST-RESET-001", _RESET_MSG, C.MEDIUM),
    P(rx(r"\breq\.(?:url|originalUrl)\s*\.\s*(?:startsWith|indexOf|includes)\s*\(\s*" + _ADMIN_PREFIX, I), "SAST-AUTHZ-004",
      _RAW_PATH_MSG, C.MEDIUM),
]
JAVA.patterns += [
    P(rx(r"\.frameOptions\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)|\.frameOptions\s*\(\s*\w+\s*->\s*\w+\.disable\s*\(\s*\)\s*\)"),
      "SAST-HDR-001", "Spring Security's X-Frame-Options header is turned off.", C.HIGH),
    P(rx(r"\.headers\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)|\.headers\s*\(\s*\w+\s*->\s*\w+\.disable\s*\(\s*\)\s*\)|"
         r"\.headers\s*\(\s*AbstractHttpConfigurer::disable\s*\)"), "SAST-HDR-002",
      "Spring Security's security headers are all turned off.", C.HIGH),
    P(rx(r"\.setAllowTrace\s*\(\s*true\s*\)"), "SAST-HDR-003", "TRACE is allowed on the connector.", C.HIGH),
    P(_reset(r"getHeader\s*\(\s*\"(?:Host|X-Forwarded-Host)\"\s*\)|getServerName\s*\(\s*\)|getRequestURL\s*\(\s*\)"),
      "SAST-RESET-001", _RESET_MSG, C.MEDIUM),
    P(rx(r"\.getRequestURI\s*\(\s*\)\s*\.\s*(?:startsWith|contains|matches|equals)\s*\(\s*\"/(?:admin|internal|manage|private|actuator)",
         I), "SAST-AUTHZ-004", _RAW_PATH_MSG, C.MEDIUM),
]
CSHARP.patterns += [
    P(rx(r"\.Remove\s*\(\s*\"X-Frame-Options\"\s*\)|SuppressXFrameOptionsHeader\s*=\s*true", I), "SAST-HDR-001",
      "The X-Frame-Options protection is turned off.", C.HIGH),
    P(rx(r"\b(?:MultipartBodyLengthLimit|ValueLengthLimit|MultipartHeadersLengthLimit)\s*=\s*(?:long|int)\.MaxValue"),
      "SAST-DOS-003", "The upload size limit is removed.", C.HIGH),
    P(_reset(r"\bRequest\.(?:Host\b|Headers\s*\[\s*\"(?:Host|X-Forwarded-Host)\"\s*\])"), "SAST-RESET-001",
      _RESET_MSG, C.MEDIUM),
]
PHP.patterns += [
    P(_reset(r"\$_SERVER\s*\[\s*['\"](?:HTTP_HOST|HTTP_X_FORWARDED_HOST|SERVER_NAME)['\"]\s*\]"),
      "SAST-RESET-001", _RESET_MSG, C.MEDIUM),
    P(rx(r"\bstrpos\s*\(\s*\$_SERVER\s*\[\s*['\"]REQUEST_URI['\"]\s*\]\s*,\s*['\"]/(?:admin|internal|manage|private)", I),
      "SAST-AUTHZ-004", _RAW_PATH_MSG, C.MEDIUM),
]
RUBY.patterns += [
    P(rx(r"\bconfig\.action_dispatch\.default_headers\s*=\s*\{\s*\}|default_headers\.delete\s*\(\s*['\"]X-Frame-Options['\"]", I),
      "SAST-HDR-001", "The X-Frame-Options default header is removed.", C.HIGH),
    P(_reset(r"\brequest\.(?:host|host_with_port|base_url)\b"), "SAST-RESET-001", _RESET_MSG, C.MEDIUM),
]
GO.patterns += [
    P(_reset(r"\b(?:r|req)\.(?:Host\b|Header\.Get\s*\(\s*\"(?:Host|X-Forwarded-Host)\"\s*\))"),
      "SAST-RESET-001", _RESET_MSG, C.MEDIUM),
]
