"""Dependency checks (OWASP A06: Vulnerable and Outdated Components).

Manifests and lock files for pip, Poetry, Pipenv, npm/yarn, Go modules, Maven, Gradle,
Bundler, Composer, Cargo and NuGet are parsed into (ecosystem, package, version) triples and
checked three ways:

* SAST-DEP-001  the version is inside a range in the bundled advisory list (offline, a curated
                set of well-known, high-impact CVEs), or - with ``--osv`` - in the OSV.dev
                database, which needs network access;
* SAST-DEP-002  the requirement is not pinned (``flask>=2``, ``"lodash": "*"``);
* SAST-DEP-003  the package is abandoned or was deprecated for security reasons.

The bundled list is deliberately small and exact; use ``--osv`` (or a dedicated SCA tool)
for complete coverage.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .. import rules
from ..models import Confidence as C, Finding, Severity as S, source_lines


@dataclass(frozen=True)
class Dep:
    ecosystem: str      # PyPI, npm, Go, Maven, RubyGems, Packagist, crates.io, NuGet
    name: str
    version: str        # exact version, or the lower bound of a range
    line: int
    pinned: bool
    spec: str = ""      # the requirement as written
    dev: bool = False   # installed for development and tests only


@dataclass(frozen=True)
class Advisory:
    ecosystem: str
    name: str
    ranges: Tuple[Tuple[str, str], ...]   # (introduced, fixed): introduced <= v < fixed
    ids: str
    summary: str


def _adv(eco, name, ranges, ids, summary):
    return Advisory(eco, name.lower(), tuple(ranges), ids, summary)


ADVISORIES: List[Advisory] = [
    # Maven
    _adv("Maven", "org.apache.logging.log4j:log4j-core", [("2.0-beta9", "2.17.1")],
         "CVE-2021-44228, CVE-2021-45046, CVE-2021-44832", "Log4Shell: JNDI lookups in log messages allow remote code execution"),
    _adv("Maven", "org.springframework:spring-beans", [("0", "5.2.20"), ("5.3.0", "5.3.18")], "CVE-2022-22965",
         "Spring4Shell: data binding allows remote code execution"),
    _adv("Maven", "org.springframework:spring-webmvc", [("0", "5.2.20"), ("5.3.0", "5.3.18")], "CVE-2022-22965",
         "Spring4Shell: data binding allows remote code execution"),
    _adv("Maven", "org.apache.commons:commons-text", [("1.5", "1.10.0")], "CVE-2022-42889",
         "Text4Shell: string interpolation allows remote code execution"),
    _adv("Maven", "commons-collections:commons-collections", [("3.0", "3.2.2")], "CVE-2015-7501",
         "Deserialisation gadget chain (InvokerTransformer)"),
    _adv("Maven", "org.apache.commons:commons-collections4", [("4.0", "4.1")], "CVE-2015-7501",
         "Deserialisation gadget chain (InvokerTransformer)"),
    _adv("Maven", "org.yaml:snakeyaml", [("0", "2.0")], "CVE-2022-1471", "Constructor deserialisation allows code execution"),
    _adv("Maven", "com.fasterxml.jackson.core:jackson-databind", [("0", "2.12.6.1"), ("2.13.0", "2.13.2.1")],
         "CVE-2020-36518", "Deeply nested JSON causes a stack overflow (DoS)"),
    _adv("Maven", "org.apache.struts:struts2-core", [("2.3.5", "2.3.32"), ("2.5", "2.5.10.1")], "CVE-2017-5638",
         "Content-Type OGNL injection (remote code execution)"),
    _adv("Maven", "com.thoughtworks.xstream:xstream", [("0", "1.4.18")], "CVE-2021-39144",
         "Deserialisation allows remote code execution"),
    # npm
    _adv("npm", "lodash", [("0", "4.17.21")], "CVE-2021-23337, CVE-2020-8203", "Command injection in template(); prototype pollution"),
    _adv("npm", "minimist", [("0", "0.2.4"), ("1.0.0", "1.2.6")], "CVE-2021-44906", "Prototype pollution"),
    _adv("npm", "jsonwebtoken", [("0", "4.2.2")], "CVE-2015-9235", "Algorithm confusion lets attackers forge tokens"),
    _adv("npm", "ejs", [("0", "3.1.7")], "CVE-2022-29078", "Template option injection allows remote code execution"),
    _adv("npm", "handlebars", [("0", "4.7.7")], "CVE-2021-23369", "Remote code execution when compiling untrusted templates"),
    _adv("npm", "moment", [("2.18.0", "2.29.4")], "CVE-2022-31129", "Inefficient RFC 2822 parsing (ReDoS)"),
    _adv("npm", "jquery", [("1.2", "3.5.0")], "CVE-2020-11022", "XSS when passing HTML from untrusted sources to DOM methods"),
    _adv("npm", "axios", [("0.8.1", "1.6.0")], "CVE-2023-45857", "XSRF-TOKEN is sent to third-party hosts"),
    _adv("npm", "node-fetch", [("0", "2.6.7"), ("3.0.0", "3.1.1")], "CVE-2022-0235",
         "Cookies and auth headers are forwarded on cross-origin redirects"),
    _adv("npm", "shell-quote", [("0", "1.7.3")], "CVE-2021-42740", "Improper escaping allows command injection"),
    _adv("npm", "tar", [("0", "4.4.18"), ("5.0.0", "5.0.10"), ("6.0.0", "6.1.9")], "CVE-2021-37713",
         "Arbitrary file write via path traversal"),
    _adv("npm", "semver", [("0", "5.7.2"), ("6.0.0", "6.3.1"), ("7.0.0", "7.5.2")], "CVE-2022-25883", "ReDoS in range parsing"),
    _adv("npm", "express", [("0", "4.17.3")], "CVE-2022-24999", "qs prototype pollution causes denial of service"),
    _adv("npm", "event-stream", [("3.3.6", "3.3.7")], "GHSA-mh6f-8j2x-4483", "Malicious release (flatmap-stream backdoor)"),
    # PyPI
    _adv("PyPI", "pyyaml", [("0", "5.4")], "CVE-2020-14343", "full_load() allows arbitrary code execution"),
    _adv("PyPI", "requests", [("2.3.0", "2.31.0")], "CVE-2023-32681", "Proxy-Authorization header leaked on redirects"),
    _adv("PyPI", "urllib3", [("0", "1.26.17"), ("2.0.0", "2.0.6")], "CVE-2023-43804", "Cookie header leaked on cross-origin redirects"),
    _adv("PyPI", "jinja2", [("0", "3.1.3")], "CVE-2024-22195", "XSS through the xmlattr filter"),
    _adv("PyPI", "werkzeug", [("0", "2.2.3")], "CVE-2023-25577", "Unbounded multipart parsing (denial of service)"),
    _adv("PyPI", "flask", [("0", "2.2.5"), ("2.3.0", "2.3.2")], "CVE-2023-30861", "Session cookie can be cached by proxies"),
    _adv("PyPI", "django", [("0", "3.2.14"), ("4.0", "4.0.6")], "CVE-2022-34265", "SQL injection in Trunc()/Extract()"),
    _adv("PyPI", "pillow", [("0", "10.2.0")], "CVE-2023-50447", "Arbitrary code execution through ImageMath.eval"),
    _adv("PyPI", "cryptography", [("0", "41.0.6")], "CVE-2023-49083", "NULL dereference when loading PKCS7 certificates"),
    _adv("PyPI", "paramiko", [("0", "3.4.0")], "CVE-2023-48795", "Terrapin SSH prefix-truncation attack"),
    _adv("PyPI", "lxml", [("0", "4.9.1")], "CVE-2022-2309", "NULL dereference in iterwalk (denial of service)"),
    # RubyGems
    _adv("RubyGems", "nokogiri", [("0", "1.13.4")], "CVE-2022-24836", "Inefficient regular expression (ReDoS)"),
    _adv("RubyGems", "rack", [("0", "2.2.3.1")], "CVE-2022-30123", "Escape sequence injection in logs"),
    # Go
    _adv("Go", "golang.org/x/crypto", [("0", "0.17.0")], "CVE-2023-48795", "Terrapin SSH prefix-truncation attack"),
    _adv("Go", "golang.org/x/net", [("0", "0.17.0")], "CVE-2023-44487", "HTTP/2 rapid reset denial of service"),
    _adv("Go", "github.com/gin-gonic/gin", [("0", "1.9.1")], "CVE-2023-29401", "Filename injection in Context.FileAttachment"),
    # Packagist
    _adv("Packagist", "guzzlehttp/guzzle", [("0", "6.5.8"), ("7.0.0", "7.4.5")], "CVE-2022-31090",
         "Authorization header leaked on redirects"),
    _adv("Packagist", "phpmailer/phpmailer", [("0", "5.2.18")], "CVE-2016-10033", "Remote code execution through the sender address"),
    # crates.io
    _adv("crates.io", "time", [("0", "0.2.23")], "RUSTSEC-2020-0071", "Segfault from localtime_r in multithreaded programs"),
    # NuGet
    _adv("NuGet", "newtonsoft.json", [("0", "13.0.1")], "CVE-2024-21907", "Deeply nested JSON causes a stack overflow (DoS)"),
]

# Abandoned or replaced for security reasons -> SAST-DEP-003
UNMAINTAINED: Dict[Tuple[str, str], str] = {
    ("PyPI", "pycrypto"): "unmaintained since 2013 with known flaws; use pycryptodome or cryptography",
    ("PyPI", "pycryptodome-test-vectors"): "test data only; do not ship",
    ("npm", "node-serialize"): "unmaintained and allows code execution (CVE-2017-5941)",
    ("npm", "request"): "deprecated since 2020; use undici, node-fetch or axios",
    ("npm", "crypto-js"): "discontinued; use the Web Crypto API or node:crypto",
    ("Go", "github.com/dgrijalva/jwt-go"): "unmaintained (CVE-2020-26160); use github.com/golang-jwt/jwt",
    ("Maven", "log4j:log4j"): "Log4j 1.x is end-of-life with unfixed CVEs (CVE-2019-17571); move to log4j-core 2.x",
    ("Maven", "commons-httpclient:commons-httpclient"): "end-of-life; use org.apache.httpcomponents",
    ("RubyGems", "therubyracer"): "unmaintained V8 binding",
    ("Packagist", "swiftmailer/swiftmailer"): "abandoned; use symfony/mailer",
    ("NuGet", "xamarin.forms"): "out of support since May 2024; migrate to .NET MAUI",
    ("NuGet", "system.data.sqlclient"): "deprecated; use Microsoft.Data.SqlClient",
    ("NuGet", "microsoft.azure.mobile.client"): "retired with Azure Mobile Apps v1; use Microsoft.Datasync.Client",
}

_LOCK_HINT = ("poetry.lock", "pipfile.lock", "package-lock.json", "yarn.lock", "gemfile.lock", "composer.lock",
              "cargo.lock", "go.sum", "pnpm-lock.yaml")
MANIFEST_NAMES = {"requirements.txt", "pipfile.lock", "poetry.lock", "package.json", "package-lock.json", "yarn.lock",
                  "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile.lock", "composer.json", "composer.lock",
                  "cargo.toml", "cargo.lock", "packages.config", "directory.packages.props"}


def is_manifest(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")) or name.endswith(".csproj")


# ----------------------------------------------------------------------------------------------
# Versions
# ----------------------------------------------------------------------------------------------

def _key(v: str):
    v = v.strip().lstrip("vV=^~<>! ")
    v = re.split(r"[\s,|]", v)[0]
    parts = re.findall(r"\d+|[A-Za-z]+", v)
    out = []
    for p in parts:
        if p.isdigit():
            out.append((1, int(p), ""))
        else:   # pre-release markers sort before the release: 2.0-beta9 < 2.0
            out.append((0, 0, p.lower()))
    while out and out[-1] == (1, 0, ""):
        out.pop()
    return out


def version_lt(a: str, b: str) -> bool:
    """Compare versions; missing parts count as 0, so 2.0 == 2.0.0 and 2.0-beta9 < 2.0 < 2.0.1."""
    ka, kb = _key(a), _key(b)
    pad = (1, 0, "")
    n = max(len(ka), len(kb))
    return ka + [pad] * (n - len(ka)) < kb + [pad] * (n - len(kb))


def affected(adv: Advisory, version: str) -> bool:
    return any(not version_lt(version, lo) and version_lt(version, hi) for lo, hi in adv.ranges)


# ----------------------------------------------------------------------------------------------
# Parsers: each yields Dep entries
# ----------------------------------------------------------------------------------------------

def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def parse_requirements(text: str) -> Iterable[Dep]:
    for n, raw in enumerate(source_lines(text), 1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        m = re.match(r"([A-Za-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*(?:(===?|~=|>=|>|<=|<|!=)\s*([\w.\-*+!]+))?", line)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2), m.group(3) or ""
        yield Dep("PyPI", name, ver, n, op in ("==", "==="), line)


def parse_poetry_lock(text: str) -> Iterable[Dep]:
    for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
        yield Dep("PyPI", m.group(1), m.group(2), _line_of(text, m.start()), True)


def parse_pipfile_lock(text: str) -> Iterable[Dep]:
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = (info.get("version") or "").lstrip("=")
            m = re.search(rf'"{re.escape(name)}"\s*:', text)
            yield Dep("PyPI", name, ver, _line_of(text, m.start()) if m else 1, bool(ver))


def parse_package_json(text: str) -> Iterable[Dep]:
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            m = re.search(rf'"{re.escape(name)}"\s*:\s*"', text)
            line = _line_of(text, m.start()) if m else 1
            pinned = bool(re.fullmatch(r"\d+\.\d+\.\d+[\w.\-+]*", spec))
            ver = re.sub(r"^[\^~>=<v ]+", "", spec) if re.match(r"^[\^~>=<v ]*\d", spec) else ""
            yield Dep("npm", name, ver, line, pinned, spec, section == "devDependencies")


def parse_package_lock(text: str) -> Iterable[Dep]:
    data = json.loads(text)
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for path, info in pkgs.items():
            if not path or "version" not in info:
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            m = re.search(rf'"{re.escape(path)}"\s*:', text)
            yield Dep("npm", name, info["version"], _line_of(text, m.start()) if m else 1, True, "", bool(info.get("dev")))
    else:
        def walk(deps):
            for name, info in (deps or {}).items():
                if "version" in info:
                    m = re.search(rf'"{re.escape(name)}"\s*:\s*\{{', text)
                    yield Dep("npm", name, info["version"], _line_of(text, m.start()) if m else 1, True, "",
                              bool(info.get("dev")))
                yield from walk(info.get("dependencies"))
        yield from walk(data.get("dependencies"))


def parse_yarn_lock(text: str) -> Iterable[Dep]:
    for m in re.finditer(r'(?m)^"?(@?[^@\s"]+)@[^\n]*:\s*\n\s+version:?\s+"?([^"\s]+)"?', text):
        yield Dep("npm", m.group(1), m.group(2), _line_of(text, m.start()), True)


def parse_go_mod(text: str) -> Iterable[Dep]:
    for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", text):
        yield Dep("Go", m.group(1), m.group(2).lstrip("v"), _line_of(text, m.start()), True)


def parse_pom(text: str) -> Iterable[Dep]:
    props = dict(re.findall(r"<([\w.\-]+)>([^<${}]+)</\1>", re.search(r"<properties>([\s\S]*?)</properties>", text).group(1))) \
        if "<properties>" in text else {}
    for m in re.finditer(r"<dependency>([\s\S]*?)</dependency>", text):
        body = m.group(1)
        g = re.search(r"<groupId>\s*([^<]+?)\s*</groupId>", body)
        a = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", body)
        v = re.search(r"<version>\s*([^<]+?)\s*</version>", body)
        if not (g and a):
            continue
        ver = v.group(1) if v else ""
        ref = re.fullmatch(r"\$\{([^}]+)\}", ver)
        if ref:
            ver = props.get(ref.group(1), "")
        yield Dep("Maven", f"{g.group(1)}:{a.group(1)}", ver, _line_of(text, m.start()), bool(ver) and "[" not in ver
                  and "LATEST" not in ver and "RELEASE" not in ver)


def parse_gradle(text: str) -> Iterable[Dep]:
    for m in re.finditer(r"""(?m)^\s*(?:implementation|api|compile|runtimeOnly|compileOnly|testImplementation|classpath)\s*\(?\s*['"]([\w.\-]+):([\w.\-]+):([\w.\-+]+)['"]""", text):
        yield Dep("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), _line_of(text, m.start()), "+" not in m.group(3))


def parse_gemfile_lock(text: str) -> Iterable[Dep]:
    for m in re.finditer(r"(?m)^    ([\w.\-]+) \(([\w.\-]+)\)\s*$", text):
        yield Dep("RubyGems", m.group(1), m.group(2), _line_of(text, m.start()), True)


def parse_composer(text: str, lock: bool) -> Iterable[Dep]:
    data = json.loads(text)
    if lock:
        for pkg in (data.get("packages") or []) + (data.get("packages-dev") or []):
            m = re.search(rf'"name"\s*:\s*"{re.escape(pkg.get("name", ""))}"', text)
            yield Dep("Packagist", pkg.get("name", ""), str(pkg.get("version", "")).lstrip("v"),
                      _line_of(text, m.start()) if m else 1, True)
    else:
        for section in ("require", "require-dev"):
            for name, spec in (data.get(section) or {}).items():
                if "/" not in name:
                    continue   # php, ext-*
                m = re.search(rf'"{re.escape(name)}"\s*:', text)
                yield Dep("Packagist", name, re.sub(r"^[\^~>=<v ]+", "", spec), _line_of(text, m.start()) if m else 1,
                          bool(re.fullmatch(r"v?\d+\.\d+\.\d+[\w.\-]*", spec)), spec)


def parse_cargo_lock(text: str) -> Iterable[Dep]:
    for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
        yield Dep("crates.io", m.group(1), m.group(2), _line_of(text, m.start()), True)


def parse_cargo_toml(text: str) -> Iterable[Dep]:
    sect = re.search(r"(?ms)^\[(?:dev-)?dependencies\]\s*$(.*?)(?=^\[|\Z)", text)
    if not sect:
        return
    for m in re.finditer(r'(?m)^\s*([\w\-]+)\s*=\s*(?:"([^"]+)"|\{[^}\n]*version\s*=\s*"([^"]+)")', sect.group(1)):
        spec = m.group(2) or m.group(3)
        yield Dep("crates.io", m.group(1), spec.lstrip("^~=<> "), _line_of(text, sect.start(1) + m.start()), spec.startswith("="), spec)


def parse_nuget(text: str) -> Iterable[Dep]:
    for m in re.finditer(r'<(?:PackageReference|PackageVersion|package)\b[^>]*\b(?:Include|id)\s*=\s*"([^"]+)"[^>]*\b[Vv]ersion\s*=\s*"([^"]+)"', text):
        yield Dep("NuGet", m.group(1), m.group(2), _line_of(text, m.start()), not any(ch in m.group(2) for ch in "*[("))


def parse_pnpm_lock(text: str) -> Iterable[Dep]:
    """``express@4.21.2:``, ``'@types/express@4.17.23':`` (version 6 and later) and ``/express/4.17.1:`` (version 5)."""
    for m in re.finditer(r"(?m)^  ['\"]?/?(@?[^@\s'\":/]+(?:/[^@\s'\":/]+)??)[@/](\d[^\s'\":()_]*)[^\n]*:[ \t]*$", text):
        yield Dep("npm", m.group(1), m.group(2), _line_of(text, m.start()), True)


def parse_bun_lock(text: str) -> Iterable[Dep]:
    for m in re.finditer(r'(?m)^\s*"[^"\n]+":\s*\["(@?[^@"\n]+)@(\d[^"\n]*)"', text):
        yield Dep("npm", m.group(1), m.group(2), _line_of(text, m.start()), True)


# Where a range in a manifest is resolved: ecosystem -> lock file names and their parsers.
LOCKS: Dict[str, Tuple[Tuple[str, Callable[[str], Iterable[Dep]]], ...]] = {
    "npm": (("package-lock.json", parse_package_lock), ("npm-shrinkwrap.json", parse_package_lock),
            ("yarn.lock", parse_yarn_lock), ("pnpm-lock.yaml", parse_pnpm_lock), ("bun.lock", parse_bun_lock)),
    "PyPI": (("poetry.lock", parse_poetry_lock), ("uv.lock", parse_poetry_lock), ("Pipfile.lock", parse_pipfile_lock)),
    "Packagist": (("composer.lock", lambda t: parse_composer(t, True)),),
    "crates.io": (("Cargo.lock", parse_cargo_lock),),
}
ALLOWS_FIX = " The range allows the fix, so a new installation gets it."
MAX_LOCK_BYTES = 30_000_000


def _locked(folder: str, root: str, ecosystem: str, cache: dict) -> Dict[str, List[str]]:
    """name -> versions in the nearest lock file in ``folder`` or above it, up to the scanned folder."""
    folder = os.path.abspath(folder)
    root = os.path.abspath(root)
    if folder != root and not folder.startswith(root + os.sep):
        return {}                                            # never read outside the scanned folder
    key = (folder, ecosystem)
    if key in cache:
        return cache[key]
    out: Dict[str, List[str]] = {}
    for name, fn in LOCKS.get(ecosystem, ()):
        path = os.path.join(folder, name)
        try:
            if os.path.getsize(path) > MAX_LOCK_BYTES:
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                for d in fn(fh.read()):
                    out.setdefault(d.name.lower(), []).append(d.version)
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            continue
        if out:
            break
    if not out and folder != root:
        out = _locked(os.path.dirname(folder), root, ecosystem, cache)
    cache[key] = out
    return out


def apply_locks(findings: List[Finding], root: str) -> List[Finding]:
    """A range in a manifest (``"express": "^4.17.2"``) says what may be installed; the lock file beside it or above it
    says what is. Judge the locked version, and do not ask to pin what a lock file pins."""
    cache: dict = {}
    out = []
    for f in findings:
        spec = f.extra.pop("range", None)
        if not spec or f.rule.id not in ("SAST-DEP-001", "SAST-DEP-002"):
            out.append(f)
            continue
        eco, name, version = spec
        locked = _locked(os.path.dirname(os.path.join(root, f.file)), root, eco, cache).get(name)
        if locked is None:
            out.append(f)
            continue
        if f.rule.id == "SAST-DEP-002":
            continue
        major = version.lstrip("v").split(".")[0]
        same = [v for v in locked if v.lstrip("v").split(".")[0] == major] or locked
        bad = [v for v in same if any(affected(a, v) for a in ADVISORIES
                                      if a.ecosystem == eco and a.name == name and a.ids == f.extra.get("advisory"))]
        if bad:
            if f.message.endswith(ALLOWS_FIX):               # but the lock file holds it back
                f.message, f.severity = f.message[:-len(ALLOWS_FIX)], f.rule.severity
            f.message += f" The lock file installs {bad[0]}."
            f.confidence = C.HIGH
            out.append(f)
    return out


def parse(path: str, text: str) -> List[Dep]:
    name = os.path.basename(path).lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return list(parse_requirements(text))
    parsers: Dict[str, Callable[[str], Iterable[Dep]]] = {
        "poetry.lock": parse_poetry_lock, "pipfile.lock": parse_pipfile_lock, "package.json": parse_package_json,
        "package-lock.json": parse_package_lock, "yarn.lock": parse_yarn_lock, "go.mod": parse_go_mod,
        "pom.xml": parse_pom, "build.gradle": parse_gradle, "build.gradle.kts": parse_gradle,
        "gemfile.lock": parse_gemfile_lock, "composer.json": lambda t: parse_composer(t, False),
        "composer.lock": lambda t: parse_composer(t, True), "cargo.lock": parse_cargo_lock,
        "cargo.toml": parse_cargo_toml, "packages.config": parse_nuget, "directory.packages.props": parse_nuget,
    }
    fn = parsers.get(name) or (parse_nuget if name.endswith(".csproj") else None)
    return list(fn(text)) if fn else []


# ----------------------------------------------------------------------------------------------
# OSV.dev (opt-in, network)
# ----------------------------------------------------------------------------------------------
OSV_URL = "https://api.osv.dev/v1/querybatch"


def _urllib_post(url: str, body: bytes, timeout: float = 20.0) -> bytes:
    import urllib.request
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "opensast"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:   # nosec: fixed https URL
        return resp.read()


transport: Callable[[str, bytes], bytes] = _urllib_post   # tests replace this


def osv_lookup(deps: List[Dep]) -> Dict[int, List[str]]:
    """Return {index in deps: [vulnerability ids]} for exact versions, via OSV's batch API."""
    queries, index = [], []
    for i, d in enumerate(deps):
        if d.version and d.pinned:
            queries.append({"package": {"ecosystem": d.ecosystem, "name": d.name}, "version": d.version})
            index.append(i)
    out: Dict[int, List[str]] = {}
    for start in range(0, len(queries), 500):
        body = json.dumps({"queries": queries[start:start + 500]}).encode()
        data = json.loads(transport(OSV_URL, body))
        for j, res in enumerate(data.get("results", [])):
            ids = [v.get("id", "") for v in (res or {}).get("vulns", []) or []]
            if ids:
                out[index[start + j]] = ids
    return out


# ----------------------------------------------------------------------------------------------

def analyze(path: str, text: str, use_osv: bool = False, errors: Optional[list] = None) -> List[Finding]:
    try:
        deps = parse(path, text)
    except (ValueError, KeyError, AttributeError, TypeError) as exc:
        if errors is not None:
            errors.append({"file": path, "error": f"could not parse manifest: {exc}"})
        return []
    lines = source_lines(text)
    lockfile = os.path.basename(path).lower() in _LOCK_HINT
    by_name: Dict[Tuple[str, str], List[Advisory]] = {}
    for adv in ADVISORIES:
        by_name.setdefault((adv.ecosystem, adv.name), []).append(adv)

    out: List[Finding] = []

    def add(rule_id, d: Dep, msg, conf=C.HIGH, sev=None, extra=None):
        rule = rules.get(rule_id)
        snippet = lines[d.line - 1].strip()[:200] if 0 < d.line <= len(lines) else d.name
        f = Finding(rule, path, d.line, 1, msg, snippet, sev or rule.severity, conf)
        f.extra.update(extra or {})
        out.append(f)

    seen = set()
    for d in sorted(deps, key=lambda d: d.dev):          # a package used in both places counts as used in production
        key = (d.ecosystem, d.name.lower(), d.version)
        if key in seen:
            continue
        seen.add(key)
        for adv in by_name.get((d.ecosystem, d.name.lower()), []):
            if d.version and affected(adv, d.version):
                fixed = min((hi for lo, hi in adv.ranges if version_lt(d.version, hi)), key=_key)
                conf = C.HIGH if d.pinned else C.MEDIUM
                worst = "code execution" in adv.summary or "Malicious" in adv.summary
                sev, note = S.CRITICAL if "code execution" in adv.summary else None, ""
                if not worst and d.dev:
                    sev, note = S.MEDIUM, " Used only for development."
                elif not worst and d.spec.strip().startswith("^") and d.version.split(".")[0] == fixed.split(".")[0] != "0":
                    sev, note = S.MEDIUM, ALLOWS_FIX
                extra = {"package": d.name, "version": d.version, "advisory": adv.ids, "fixed": fixed}
                if not d.pinned:
                    extra["range"] = (d.ecosystem, d.name.lower(), d.version)
                add("SAST-DEP-001", d, f"{d.name} {d.version}: {adv.summary} ({adv.ids}). Upgrade to {fixed} or later.{note}",
                    conf, sev, extra)
        why = UNMAINTAINED.get((d.ecosystem, d.name.lower()))
        if why:
            add("SAST-DEP-003", d, f"{d.name} is {why}.")
        own = (d.spec or "").strip().startswith(("workspace:", "file:", "link:", "portal:", "catalog:"))
        # "workspace:*" is the copy in this repository, "catalog:" the version in the workspace file
        if not d.pinned and not own and not lockfile and d.ecosystem in ("PyPI", "npm", "Packagist", "Maven", "NuGet"):
            add("SAST-DEP-002", d, f"{d.name} is not pinned ({d.spec or 'no version'}); commit a lock file or pin it.",
                C.MEDIUM, extra={"range": (d.ecosystem, d.name.lower(), d.version)})
    if use_osv and deps:
        try:
            hits = osv_lookup(deps)
        except Exception as exc:  # network trouble must not fail the scan
            if errors is not None:
                errors.append({"file": path, "error": f"OSV lookup failed: {type(exc).__name__}: {exc}"})
            hits = {}
        known = {(f.extra.get("package"), f.extra.get("version")) for f in out if f.rule.id == "SAST-DEP-001"}
        for i, ids in hits.items():
            d = deps[i]
            if (d.name, d.version) in known:
                continue
            add("SAST-DEP-001", d, f"{d.name} {d.version} has known vulnerabilities: {', '.join(ids[:8])}"
                + (" ..." if len(ids) > 8 else "") + " (OSV.dev).", C.HIGH, None,
                {"package": d.name, "version": d.version, "advisory": ", ".join(ids)})
    return out
