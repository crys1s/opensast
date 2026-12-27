"""Scan orchestration: file discovery, analyzer dispatch, suppression, baselines, triage."""
from __future__ import annotations

import dataclasses
import fnmatch
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

from . import progress
from . import components, inline_scripts
from .analyzers import auth_patterns, built_calls
from . import secrets
from .secrets.detectors import NON_PRODUCTION_PATH, Detector
from .grouping import entries
from .analyzers import config_analyzer, deps
from .analyzers.generic_analyzer import GenericAnalyzer
from .analyzers.languages import BY_EXTENSION
from .analyzers.python_analyzer import ONE_SEGMENT, PYTHON_ENGINES, PythonProject
from .ir.lower_java import TreeSitterMissing
from . import record
from . import rules
from . import routes as routes_mod
from . import checklists
from .scope import enclosing_scope
from .models import Confidence, Finding, Severity
from .models import source_lines

DEFAULT_EXCLUDES = [
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "vendored", "third_party", "venv", ".venv", "env",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", "site-packages", "dist",
    "build", "target", "out", ".next", ".nuxt", "coverage", ".idea", ".vscode", "*.min.js",
    "*.map", "*.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", ".opensast",
]
SECRET_ONLY_EXT = {
    ".env", ".yml", ".yaml", ".json", ".properties", ".ini", ".cfg", ".conf", ".toml", ".xml",
    ".tf", ".tfvars", ".sh", ".bash", ".zsh", ".ps1", ".gradle", ".config", ".txt", ".pem", ".key",
    ".npmrc", ".pypirc", ".netrc", ".htpasswd", ".sql",
}
SECRET_ONLY_NAMES = {"dockerfile", ".env", ".npmrc", ".pypirc", ".netrc", "docker-compose.yml", "makefile", "jenkinsfile",
                     "containerfile", "go.mod", "gemfile.lock", "cargo.lock", "poetry.lock"}
# lock files are excluded from secret scanning (integrity hashes look like keys) but still parsed for A06
LOCKFILE_PATTERNS = {"*.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
SECRET_SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock",
                     "gemfile.lock", "composer.lock", "go.sum"}
MAX_FILE_BYTES = 2_000_000

# A taint finding makes the matching "this looks dangerous" pattern finding redundant.
REDUNDANT_WITH = {
    "SAST-SQLI-002": "SAST-SQLI-001",
    "SAST-CMDI-002": "SAST-CMDI-001",
    "SAST-CODE-002": "SAST-CODE-001",
    "SAST-DESER-002": "SAST-DESER-001",
}
_QUOTED = re.compile(r"([\"'])([^\"'\s]{6,})\1")
SUPPRESS = re.compile(r"(?:nosec|sast-ignore|nosast|trufflehog:ignore|gitleaks:allow|pragma: allowlist secret)(?:[:\s]+(?P<ids>[A-Z0-9_,\- ]+))?", re.I)


@dataclass
class ScanOptions:
    excludes: List[str] = field(default_factory=list)
    include_default_excludes: bool = True
    min_severity: Severity = Severity.INFO
    min_confidence: Confidence = Confidence.LOW
    enabled_rules: Optional[Set[str]] = None
    disabled_rules: Set[str] = field(default_factory=set)
    baseline: Optional[str] = None
    scan_secrets: bool = True
    show_suppressed: bool = False
    local_sources: bool = False   # treat argv/stdin/input() as attacker-controlled
    param_sources: bool = False   # parameters of non-private functions are sources too (the coverage pass)
    secrets_only: bool = False    # skip SAST rules; scan every text file for secrets only
    verify_secrets: bool = False  # call provider APIs to check whether found credentials are live
    detectors: Optional[List[Detector]] = None       # None = all built-in detectors
    secret_results: Optional[Set[str]] = None        # keep only these verification states
    osv: bool = False             # query OSV.dev for dependency vulnerabilities (network)
    owasp: Optional[Set[str]] = None   # keep only these OWASP Top 10 codes, e.g. {"A01", "A03"}
    cwes: Optional[Set[int]] = None    # keep only findings mapped to these CWEs
    engines: Dict[str, str] = field(default_factory=dict)   # language -> engine version, e.g. {"python": "v1"}
    models: List[str] = field(default_factory=list)         # extra model pack files or folders (--models)
    builtin_models: bool = True                              # load opensast/packs/python (--no-builtin-models)
    include_minified: bool = False                           # analyse minified/bundled JavaScript (--include-minified)
    codeql_models: bool = True                               # packs from CodeQL's models (--no-codeql-models)
    codeql_sources: bool = False                             # also their sources (--codeql-sources)
    routes: bool = True                                      # route inventory and access-control checks (--no-routes)
    checklist: Optional[Set[str]] = None                     # keep only findings for these checklist ids or families
    record_unmodelled: bool = False                          # list tainted calls no pack models (code triage)
    record_facts: bool = False                               # keep symbols, call edges, summaries (triage tools)
    only_files: Optional[Set[str]] = None                    # scan only these relative paths (code triage re-run)
    local_packs: bool = True                                 # load the approved entries in .opensast/packs/local.toml
    profile: str = "default"                                 # "coverage": add the broader pass (--profile)
    coverage_rules: bool = False                             # report tier = "coverage" rules (the broader pass)
    profile: str = "default"                                 # "coverage": add the broader pass (--profile)
    coverage_rules: bool = False                             # report tier = "coverage" rules (the broader pass)


@dataclass
class ScanResult:
    root: str
    findings: List[Finding]
    files_scanned: int
    files_by_language: Dict[str, int]
    errors: List[dict]
    duration: float
    suppressed: int = 0
    baselined: int = 0
    review: Optional[object] = None        # opensast.review.ReviewSummary, when --review ran
    ai_summary: Optional[dict] = None      # the AI helper's summary of the report, when --ai-summary ran
    ai: Optional[object] = None            # opensast.ai.AIReport, when the AI helper ran
    routes: Optional[object] = None        # opensast.routes.Inventory, the HTTP routes found
    unmodelled: List[dict] = field(default_factory=list)   # tainted calls no pack models (record_unmodelled)
    facts: Optional[object] = None                         # facts.Facts (record_facts)
    triage: Optional[object] = None        # opensast.triage.TriageSummary, when --triage or --triage-code ran
    triage_leads: List[dict] = field(default_factory=list)  # AI-only leads from code triage (never findings)

    def _count(self, keys) -> dict:
        out: Dict[str, int] = {}
        for f in self.findings:
            if not f.suppressed:
                for k in keys(f):
                    out[k] = out.get(k, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: (kv[0][:1], int(re.sub(r"\D", "", kv[0]) or 0))))

    def summary(self) -> dict:
        by_sev = {s.name: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            if not f.suppressed:
                by_sev[f.severity.name] += 1
        return {
            "files_scanned": self.files_scanned,
            "files_by_language": self.files_by_language,
            "findings": sum(by_sev.values()),
            "causes": len(entries([f for f in self.findings if not f.suppressed])[0]),
            "by_severity": by_sev,
            "by_owasp": self._count(lambda f: [rules.owasp_code(f.rule)] if f.rule.owasp else []),
            "by_owasp_2025": self._count(lambda f: [rules.owasp_code(f.rule, 2025)] if f.rule.owasp2025 else []),
            "by_cwe": self._count(lambda f: [f.rule.cwe_id]),
            "suppressed_inline": self.suppressed,
            "suppressed_by_baseline": self.baselined,
            "duration_seconds": round(self.duration, 2),
        }


# Every language is analysed by a parser-based engine. The regex taint engine is retired for all of
# them (24 December 2026); its simple pattern rules (weak ciphers, cookie flags) still run beside the
# engines. Python: v2 by default, v1 kept for one release.
JAVA_ENGINES = ("treesitter",)
CSHARP_ENGINES = ("treesitter",)
PHP_ENGINES = ("treesitter",)
JAVASCRIPT_ENGINES = ("treesitter",)
GO_ENGINES = ("treesitter",)
C_ENGINES = ("treesitter",)
RUBY_ENGINES = ("treesitter",)
KOTLIN_ENGINES = ("treesitter",)
ENGINES = {"python": PYTHON_ENGINES, "java": JAVA_ENGINES, "csharp": CSHARP_ENGINES,
           "php": PHP_ENGINES, "javascript": JAVASCRIPT_ENGINES, "go": GO_ENGINES,
           "c": C_ENGINES, "ruby": RUBY_ENGINES, "kotlin": KOTLIN_ENGINES}   # the first is the default
# language -> the file extensions its tree-sitter engine analyses
from .analyzers.lexer import without_blobs  # noqa: E402
from .ir.lower_c import C_EXTS, CPP_EXTS  # noqa: E402
from .ir.lower_kotlin import KOTLIN_EXTS  # noqa: E402
from .ir.lower_ruby import RUBY_EXTS  # noqa: E402
TREE_SITTER_LANGS = {"java": (".java",), "csharp": (".cs",),
                     "php": (".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".inc"),
                     "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
                     "go": (".go",), "c": C_EXTS + CPP_EXTS, "ruby": RUBY_EXTS, "kotlin": KOTLIN_EXTS}
EXT_LANG = {ext: lang for lang, exts in TREE_SITTER_LANGS.items() for ext in exts}
# Source files no engine analyses: only the retired regex engine read them. They are still checked for
# secrets, page scripts and authentication patterns, and every scan says how many there were.
NO_ENGINE = {".rs": "Rust", ".scala": "Scala", ".groovy": "Groovy", ".erb": "ERB", ".cshtml": "Razor", ".razor": "Razor", ".vb": "VB.NET", ".vbhtml": "VB.NET",
             ".vbs": "VBScript", ".asp": "classic ASP",
             **{e: "ASP.NET Web Forms" for e in (".aspx", ".ascx", ".master", ".asmx", ".ashx", ".asax", ".svc")}}


def _back_to_markup(f: Finding, moved: Dict[str, Dict[int, int]], sources) -> None:
    """Point a finding in a Vue, Svelte or JSP file at the file's own lines and text."""
    f.trace = [dataclasses.replace(s, line=moved.get(s.file, {}).get(s.line, s.line)) for s in f.trace]
    if f.file in moved:
        f.line = moved[f.file].get(f.line, f.line)
        lines = sources.get(f.file) or []
        f.snippet = lines[f.line - 1].strip() if 0 < f.line <= len(lines) else f.snippet


class _TreeSitterProjects:
    """One project per tree-sitter language, created when the scan meets its first file.
    Extra packs (--models) are validated up front, so a bad pack fails before the scan."""

    def __init__(self, opts: "ScanOptions"):
        self.opts = opts
        self.projects: Dict[str, object] = {}
        self.models: Dict[str, object] = {}
        if opts.models or not opts.builtin_models or not opts.codeql_models or opts.codeql_sources:
            for lang in TREE_SITTER_LANGS:
                self.models[lang] = self._load_model(lang)

    def _load_model(self, lang):
        if lang == "php":
            from .packs import php_model
            return php_model.load(self.opts.models, builtin=self.opts.builtin_models)
        if lang == "javascript":
            from .packs import js_model
            return js_model.load(self.opts.models, builtin=self.opts.builtin_models, codeql=self.opts.codeql_models,
                                 codeql_sources=self.opts.codeql_sources)
        from .packs import java_model
        return java_model.load(self.opts.models, builtin=self.opts.builtin_models,
                               language="java" if lang == "kotlin" else lang,
                               codeql=self.opts.codeql_models, codeql_sources=self.opts.codeql_sources)

    def get(self, ext: str):
        lang = EXT_LANG.get(ext)
        if lang is None or self.opts.secrets_only:
            return None
        if lang not in self.projects:
            if lang == "go":
                from .analyzers.go_taint import GoProject as P
                from .ir.lower_go import parser
            elif lang == "c":
                from .analyzers.c_taint import CProject as P
                from .ir.lower_c import parser
            elif lang == "ruby":
                from .analyzers.ruby_taint import RubyProject as P
                from .ir.lower_ruby import parser
            elif lang == "kotlin":
                from .analyzers.kotlin_taint import KotlinProject as P
                from .ir.lower_kotlin import parser
            elif lang == "java":
                from .analyzers.java_taint import JavaProject as P
                from .ir.lower_java import parser
            elif lang == "csharp":
                from .analyzers.csharp_taint import CSharpProject as P
                from .ir.lower_csharp import parser
            elif lang == "javascript":
                from .analyzers.js_taint import JSProject as P
                from .ir.lower_js import parser
            else:
                from .analyzers.php_taint import PHPProject as P
                from .ir.lower_php import parser
            parser()                                     # TreeSitterMissing: a broken install
            self.projects[lang] = P(self.models.get(lang), local_sources=self.opts.local_sources)
            self.projects[lang].param_sources = self.opts.param_sources
            self.projects[lang].global_statics = self.opts.coverage_rules
            if self.opts.record_unmodelled:
                self.projects[lang].unmodelled = []
            if self.opts.record_facts:
                self.projects[lang].stopped = {}
        return self.projects[lang]

    def values(self):
        return list(self.projects.values())


def parse_engines(specs: Iterable[str]) -> Dict[str, str]:
    """``["python=v1"]`` -> ``{"python": "v1"}``; raises ValueError on an unknown language or engine."""
    out: Dict[str, str] = {}
    for spec in specs:
        for part in spec.split(","):
            lang, sep, version = part.strip().partition("=")
            if not sep or lang not in ENGINES or version not in ENGINES[lang]:
                known = "; ".join(f"{k}={'|'.join(v)}" for k, v in ENGINES.items())
                raise ValueError(f"bad --engine value '{part.strip()}' (expected {known})")
            out[lang] = version
    return out


def compare_engines(root: str, opts: ScanOptions, engines: Dict[str, str]) -> dict:
    """Scan twice, with the default engines and with ``engines``, and diff the findings.

    Findings are matched on (rule, file, line), the same identity the golden snapshots use.
    """
    from dataclasses import replace
    base = scan(root, replace(opts, engines={}))
    new = scan(root, replace(opts, engines=dict(engines)))
    key = lambda f: (f.rule.id, f.file, f.line)
    a, b = {key(f): f for f in base.findings}, {key(f): f for f in new.findings}
    return {
        "engines": engines,
        "default": base, "selected": new,
        "only_default": [a[k] for k in sorted(set(a) - set(b))],
        "only_selected": [b[k] for k in sorted(set(b) - set(a))],
        "common": len(set(a) & set(b)),
    }


def language_of(path: str) -> Optional[str]:
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    if ext in (".py", ".pyw"):
        return "python"
    if ext in EXT_LANG:
        return EXT_LANG[ext]
    if ext in components.EXTS:
        return "component"
    if ext in NO_ENGINE:
        return NO_ENGINE[ext]
    if ext in SECRET_ONLY_EXT or name in SECRET_ONLY_NAMES or name.startswith(".env") or \
            config_analyzer.kind_of(path) or deps.is_manifest(path):
        return "config"
    if config_analyzer.is_backup_file(path):
        return "backup"
    return None


def _excluded(rel: str, patterns: Iterable[str]) -> bool:
    parts = rel.replace(os.sep, "/").split("/")
    for p in patterns:
        if fnmatch.fnmatch(rel, p) or any(fnmatch.fnmatch(part, p) for part in parts):
            return True
    return False


def discover(root: str, opts: ScanOptions) -> List[str]:
    keep = (lambda p: True) if opts.secrets_only else (lambda p: language_of(p) is not None)
    patterns = (DEFAULT_EXCLUDES if opts.include_default_excludes else []) + opts.excludes
    if os.path.isfile(root):
        return [root]
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = sorted(d for d in dirnames
                             if not _excluded(os.path.normpath(os.path.join(rel_dir, d)), patterns))
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.normpath(os.path.relpath(full, root))
            if not keep(full):
                continue
            if _excluded(rel, patterns) and not (deps.is_manifest(full) and
                                                 not _excluded(rel, [p for p in patterns if p not in LOCKFILE_PATTERNS])):
                continue
            if opts.only_files is not None and rel.replace(os.sep, "/") not in opts.only_files:
                continue
            out.append(full)
    return out


MINIFIED_NAMES = re.compile(r"(?:[.\-](?:min|bundle|chunk)|\.(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{8,})\.(?:m?js|cjs)$", re.I)
MINIFIED_LINE = 5000


# what a bundler writes at the top of its output, readable or not: the libraries inside are not this project's code
BUNDLED = re.compile(r"\bwebpackBootstrap\b|\b__webpack_modules__\b|\bwebpackUniversalModuleDefinition\b")


def minified(path: str, text: str) -> bool:
    """A minified or bundled script: named like one (app.min.js, main.3f9a1c2b.js), or a few very
    long lines. Its findings point at a build output nobody edits, and its nesting is what
    pushes the analysis past Python's recursion limit."""
    if MINIFIED_NAMES.search(path) or BUNDLED.search(text[:2000]):
        return True
    lines = text.count("\n") + 1
    if len(text) < MINIFIED_LINE:
        return False
    longest = max((len(l) for l in text.split("\n")), default=0)
    return longest > MINIFIED_LINE and len(text) / lines > 500


GENERATED_BYTES = 200_000
GENERATED = re.compile(r"@generated\b|\bwebpackChunk\w*|for license information please see|\bDO NOT EDIT\b|\b(?:auto(?:matically)?[- ]?)?generated (?:by|from|with|using)\b", re.I)


def generated(text: str) -> bool:
    """A large file a tool wrote: a parser's tables, protocol code, C compiled to JavaScript. Nobody edits it, and
    its tables and functions of ten thousand lines cost more time than the rest of the project."""
    return len(text) > GENERATED_BYTES and (GENERATED.search(text[:1500]) is not None or
                                            text.count("_emscripten_") >= 5)


def _binary(head: bytes) -> bool:
    """A few NUL bytes can appear in a text file (a comment listing characters); a binary
    file has many, or is mostly bytes that are not text."""
    if not head:
        return False
    nul = head.count(b"\x00")
    if nul > 4 or nul > len(head) // 100:
        return True
    if nul:
        ctrl = sum(1 for b in head if b < 32 and b not in (9, 10, 11, 12, 13, 27))
        return ctrl > len(head) // 10
    return False


def read_text(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")   # Windows tools often write UTF-16 config files
        except UnicodeDecodeError:
            return None
    if _binary(data[:8192]):
        return None
    return data.decode("utf-8", errors="replace")


def _unreadable_reason(path: str) -> Optional[str]:
    """Why read_text() returned None, for files worth reporting (binaries are not)."""
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return f"skipped: larger than {MAX_FILE_BYTES // 1024} KiB"
        with open(path, "rb") as fh:
            head = fh.read(2)
    except OSError as exc:
        return f"skipped: could not read ({exc.strerror or exc})"
    if head in (b"\xff\xfe", b"\xfe\xff"):
        return "skipped: invalid UTF-16"
    return None


def _is_suppressed(f: Finding, lines: List[str]) -> bool:
    for n in (f.line, f.line - 1):
        if 0 < n <= len(lines):
            m = SUPPRESS.search(lines[n - 1])
            if not m:
                continue
            ids = m.group("ids")
            if n == f.line - 1 and lines[n - 1].strip()[:2] not in ("#", "//", "/*", "--", "<!"):
                continue  # only a comment-only line above counts
            if not ids or not re.search(r"SAST-", ids, re.I):
                return True
            wanted = {i.strip().upper() for i in re.split(r"[,\s]+", ids) if i.strip()}
            if f.rule.id.upper() in wanted:
                return True
    return False


def load_baseline(path: str) -> Set[str]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    items = data.get("findings", data) if isinstance(data, dict) else data
    out = set()
    for i in items:
        if isinstance(i, dict):
            out.update(i[k] for k in ("fingerprint", "legacy_fingerprint") if k in i)
    return out


LOCAL_PACK = os.path.join(".opensast", "packs", "local.toml")


def scan(root: str, opts: Optional[ScanOptions] = None) -> ScanResult:
    """Scan a file or directory. The project's approved model entries (``.opensast/packs/local.toml``,
    written by ``opensast packs approve``) are loaded on top of the other packs."""
    opts = opts or ScanOptions()
    if opts.profile == "coverage" and not opts.secrets_only:
        return _scan_coverage(root, opts)
    return _scan_with_local_packs(root, opts)


COVERAGE_PACKS = os.path.join(os.path.dirname(__file__), "packs", "coverage")


def _scan_coverage(root: str, opts: ScanOptions) -> ScanResult:
    """The default scan, plus what a broader pass finds on top of it: local sources, CodeQL's
    sources, the coverage packs and tier = "coverage" rules. Those extra findings are marked
    ``extra["tier"] = "coverage"`` at low confidence; triage is expected to filter them."""
    from dataclasses import replace
    strict = _scan_with_local_packs(root, replace(opts, profile="default", coverage_rules=False))
    broad = _scan_with_local_packs(root, replace(
        opts, profile="default", coverage_rules=True, local_sources=True, codeql_sources=True, param_sources=True,
        models=list(opts.models) + [COVERAGE_PACKS], min_confidence=Confidence.LOW))
    known = {(f.rule.id, f.file, f.line) for f in strict.findings}
    extra = []
    for f in broad.findings:
        if (f.rule.id, f.file, f.line) in known or Confidence.LOW < opts.min_confidence:
            continue
        f.confidence = Confidence.LOW
        f.extra["tier"] = "coverage"
        extra.append(f)
    strict.findings = sorted(strict.findings + extra, key=lambda f: (-int(f.severity), -int(f.potential), f.file, f.line, f.rule.id))
    strict.duration += broad.duration
    strict.errors += [e for e in broad.errors if e not in strict.errors]
    return strict


def _scan_with_local_packs(root: str, opts: ScanOptions) -> ScanResult:
    base = os.path.abspath(root) if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    local = os.path.join(base, LOCAL_PACK)
    if not opts.local_packs or opts.secrets_only or not os.path.isfile(local):
        return _scan(root, opts)
    import shutil
    import tempfile
    from dataclasses import replace
    from .triage import proposals
    tmp = tempfile.mkdtemp(prefix="opensast-local-")
    try:
        extra = proposals.write_pack_files(proposals.load(local), tmp)
        return _scan(root, replace(opts, models=list(opts.models) + extra) if extra else opts)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _scan(root: str, opts: ScanOptions) -> ScanResult:
    start = time.time()
    prog = progress.current()
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    prog.phase("discovering files")
    files = discover(root, opts)
    prog.note(f"{len(files):,} file(s) to scan in {root}")
    errors: List[dict] = []
    by_lang: Dict[str, int] = {}
    raw: List[Finding] = []
    sources: Dict[str, List[str]] = {}

    model = None
    if opts.models or not opts.builtin_models:
        from . import packs
        model = packs.load(opts.models, builtin=opts.builtin_models)   # raises ModelError on a bad pack
    project = PythonProject(local_sources=opts.local_sources, engine=opts.engines.get("python", ENGINES["python"][0]),
                            model=model)
    if opts.record_unmodelled:
        project.unmodelled = []
    if opts.record_facts:
        project.stopped = {}
    project.param_sources = opts.param_sources
    typed = _TreeSitterProjects(opts)                  # tree-sitter engines, by file extension
    found_secrets: List[secrets.Located] = []
    route_src: Dict[str, str] = {}
    route_cfg: Dict[str, str] = {}
    not_analysed: Dict[str, List[str]] = {}
    component_lines: Dict[str, Dict[int, int]] = {}
    prog.phase("reading and parsing files", len(files), "files")
    for full in files:
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        prog.step(rel)
        t_file = time.monotonic()
        text = read_text(full)
        if text is None:
            reason = _unreadable_reason(full)
            if reason:
                errors.append({"file": rel, "error": reason, "kind": "skipped"})
            continue
        lang = language_of(full) or "other"
        by_lang[lang] = by_lang.get(lang, 0) + 1
        sources[rel] = source_lines(text)
        if opts.routes and not opts.secrets_only and routes_mod.wanted(rel, text):
            (route_cfg if lang == "config" else route_src)[rel] = text
        try:
            if opts.secrets_only:
                pass
            elif lang not in ("config", "backup", "other") and not opts.include_minified and generated(text):
                errors.append({"file": rel, "error": "skipped: large file written by a generator "
                               "(secrets still checked; --include-minified to analyse it)", "kind": "skipped"})
            elif lang == "python":
                project.add_file(rel, text)
            elif lang == "config":
                raw.extend(config_analyzer.analyze(rel, without_blobs(text)))
                if full.lower().endswith(".properties") and typed.get(".java") is not None:
                    typed.get(".java").add_properties(rel, text)   # Properties.getProperty("k") is a constant
                if deps.is_manifest(full):
                    raw.extend(deps.analyze(rel, text, opts.osv, errors))
            elif lang == "backup":
                r = rules.get("SAST-CONF-006")
                raw.append(Finding(r, rel, 1, 1, f"{os.path.basename(rel)} looks like a backup copy of a source or config "
                                   "file; web servers often serve it as plain text.", "", r.severity, Confidence.HIGH))
            elif lang == "javascript" and not opts.include_minified and minified(rel, text):
                errors.append({"file": rel, "error": "skipped: minified or bundled JavaScript "
                               "(secrets still checked; --include-minified to analyse it)", "kind": "skipped"})
            elif os.path.splitext(full)[1].lower() in components.EXTS:
                part = components.convert(rel, text)         # Vue, Svelte and JSP: read by the JavaScript and Java engines
                if part is not None:
                    component_lines[rel] = part.lines
                    host = ".java" if full.lower().endswith((".jsp", ".jspx")) else ".ts"
                    found = GenericAnalyzer(BY_EXTENSION[host]).analyze(rel, without_blobs(part.code))
                    ts = typed.get(host)
                    if ts is not None:
                        ts.add_file(rel, part.code)
                        found = [f for f in found if f.rule.id not in ts.replaces]
                    raw.extend(found)
            elif os.path.splitext(full)[1].lower() in NO_ENGINE:
                not_analysed.setdefault(lang, []).append(rel)
            elif lang != "other":
                ext = os.path.splitext(full)[1].lower()
                found = GenericAnalyzer(BY_EXTENSION.get(ext) or BY_EXTENSION["." + lang]).analyze(rel, without_blobs(text))
                ts = typed.get(ext) if not full.lower().endswith(".d.ts") else None
                if ts is not None:
                    # the engine does the taint tracking; `found` has the pattern rules (weak
                    # crypto, java.util.Random, cookie flags, ...)
                    ts.add_file(rel, text)
                    keep = getattr(ts, "KEEP_PATTERNS", False)  # Ruby: even for rules the engine tracks
                    found = [f for f in found if keep or f.rule.id not in ts.replaces]
                    found += built_calls.find(rel, text, BY_EXTENSION.get(ext) or BY_EXTENSION["." + lang])
                raw.extend(found)
            if not opts.secrets_only and os.path.splitext(full)[1].lower() in inline_scripts.EXTS:
                js = inline_scripts.extract(text)            # DOM flows in the page's own <script> blocks
                jsp = typed.get(".js") if js else None
                if jsp is not None:
                    jsp.add_file(rel, js)
            if not opts.secrets_only:                     # auth, session, CSRF and SAML checks (auth_patterns.py)
                raw.extend(auth_patterns.findings(rel, without_blobs(text), sources[rel], coverage=opts.coverage_rules))
            if (opts.scan_secrets or opts.secrets_only) and os.path.basename(full).lower() not in SECRET_SKIP_NAMES:
                # Python's keyword=value secrets are found more precisely on the AST
                found_secrets.extend(secrets.scan_text(rel, text, opts.detectors,
                                                       generic=(lang != "python" or opts.secrets_only),
                                                       bare_values=(lang in ("config", "other", "backup"))))
        except TreeSitterMissing:   # a broken install: stop with the reinstall hint
            raise
        except Exception as exc:  # one bad file must not abort the scan
            errors.append({"file": rel, "error": f"{lang} analysis failed: {type(exc).__name__}: {exc}",
                           "kind": "error"})
        if prog.active and time.monotonic() - t_file >= progress.SLOW_FILE_SECONDS:
            prog.note(f"slow file: {rel} took {time.monotonic() - t_file:.1f}s", level="debug")
    prog.phase("secrets: verifying matches with their providers" if opts.verify_secrets else "secrets: checking matches")
    try:
        raw.extend(secrets.finalize(found_secrets, opts.verify_secrets))
    except Exception as exc:
        errors.append({"file": "<secrets>", "error": f"secret finalisation failed: {type(exc).__name__}: {exc}",
                       "kind": "error"})
    try:
        raw.extend(project.analyze())
    except RecursionError:
        errors.append({"file": "<python>", "error": "recursion limit hit during Python analysis", "kind": "error"})
    except Exception as exc:  # keep the findings of every other analyzer
        errors.append({"file": "<python>", "error": f"Python project analysis failed: {type(exc).__name__}: {exc}",
                       "kind": "error"})
    for name, paths in sorted(not_analysed.items()):
        errors.append({"file": paths[0] + (f" and {len(paths) - 1} more" if len(paths) > 1 else ""), "kind": "skipped",
                       "error": f"not analysed: OpenSAST has no engine for {name} "
                                f"({len(paths)} file{'s' if len(paths) > 1 else ''}; secrets were still checked)"})
    inventory = None
    if route_src:
        prog.phase(f"routes: inventory and access-control checks ({len(route_src):,} files)")
        try:
            inventory = routes_mod.build(route_src, route_cfg,
                                         routes_mod.app_roots(os.path.relpath(f, base).replace(os.sep, "/") for f in files))
            raw.extend(routes_mod.check(inventory, sources))
        except RecursionError:
            errors.append({"file": "<routes>", "error": "recursion limit hit while listing routes", "kind": "error"})
        except Exception as exc:
            errors.append({"file": "<routes>", "error": f"route inventory failed: {type(exc).__name__}: {exc}",
                           "kind": "error"})
    route_src.clear()
    for ts in typed.values():
        name = ts.LANG
        try:
            raw.extend(ts.analyze())
        except RecursionError:
            errors.append({"file": f"<{name}>", "error": f"recursion limit hit during {name} analysis", "kind": "error"})
        except Exception as exc:
            errors.append({"file": f"<{name}>", "error": f"{name} project analysis failed: {type(exc).__name__}: {exc}",
                           "kind": "error"})
        errors.extend({"file": f, "error": e, "kind": "skipped"} for f, e in ts.errors)
        errors.extend({"file": f, "error": e, "kind": "error"} for f, e in ts.crashes)
    errors.extend({"file": f, "error": e, "kind": "skipped"} for f, e in project.errors)
    errors.extend({"file": f, "error": e, "kind": "error"} for f, e in project.crashes)

    for f in raw:
        if f.file in component_lines or any(s.file in component_lines for s in f.trace):
            _back_to_markup(f, component_lines, sources)
    prog.phase(f"filtering and de-duplicating findings ({len(raw):,} raw)")
    raw = deps.apply_locks(raw, base)
    result = _finish(root, raw, sources, opts, len(files), by_lang, errors, start)
    for e in errors:
        prog.note(f"{e.get('kind', 'error')}: {e['file']}: {e['error']}", level="debug")
    prog.note(f"scan: {len(result.findings):,} finding(s) in {result.files_scanned:,} file(s), "
              f"{sum(1 for e in errors if e.get('kind') == 'error')} error(s)")
    result.routes = inventory
    if opts.record_unmodelled:
        result.unmodelled = list(project.unmodelled or [])
        for ts in typed.values():
            result.unmodelled.extend(getattr(ts, "unmodelled", None) or [])
    if opts.record_facts:
        from . import facts as facts_mod
        try:
            result.facts = facts_mod.collect(project, typed.values(), result.findings)
        except Exception as exc:  # the tools fall back to name search
            result.errors.append({"file": "<facts>", "error": f"engine facts failed: {type(exc).__name__}: {exc}",
                                  "kind": "error"})
    return result


def scan_git_history(target: str, opts: Optional[ScanOptions] = None, branch: Optional[str] = None,
                     since_commit: Optional[str] = None, max_depth: Optional[int] = None) -> ScanResult:
    """Secrets in every commit of a local or remote git repository."""
    opts = opts or ScanOptions()
    start = time.time()
    errors: List[dict] = []
    progress.current().phase(f"secrets: scanning the git history of {target}")
    try:
        found, stats = secrets.scan_git(target, opts.detectors, branch, since_commit, max_depth)
    except (RuntimeError, OSError) as exc:
        found, stats = [], {"commits": 0, "chunks": 0}
        errors.append({"file": target, "error": str(exc)})
    patterns = (DEFAULT_EXCLUDES if opts.include_default_excludes else []) + opts.excludes
    found = [loc for loc in found if not _excluded(loc.file, patterns)]
    raw = secrets.finalize(found, opts.verify_secrets)
    # inline suppressions are read from the line as it was committed
    sources = {}
    for loc, f in zip(found, raw):
        sources.setdefault(f.file, {})[f.line] = loc.snippet
    line_maps = {k: [v.get(i, "") for i in range(1, max(v) + 1)] for k, v in sources.items()}
    root = target if secrets.gitsrc.is_remote(target) else os.path.abspath(target)
    result = _finish(root, raw, line_maps, opts, stats["chunks"], {"git commits": stats["commits"]}, errors, start)
    return result


def _finish(root, raw, sources, opts, files_scanned, by_lang, errors, start) -> ScanResult:
    findings = _triage(raw, sources, opts)
    _assign_identity(findings, sources)
    if opts.secret_results is not None:
        findings = [f for f in findings if f.rule.category != "secrets"
                    or f.extra.get("verification", "not_checked") in opts.secret_results]
    suppressed = sum(1 for f in findings if f.suppressed)
    baselined = 0
    if opts.baseline:
        known = load_baseline(opts.baseline)
        kept = [f for f in findings if f.fingerprint() not in known and f.legacy_fingerprint() not in known]
        baselined = len(findings) - len(kept)
        findings = kept
    if not opts.show_suppressed:
        findings = [f for f in findings if not f.suppressed]
    return ScanResult(root, findings, files_scanned, by_lang, errors, time.time() - start, suppressed, baselined)


def _assign_identity(findings: List[Finding], sources: Dict[str, List[str]]):
    """Set each finding's enclosing scope and occurrence number, the inputs of fingerprint()."""
    seen: Dict[tuple, int] = {}
    for f in sorted(findings, key=lambda f: (f.file, f.line, f.column, f.rule.id)):
        f.scope = enclosing_scope(sources.get(f.file, []), f.line)
        key = (f.rule.id, f.scope, " ".join(f.snippet.split()), f.extra.get("secret_hash", ""))
        f.occurrence = seen.get(key, 0)
        seen[key] = f.occurrence + 1


_HQL_SINK = re.compile(r"\b(?:Hibernate Session|EntityManager|QueryProducer|Session)\."
                       r"create(?:Query|SelectionQuery|MutationQuery)\(\)")


_CI_FILE = re.compile(r"(?:^|/)(?:\.github/workflows|\.circleci|\.gitlab)/|(?:^|/)(?:\.gitlab-ci|\.travis|azure-pipelines|"
                      r"bitbucket-pipelines|\.drone|appveyor)\.ya?ml$", re.I)


_COMMENT_LINE = re.compile(r"\s*(?://|\*|/\*|<!--)")


def _demote_sample_secret(f: Finding) -> None:
    """A password or key matched by its name in tests, samples, documentation or a commented-out line
    is listed, but at LOW: it is seldom a live credential and should not fail a build. A provider's
    token (SAST-SECRET-002) keeps its severity everywhere."""
    path = f.file.replace("\\", "/")
    if f.extra.get("detector") == "Stripe webhook secret" and _TEST_CODE.search(path) and f.extra.get("verification") != "verified":
        f.severity, f.confidence = Severity.LOW, Confidence.LOW  # it signs a test's own messages; it opens no account
        f.message = f"{f.message} Rated LOW: a signing secret in a test."
        return
    if f.rule.id not in ("SAST-SECRET-001", "SAST-SECRET-004") or f.extra.get("verification") == "verified":
        return
    why = "in a commented-out line" if f.extra.get("commented") or _COMMENT_LINE.match(f.snippet) else \
        "in test, sample or documentation code" if NON_PRODUCTION_PATH.search(path) else \
        "the value asks to be replaced" if f.rule.id == "SAST-SECRET-001" and \
        (f.extra.get("fill_in") or "masked" not in f.extra and any(secrets.FILL_IN.search(m.group(2)) for m in _QUOTED.finditer(f.snippet))) else \
        "a development database on this machine" if f.extra.get("own_machine") else \
        "a throw-away database in CI" if _CI_FILE.search(path) and \
        (f.rule.id == "SAST-SECRET-004" or re.search(r"@(?:localhost|127\.0\.0\.1)\b", f.snippet)) else ""
    if why:
        f.severity, f.confidence = Severity.LOW, Confidence.LOW
        f.message = f"{f.message} Rated LOW: {why}."


# Code that never runs in production: test folders and files as each language names them, and development settings.
_TEST_CODE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|testdata|fixtures|__mocks__|e2e|cypress|[\w.\-]*(?:Tests?|\.tests?))/|"
    r"(?:^|/)(?:test_[^/]*\.py|tests\.py|conftest\.py|[^/]+_(?:test|spec)\.(?:go|py|rb|exs?)|[^/]+\.(?:test|spec|e2e)\.\w+|"
    r"[^/]*[a-z0-9]Tests?\.(?:java|kt|cs|php))$|"
    r"(?:^|/)config/environments/(?:test|development)\.\w+$|(?:^|/)appsettings\.Development\.json$")


_EXAMPLE_CODE = re.compile(r"(?:^|/)(?:_?examples?|samples?|demos?)/", re.I)


# ``x = parse(x)`` enters a function and comes back. A value that comes back out of functions it never entered was mixed there with
# what other callers put in (a cache, a shared object), and has usually lost its connection to the client. Of 40 judged findings with
# such a return none was real, of 189 without one 16 were (26 December 2026). One or two are also how helpers that read the
# request look, so only three or more hide a finding.
UNMATCHED_RETURNS = 3
_ENTERED = re.compile(r"passed as '.*' to (.+)\(\)$")
_CAME_BACK = re.compile(r"returned from (.+)\(\)$")


def _doubt_wandering_flows(f: Finding) -> None:
    if f.rule.category == "secrets":
        return
    entered: Dict[str, int] = {}
    returns = unmatched = 0
    for s in f.trace:
        m = _ENTERED.match(s.message)
        if m:
            entered[m.group(1)] = entered.get(m.group(1), 0) + 1
            continue
        m = _CAME_BACK.match(s.message)
        if m:
            returns += 1
            if entered.get(m.group(1)):
                entered[m.group(1)] -= 1
            else:
                unmatched += 1
    if returns >= 2:
        f.confidence = Confidence.LOW
    if unmatched >= UNMATCHED_RETURNS:
        f.extra["tier"] = "coverage"


def _rate_one_segment(f: Finding) -> None:
    """A part of the URL that cannot hold a slash can at worst be ``..``: one folder up, not any file."""
    if f.rule.id == "SAST-PATH-001" and f.trace and f.trace[0].message.endswith(ONE_SEGMENT) and f.severity > Severity.MEDIUM:
        f.severity = Severity.MEDIUM
        f.message = f"{f.message} Rated MEDIUM: the value is one part of the URL and cannot contain a slash, so at worst it is '..'."


def _demote_test_code(f: Finding) -> None:
    """A weakness in a test, or in the settings of the test environment, is listed at LOW: nobody can reach it. A provider's
    token and a private key keep their severity, because they work wherever they are written."""
    if f.rule.category != "secrets" and f.severity > Severity.LOW and _TEST_CODE.search(f.file.replace("\\", "/")):
        f.severity = Severity.LOW
        f.message = f"{f.message} Rated LOW: test or development code."
    elif f.rule.category != "secrets" and f.severity > Severity.MEDIUM and _EXAMPLE_CODE.search(f.file.replace("\\", "/")):
        f.severity = Severity.MEDIUM                          # people copy examples, but nobody deploys them
        f.message = f"{f.message} Rated MEDIUM: example code."


# A fast hash is a weakness where it protects something. Naming a lock file or checking a download is not that.
_PROTECTS = re.compile(r"passw|passphrase|\bpwd|secret|token|sign|hmac|\bmac\b|verif|certif|auth|\bsalt|\bpin\b|\botp\b|session|"
                       r"credential|licen[cs]e|(?:api|private|encryption|secret)_?key|crypt(?!o\b|o[./'\"])|user|email|card|ssn", re.I)
_OPT_IN = re.compile(r"\bif\b[^\n]*(?:skip|insecure|trust|verify|self_?signed|allow|no_?tls|disable)", re.I)
_NO_LINE_BREAKS = (".go", ".cs", ".php", ".phtml", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")


def _protects_something(f: Finding, sources: Dict[str, List[str]], near: str, cache: dict) -> bool:
    """Whether the hash guards a password, token or signature, as far as names tell: near the call, or, for a helper such as
    ``Md5Sum(text)``, where the project calls it. A hash helper that nothing calls stays undecided, so it counts."""
    scope = enclosing_scope(sources.get(f.file, []), f.line)
    if _PROTECTS.search(near) or _PROTECTS.search(scope):
        return True
    if not scope:
        return False
    if scope not in cache:
        call = re.compile(rf"(?<!func )(?<!def )(?<!function )\b{re.escape(scope)}\s*\(")
        ext = os.path.splitext(f.file)[1]
        uses = [ln for name, lines in sources.items() if name.endswith(ext) for ln in lines if scope in ln and call.search(ln)]
        uses = [ln for ln in uses if not re.search(rf"\b(?:public|private|protected|static|internal)\b[^=(]*\b{re.escape(scope)}", ln)]
        cache[scope] = any(map(_PROTECTS.search, uses)) if uses else bool(re.search(r"(?i)md5|sha_?1|hash|digest", scope))
    return cache[scope]


def _rate_by_context(f: Finding, sources: Dict[str, List[str]], cache: dict) -> None:
    """Severity from what the lines around the finding show."""
    lines = sources.get(f.file, [])
    rule, near = f.rule.id, "\n".join(lines[max(0, f.line - 4):f.line + 3])
    if f.severity <= Severity.LOW:
        return
    if rule == "SAST-CRYPTO-001" and lines and not _protects_something(f, sources, near, cache):
        f.severity = Severity.LOW
        f.message += " Rated LOW: nothing around it says that the hash protects anything."
    elif rule == "SAST-CRYPTO-004" and f.severity > Severity.MEDIUM and \
            _OPT_IN.search("\n".join(lines[max(0, f.line - 4):f.line])):
        f.severity = Severity.MEDIUM
        f.message += " Rated MEDIUM: only when a setting asks for it."
    elif rule == "SAST-CRLF-001" and f.trace and f.file.lower().endswith(_NO_LINE_BREAKS):
        # net/http replaces them, PHP's header(), Node's setHeader() and ASP.NET (Core) refuse or encode them
        f.severity = Severity.LOW
        f.message += " Rated LOW: this platform does not send line breaks in a header, so only the value can be chosen."


def _refine_rule(f: Finding) -> None:
    """A finding of a general rule whose sink says it is a more specific weakness."""
    if f.rule.id == "SAST-SQLI-001" and f.trace and _HQL_SINK.search(f.trace[-1].message):
        f.rule = rules.get("SAST-SQLI-003")


def _triage(raw: List[Finding], sources: Dict[str, List[str]], opts: ScanOptions) -> List[Finding]:
    helpers: dict = {}
    for f in raw:
        _refine_rule(f)
        _demote_sample_secret(f)
        _demote_test_code(f)
        _doubt_wandering_flows(f)
        _rate_one_segment(f)
        _rate_by_context(f, sources, helpers)
        record.settle(f)
    # 1. de-duplicate: keep the most confident finding per (rule, file, line)
    best: Dict[tuple, Finding] = {}
    for f in raw:
        key = (f.rule.id, f.file, f.line)
        if key not in best or (f.confidence, len(f.trace)) > (best[key].confidence, len(best[key].trace)):
            best[key] = f
    findings = list(best.values())

    # 2. drop pattern findings already explained by a taint finding on the same line
    present = {(f.rule.id, f.file, f.line) for f in findings}
    findings = [f for f in findings
                if not (f.rule.id in REDUNDANT_WITH and
                        (REDUNDANT_WITH[f.rule.id], f.file, f.line) in present)]

    # 3. filters
    out = []
    for f in findings:
        if (f.rule.tier == "coverage" or f.extra.get("tier") == "coverage") and not opts.coverage_rules:
            continue
        if opts.enabled_rules and f.rule.id not in opts.enabled_rules and f.rule.name not in opts.enabled_rules:
            continue
        if f.rule.id in opts.disabled_rules or f.rule.name in opts.disabled_rules:
            continue
        if f.severity < opts.min_severity or f.confidence < opts.min_confidence:
            continue
        if opts.owasp is not None and not rules.owasp_matches(f.rule, opts.owasp):
            continue
        if opts.cwes is not None and not set(f.rule.all_cwes) & opts.cwes:
            continue
        if opts.checklist is not None and not checklists.matches(f.rule.checklist, opts.checklist):
            continue
        f.suppressed = _is_suppressed(f, sources.get(f.file, []))
        if f.rule.category == "secrets":
            # never echo a credential into a report that may be uploaded to CI
            f.snippet = _QUOTED.sub(lambda m: m.group(1) + secrets.mask(m.group(2)) + m.group(1)
                                    if "*" not in m.group(2) else m.group(0), f.snippet)
        out.append(f)
    out.sort(key=lambda f: (-int(f.severity), -int(f.potential), f.file, f.line, f.rule.id))
    return out
