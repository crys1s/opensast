"""CWE and OWASP coverage: which CWEs each language pack can report, compared with the
Mend SAST CWE list (https://docs.mend.io/platform/latest/sast-cwe-list, fetched 2026-11-10).

The coverage is computed from the model packs and pattern rules themselves, so it stays true as rules change:
a CWE counts as covered for a language when at least one sink, pattern or check of that
language (or a cross-language check such as secrets, dependencies or config files) reports
a rule whose CWE list contains it.
"""
from __future__ import annotations

import inspect
import re
from typing import Dict, List, Set

from . import rules
from .analyzers import (c_taint, config_analyzer, csharp_taint, go_taint, js_taint, languages, php_taint,
                        python_analyzer, python_rules, ruby_taint)
from .packs import java_model, js_model, php_model

# Mend language names -> our report columns.
#   J  Java/Groovy/Kotlin (incl. Android)   CS C#/Xamarin   VB VB.Net   ASP ASP Classic/VBScript
_COLUMN_OF = {"P": "python", "C": "c/c++", "J": "java", "CS": "csharp", "X": "xamarin", "VB": "vb.net", "ASP": "aspx",
              "JS": "javascript", "TS": "typescript", "GO": "go", "PHP": "php", "RB": "ruby", "RS": "rust"}
# Rust, VB.NET and ASP.NET pages have no column: only the retired regex engine analysed them
COLUMNS = ["python", "c/c++", "java", "csharp", "javascript", "typescript", "go", "php", "ruby"]

# CWE -> (name, Mend languages). Kotlin, Groovy and Android Java are folded into J; X is
# Xamarin (C# on mobile), which counts for the csharp column only. Languages OpenSAST does not parse (ABAP, Apex, COBOL, ColdFusion, PL/SQL, R, Swift,
# Objective-C) are left out. ASP.NET pages (.aspx) use C# or VB, so the aspx column also
# requires the C# and VB.Net CWEs.
MEND: Dict[int, tuple] = {
    15: ("External Control of System or Configuration Setting", "J"),
    16: ("Configuration", "J X"),
    20: ("Improper Input Validation (incl. Mail Relay, Memcache Injection)", "ASP CS GO J JS TS PHP P VB"),
    22: ("Path Traversal", "ASP CS C GO J JS PHP P RB RS TS VB"),
    59: ("Link Following", "RB"),
    73: ("External Control of File Name or Path", "ASP CS GO J PHP RB VB"),
    74: ("Injection", "J"),
    78: ("OS Command Injection", "ASP CS C GO J JS PHP P RB RS TS VB"),
    79: ("Cross-site Scripting", "ASP CS GO J JS PHP P RB TS VB"),
    89: ("SQL Injection", "J ASP CS C GO JS PHP P RB RS TS VB"),
    90: ("LDAP Injection", "CS C GO J JS TS PHP P RB RS VB"),
    94: ("Code Injection", "J ASP CS JS PHP P RB TS VB"),
    98: ("PHP Remote File Inclusion", "PHP"),
    113: ("HTTP Response Splitting", "ASP CS GO J JS PHP P RB TS VB"),
    114: ("Process Control", "C"),
    117: ("Improper Output Neutralization for Logs", "ASP CS GO J JS P TS VB"),
    121: ("Stack-based Buffer Overflow", "C"),
    125: ("Out-of-bounds Read", "C"),
    134: ("Use of Externally-Controlled Format String", "C J TS"),
    190: ("Integer Overflow or Wraparound", "C"),
    191: ("Integer Underflow", "C"),
    200: ("Exposure of Sensitive Information", "J TS X"),
    208: ("Observable Timing Discrepancy", "J"),
    209: ("Information Exposure Through an Error Message", "J CS TS PHP P VB"),
    242: ("Use of Inherently Dangerous Function", "C JS TS"),
    244: ("Heap Inspection", "J CS C GO P RB VB"),
    250: ("Execution with Unnecessary Privileges", "X"),
    256: ("Plaintext Storage of a Password", "J"),
    260: ("Password in Configuration File", ""),
    284: ("Unsafe Permission Check", "J"),
    295: ("Improper Certificate Validation", "J GO TS P X"),
    297: ("Improper Validation of Certificate with Host Mismatch", "J"),
    312: ("Cleartext Storage of Sensitive Information", "J TS X"),
    319: ("Cleartext Transmission of Sensitive Information", "J CS GO TS"),
    321: ("Use of Hard-coded Cryptographic Key", "RB"),
    322: ("Key Exchange without Entity Authentication", "GO"),
    325: ("Missing Cryptographic Step", "J"),
    326: ("Inadequate Encryption Strength", "J CS GO PHP VB"),
    327: ("Use of a Broken or Risky Cryptographic Algorithm", "J TS P"),
    328: ("Use of Weak Hash", "J TS P"),
    335: ("Incorrect Usage of Seeds in PRNG", "J"),
    338: ("Use of Cryptographically Weak PRNG", "ASP J CS GO JS PHP TS VB"),
    346: ("Origin Validation Error", "TS"),
    347: ("Improper Verification of Cryptographic Signature", "J TS"),
    352: ("Cross-Site Request Forgery", "J"),
    367: ("Time-of-check Time-of-use Race Condition", "C"),
    369: ("Divide By Zero", "C"),
    377: ("Insecure Temporary File", "GO P"),
    384: ("Session Fixation", "PHP"),
    400: ("Uncontrolled Resource Consumption", "CS GO J JS PHP P TS VB"),
    415: ("Double Free", "C"),
    416: ("Use After Free", "C"),
    434: ("Unrestricted Upload of File with Dangerous Type", "ASP CS GO J TS PHP RB VB"),
    470: ("Unsafe Reflection", "J"),
    472: ("External Control of Assumed-Immutable Web Parameter", "ASP CS GO J PHP P VB"),
    489: ("Active Debug Code", "X"),
    497: ("Exposure of System Data", "J"),
    501: ("Trust Boundary Violation", "CS J VB"),
    502: ("Deserialization of Untrusted Data", "CS J TS PHP P VB"),
    530: ("Exposure of Backup File", "ASP CS J PHP RB VB"),
    532: ("Insertion of Sensitive Information into Log File", "J"),
    598: ("Use of GET Request Method With Sensitive Query Strings", "TS"),
    601: ("Open Redirect", "ASP CS GO J JS PHP P RS TS VB"),
    611: ("XML External Entity Reference", "CS J JS TS PHP P VB"),
    614: ("Sensitive Cookie Without 'Secure' Attribute", "CS TS P"),
    643: ("XPath Injection", "ASP CS GO J TS PHP P RS VB"),
    676: ("Use of Potentially Dangerous Function", "ASP J CS C GO JS PHP P RB RS TS VB"),
    732: ("Incorrect Permission Assignment for Critical Resource", "GO P"),
    749: ("Exposed Dangerous Method or Function", "J X"),
    776: ("XML Entity Expansion", "TS"),
    780: ("Use of RSA Algorithm without OAEP", "J"),
    787: ("Out-of-bounds Write", "C"),
    789: ("Uncontrolled Memory Allocation", "C"),
    798: ("Use of Hard-coded Credentials", "J CS GO JS PHP P RB TS VB"),
    915: ("Mass Assignment", "RB"),
    916: ("Use of Password Hash With Insufficient Computational Effort", "CS GO J RB VB"),
    917: ("Expression Language Injection", "J"),
    918: ("Server-Side Request Forgery", "ASP CS GO J JS TS PHP P RS VB"),
    926: ("Improper Export of Android Application Components", "J X"),
    941: ("Incorrectly Specified Destination in a Communication Channel", "ASP CS J PHP P VB"),
    943: ("NoSQL Injection", "JS P TS"),
    1004: ("Sensitive Cookie Without 'HttpOnly' Flag", "CS J TS PHP RB VB"),
    1104: ("Use of Unmaintained Third Party Components", "X"),
    1204: ("Generation of Weak Initialization Vector", "J"),
    1327: ("Binding to an Unrestricted IP Address", "GO"),
    1333: ("Inefficient Regular Expression Complexity", "CS TS P"),
    1336: ("Template Injection", "CS P"),
}


def required(column: str) -> Set[int]:
    out = set()
    for cwe, (_, langs) in MEND.items():
        cols = {_COLUMN_OF[x] for x in langs.split()}
        if column == "csharp" and cols & {"csharp", "xamarin"}:
            out.add(cwe)
        elif column in cols:
            out.add(cwe)
    return out


# ----------------------------------------------------------------------------------------------

def _spec_rules(spec, model, *engines) -> Set[str]:
    """Pattern rules, the rules of the packs' sinks and value checks, and those the engine's code names."""
    ids = {p.rule_id for p in spec.patterns}
    cats = {s.category for sinks in model.sinks.values() for s in sinks} | {s.category for s in model.name_sinks}
    ids |= {c.rule for checks in model.value_checks.values() for c in checks}
    for m in engines:
        src = inspect.getsource(m)
        ids |= {i for i in re.findall(r'"(SAST-[A-Z]+-\d{3})"', src) if i in {r.id for r in rules._RULES}}
        cats |= set(re.findall(r'sink_reached\(\w+, "(\w+)"', src))
    return ids | {rules.TAINT_RULE_FOR[c] for c in cats if c in rules.TAINT_RULE_FOR}


def _python_rules() -> Set[str]:
    ids = set(re.findall(r"SAST-[A-Z]+-\d{3}", inspect.getsource(python_analyzer)))
    ids |= {rules.TAINT_RULE_FOR[s.category] for s in python_rules.SINKS if s.category in rules.TAINT_RULE_FOR}
    return ids


def _config_rules(*kinds) -> Set[str]:
    out = set()
    for k in kinds:
        out |= {c[1] for c in config_analyzer.CHECKS[k]}
    return out


# Reported for every language: secrets, dependencies, backup files, Docker/CI/HTML/YAML checks.
_GLOBAL = {"SAST-SECRET-001", "SAST-SECRET-002", "SAST-SECRET-003", "SAST-DEP-001", "SAST-DEP-002", "SAST-DEP-003",
           "SAST-CONF-006", "SAST-PRIV-001", "SAST-INTEG-001", "SAST-INTEG-002", "SAST-INTEG-003"}


def rules_for(column: str) -> Set[str]:
    g = _GLOBAL | _config_rules("html")
    web = _config_rules("webconfig")
    java, js = java_model.default, js_model.default()
    by_col = {
        "python": lambda: _python_rules(),
        "c/c++": lambda: _spec_rules(languages.C_CPP, java("c"), c_taint),
        "java": lambda: _spec_rules(languages.JAVA, java("java")) | _config_rules("spring", "android"),
        "csharp": lambda: _spec_rules(languages.CSHARP, java("csharp"), csharp_taint) | web | _config_rules("android"),
        "javascript": lambda: _spec_rules(languages.JAVASCRIPT, js, js_taint),
        "typescript": lambda: _spec_rules(languages.JAVASCRIPT, js, js_taint),
        "go": lambda: _spec_rules(languages.GO, java("go"), go_taint),
        "php": lambda: _spec_rules(languages.PHP, php_model.default(), php_taint) | _config_rules("phpini"),
        "ruby": lambda: _spec_rules(languages.RUBY, java("ruby"), ruby_taint),
    }
    return by_col[column]() | g


def cwes_for(column: str) -> Set[int]:
    out = set()
    for rid in rules_for(column):
        out |= set(rules.get(rid).all_cwes)
    return out


def report() -> dict:
    cols = {}
    for col in COLUMNS:
        need, have = required(col), cwes_for(col)
        cols[col] = {"required": sorted(need), "covered": sorted(need & have), "missing": sorted(need - have),
                     "extra": sorted(have - need)}
    rows = []
    for cwe, (name, _) in sorted(MEND.items()):
        cells = {}
        for col in COLUMNS:
            if cwe in cols[col]["covered"]:
                cells[col] = "yes"
            elif cwe in cols[col]["missing"]:
                cells[col] = "no"
            else:
                cells[col] = "yes*" if cwe in cwes_for(col) else "-"
        rules_ = sorted({r.id for r in rules.by_cwe().get(cwe, [])})
        rows.append({"cwe": f"CWE-{cwe}", "name": name, "rules": rules_, "languages": cells})
    return {"source": "https://docs.mend.io/platform/latest/sast-cwe-list", "columns": cols, "rows": rows}


def render_markdown() -> str:
    rep = report()
    short = {"python": "Py", "c/c++": "C/C++", "java": "Java", "csharp": "C#",
             "javascript": "JS", "typescript": "TS", "go": "Go", "php": "PHP", "ruby": "Ruby"}
    mark = {"yes": "✅", "no": "❌", "-": "", "yes*": "➕"}
    out = ["# CWE coverage", "",
           f"Generated by `opensast cwe -f markdown` against the [Mend SAST CWE list]({rep['source']}).", "",
           "✅ Mend lists the CWE for this language and OpenSAST detects it. "
           "❌ Mend lists it and OpenSAST does not. "
           "➕ OpenSAST also detects it for this language, though Mend does not list it there.", "",
           "Each ✅ is checked by `tests/test_cwe_owasp.py`, which scans `samples/cwe/<language>/` "
           "and fails if a listed CWE is not reported.", "",
           "| CWE | Name | " + " | ".join(short[c] for c in COLUMNS) + " | Rules |",
           "|---|---|" + "---|" * len(COLUMNS) + "---|"]
    for row in rep["rows"]:
        out.append(f"| {row['cwe']} | {row['name']} | " + " | ".join(mark[row["languages"][c]] for c in COLUMNS)
                   + f" | {', '.join(row['rules'])} |")
    out.append("")
    out.append("| Language | Mend CWEs | Covered | Missing |")
    out.append("|---|---|---|---|")
    for c in COLUMNS:
        col = rep["columns"][c]
        miss = ", ".join(f"CWE-{x}" for x in col["missing"]) or "none"
        out.append(f"| {short[c]} | {len(col['required'])} | {len(col['covered'])} | {miss} |")
    return "\n".join(out) + "\n"


def owasp_table(year: int = 2021) -> List[dict]:
    out = []
    groups = rules.by_owasp(year)
    for code, title in (rules.OWASP_TOP10_2025 if year == 2025 else rules.OWASP_TOP10).items():
        rs = groups[code]
        out.append({"code": code, "title": title, "rules": [r.id for r in rs],
                    "cwes": sorted({c for r in rs for c in r.all_cwes})})
    return out
