"""Score a opensast (or Semgrep) JSON report on healthy code: well-known projects at pinned
commits, with no labels. Every injection-class or pattern finding there is presumed noise, so
the score is how much is reported, per rule, per 10,000 lines of the language's source.

Test and fixture code (``tests/``, ``*_test.go``, ``FooTest.java``, ``*.spec.ts`` ...) is counted
apart: tests legitimately use weak hashes and fake secrets, and their findings should not move
the gate. The gate (``bench/run.py``) fails when a rule's count outside tests rises; a fall is an
improvement, recorded when the baseline is rewritten.
"""
import collections
import json
import os
import re
import sys

EXTS = {
    "python": (".py",), "java": (".java",), "csharp": (".cs",), "php": (".php",), "go": (".go",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"), "ruby": (".rb",),
    "c": (".c", ".h", ".cc", ".cpp", ".hpp", ".cxx"),
}
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|testdata|test_data|fixtures?|examples?|e2e|"
                       r"benchmarks?|testing|mocks?)/|(?:_test\.go|Tests?\.(?:java|cs)|\.(?:test|spec)\.[jt]sx?|"
                       r"(?:^|/)test_[^/]*\.py|_test\.py|_spec\.rb)$", re.I)
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv", "bin", "obj"}


def lines_of_code(root: str, lang: str):
    """(source lines outside tests, source lines in tests): non-blank lines of the language's files."""
    exts = EXTS.get(lang, ())
    main = test = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if not fn.lower().endswith(exts):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
            try:
                with open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace") as fh:
                    n = sum(1 for line in fh if line.strip())
            except OSError:
                continue
            if TEST_PATH.search(rel):
                test += n
            else:
                main += n
    return main, test


def score(root: str, report: str, lang: str) -> dict:
    with open(report, encoding="utf-8") as fh:
        d = json.load(fh)
    items = d.get("findings") if "findings" in d else d.get("results", [])
    main_loc, test_loc = lines_of_code(root, lang)
    per = collections.Counter()
    in_tests = 0
    for f in items:
        path = (f.get("file") or f.get("path") or "").replace(os.sep, "/")
        rule = f.get("rule_id") or f.get("check_id") or "?"
        if rule.startswith("SAST-SECRET") or rule.startswith("SAST-DEP"):
            continue                                     # secrets and advisories are not engine precision
        if TEST_PATH.search(path):
            in_tests += 1
            continue
        per[rule] += 1
    k = max(main_loc, 1) / 10000
    res = {r: {"findings": n, "per10k": round(n / k, 2)} for r, n in sorted(per.items())}
    total = sum(per.values())
    res["_overall"] = {"findings": total, "per10k": round(total / k, 2), "loc": main_loc, "test_loc": test_loc,
                       "test_findings": in_tests, "recall": None, "precision": None}
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2], sys.argv[3]), indent=1))
