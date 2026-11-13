"""Convert GitHub CodeQL's models-as-data (MIT licence) into OpenSAST Java and C# model packs.

  python scripts/import_codeql_models.py CODEQL_CHECKOUT OUT_DIR [--language java|csharp]
                                         [--include-generated] [--propagators]

CODEQL_CHECKOUT is a checkout of github.com/github/codeql (only ``<lang>/ql/lib/ext`` and
``LICENSE`` are read). One pack is written per library family (the first two package
components: ``org.springframework``, ``System.Data`` ...) as ``codeql-<family>.toml``, so each can
be gated on the benchmarks on its own (NEXT_RUN.md 7.3b). Nothing is written into
``opensast/packs``: review the output, gate it, then copy the packs that hold up.

What is converted:

- ``sinkModel`` rows whose kind maps to an OpenSAST category (``KIND``) and whose input is
  ``Argument[n]`` or ``Argument[a..b]``; overloads of one method are merged.
- ``sourceModel`` rows with output ``ReturnValue``: ``remote`` is web input, the local kinds
  (files, environment, command line, stdin, database, registry) are ``local = true``.
- with ``--propagators``: ``summaryModel`` rows from an argument or ``this`` to ``ReturnValue``.

Skipped and counted in the report: kinds with no OpenSAST category (credentials, crypto,
Android intents ...), receiver sinks (``Argument[this]``), parameter and argument outputs,
nested types (``Outer$Inner``), rows that apply to annotated methods rather than a named one,
neutral models, and entries the built-in packs already have.
Machine-generated rows (provenance ``*generated``) are left out unless ``--include-generated``.
"""
import argparse
import collections
import glob
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

# CodeQL sink kind -> OpenSAST category (see `opensast rules`; MODELS.md "Categories")
KIND = {
    "sql-injection": "sql", "command-injection": "cmd", "path-injection": "path",
    "path-injection[read]": "path", "request-forgery": "ssrf", "url-redirection": "redirect",
    "url-forward": "redirect", "ldap-injection": "ldap", "xpath-injection": "xpath",
    "log-injection": "log", "html-injection": "xss", "js-injection": "xss",
    "template-injection": "ssti", "code-injection": "code", "groovy-injection": "code",
    "ognl-injection": "el", "jexl-injection": "el", "mvel-injection": "el", "spel-injection": "el",
    "jndi-injection": "jndi", "unsafe-deserialization": "deser", "response-splitting": "header",
    "trust-boundary-violation": "session", "xxe": "xxe",
}
LOCAL_SOURCES = {"file", "environment", "commandargs", "stdin", "database", "windows-registry"}
SOURCE_LABEL = {"remote": "remote input", "file": "file contents", "environment": "environment variable",
                "commandargs": "command-line argument", "stdin": "console input", "database": "database value",
                "windows-registry": "registry value"}
ARG = re.compile(r"^Argument\[(\d+)(?:\.\.(\d+))?\]$")


def read_models(path):
    """[(extensible, row)] from a CodeQL ``.model.json`` or ``.model.yml``. Both put one row per
    line; the JSON files allow ``//`` comments, so they are read line by line like the YAML."""
    out, ext = [], None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.search(r'"?\bextensible"?\s*:\s*"?(\w+)"?', line)
            if m:
                ext = m.group(1)
                continue
            m = re.match(r'\s*(?:-\s*)?(\[\s*".*\])\s*,?\s*(?://.*)?$', line)
            if m and ext:
                row = re.sub(r"(?<=[,\[])\s*(True|False)\s*(?=[,\]])", lambda x: " " + x.group(1).lower(), m.group(1))
                out.append((ext, json.loads(row)))
    return out


def clean_type(t):
    return re.sub(r"<.*>$", "", t)                    # C# generic arity: List<T> -> List


def method_name(type_name, name):
    name = re.sub(r"<.*>$", "", name)
    if name == type_name.split(".")[-1]:
        return "<init>"                                # constructors carry the type's name
    m = re.match(r"^[gs]et_(\w+)$", name)              # C# property accessors
    return m.group(1) if m else name


def family(pkg):
    parts = pkg.split(".")
    return ".".join(parts[:2]) if len(parts) > 1 else parts[0]


def convert(root, lang, include_generated=False, propagators=False):
    files = sorted(glob.glob(os.path.join(root, lang, "ql", "lib", "ext", "**", "*.model.*"), recursive=True))
    sinks = collections.defaultdict(set)               # (family, type, category) -> {(method, arg)}
    sources = {}                                       # (type, method) -> (family, kind)
    props = collections.defaultdict(set)               # (family, type) -> {method}
    skipped = collections.Counter()
    for path in files:
        for ext, r in read_models(path):
            if ext == "sinkModel":
                pkg, typ, _sub, name, _sig, _ext, inp, kind, prov = r
            elif ext == "sourceModel":
                pkg, typ, _sub, name, _sig, _ext, out, kind, prov = r
            elif ext == "summaryModel":
                pkg, typ, _sub, name, _sig, _ext, inp, out, kind, prov = r
            else:
                skipped[f"{ext}"] += 1
                continue
            if "generated" in prov and not include_generated:
                skipped[f"{ext}: machine-generated"] += 1
                continue
            if "$" in typ:
                skipped[f"{ext}: nested type"] += 1
                continue
            if not name or _ext:                       # "every method annotated @X": not expressible by name
                skipped[f"{ext}: annotation-based"] += 1
                continue
            typ = clean_type(typ)
            full = f"{pkg}.{typ}"
            meth = method_name(typ, name)
            if ext == "sinkModel":
                cat = KIND.get(kind)
                m = ARG.match(inp)
                if cat is None:
                    skipped[f"sink kind {kind}"] += 1
                elif not m:
                    skipped[f"sink input {inp.split('[')[0]}[{'this' if 'this' in inp else '...'}]"] += 1
                else:
                    lo = int(m.group(1))
                    for a in range(lo, int(m.group(2) or lo) + 1):
                        sinks[(family(pkg), full, cat)].add((meth, a))
            elif ext == "sourceModel":
                if out != "ReturnValue":
                    skipped[f"source output {out.split('[')[0]}"] += 1
                elif kind != "remote" and kind not in LOCAL_SOURCES:
                    skipped[f"source kind {kind}"] += 1
                else:
                    sources[(full, meth)] = (family(pkg), kind)
            elif propagators:
                if out == "ReturnValue" and (inp.startswith("Argument[") or inp == "Argument[this]"):
                    props[(family(pkg), full)].add(meth)
                else:
                    skipped["summary not to the return value"] += 1
            else:
                skipped["summary (use --propagators)"] += 1
    return sinks, sources, props, skipped, len(files)


def existing(lang):
    """(type, method) pairs the built-in packs already model, per section."""
    from opensast.packs import java_model
    m = java_model.load(language=lang)
    return {"sink": {(t, mm, s.category) for (t, mm), ss in m.sinks.items() for s in ss},
            "source": set(m.sources), "prop": set(m.propagators)}


def q(s):
    return json.dumps(s)


def write(out_dir, lang, commit, sinks, sources, props, have):
    os.makedirs(out_dir, exist_ok=True)
    packs = collections.defaultdict(list)              # family -> [toml chunks]
    counts = collections.Counter()
    for (fam, typ, cat), pairs in sorted(sinks.items()):
        by_args = collections.defaultdict(set)         # method -> {args}
        for meth, a in pairs:
            if (typ, meth, cat) not in have["sink"]:
                by_args[meth].add(a)
        by_sig = collections.defaultdict(list)          # args tuple -> [methods]
        for meth, args in by_args.items():
            by_sig[tuple(sorted(args))].append(meth)
        simple = typ.split(".")[-1]
        for args, meths in sorted(by_sig.items()):
            packs[fam].append(f"[[sink]]\ntypes = [{q(typ)}]\nmethods = {q(sorted(meths))}\nargs = {list(args)}\n"
                              f"category = {q(cat)}\nlabel = {q(simple + '.{method}()')}\n")
            counts["sink"] += len(meths)
    grouped = collections.defaultdict(list)
    for (typ, meth), (fam, kind) in sorted(sources.items()):
        if (typ, meth) not in have["source"]:
            grouped[(fam, typ, kind)].append(meth)
    for (fam, typ, kind), meths in sorted(grouped.items()):
        local = "local = true\n" if kind in LOCAL_SOURCES else ""
        label = f"{SOURCE_LABEL[kind]} ({typ.split('.')[-1]}.{{method}}())"
        # sources in packs of their own: a source affects every sink downstream, so they land
        # (and are gated) apart from the sinks
        packs[(fam, "sources")].append(f"[[source]]\ntypes = [{q(typ)}]\nmethods = {q(sorted(meths))}\n"
                                       f"label = {q(label)}\n{local}")
        counts["source"] += len(meths)
    for (fam, typ), meths in sorted(props.items()):
        ms = sorted(m for m in meths if (typ, m) not in have["prop"])
        if ms:
            packs[fam].append(f"[[propagator]]\ntypes = [{q(typ)}]\nmethods = {q(ms)}\n")
            counts["propagator"] += len(ms)
    url = f"https://github.com/github/codeql/tree/{commit}/{lang}/ql/lib/ext"
    written = []
    for key, chunks in sorted(packs.items(), key=lambda kv: (kv[0] if isinstance(kv[0], str) else kv[0][0],
                                                            isinstance(kv[0], tuple))):
        fam, suffix = (key, "") if isinstance(key, str) else (key[0], "-" + key[1])
        name = "codeql-" + re.sub(r"[^a-z0-9]+", "-", fam.lower()).strip("-") + suffix
        path = os.path.join(out_dir, lang, name + ".toml")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"# OpenSAST model pack ({lang}), generated by scripts/import_codeql_models.py from GitHub\n"
                     f"# CodeQL's models-as-data at commit {commit} (MIT licence, (c) GitHub, Inc.).\n"
                     f"# Do not edit by hand: re-run the importer.\n\n"
                     f"[pack]\nname = {q(name)}\nlanguage = {q(lang)}\n"
                     f"description = {q(f'CodeQL models for {fam}')}\nurl = {q(url)}\n\n")
            fh.write("\n".join(chunks))
        written.append(path)
    return written, counts


JS_SINK = re.compile(r"^(?:Member\[([^\]]+)\]\.)?Argument\[(\d+)(?:\.\.(\d+))?\]$")
JS_SOURCE = re.compile(r"^(?:Member\[([^\]]+)\]\.)?ReturnValue$")


def convert_js(root, include_generated=False):
    """CodeQL's JavaScript models are access paths on a package. The JS packs express a package's
    function (``Member[exec].Argument[0]`` on ``child_process``), the package called itself
    (``Argument[0]``) and a function's result (``Member[f].ReturnValue``); deeper paths
    (``ReturnValue.Member[...]``, callbacks' ``Parameter[n]``, instance members) are skipped."""
    files = sorted(glob.glob(os.path.join(root, "javascript", "ql", "lib", "ext", "**", "*.model.*"), recursive=True))
    rows = [(ext, r) for p in files for ext, r in read_models(p)]
    aliases = {r[0] for ext, r in rows if ext == "typeModel" and len(r) >= 1}   # types, not packages
    sinks = collections.defaultdict(set)
    sources = {}
    skipped = collections.Counter()
    for ext, r in rows:
        if ext not in ("sinkModel", "sourceModel"):
            skipped[ext] += 1
            continue
        if len(r) < 3:
            continue
        pkg, path, kind = r[0], r[1], r[2]
        if pkg in aliases:
            skipped[f"{ext}: a type defined by typeModel"] += 1
            continue
        fam = pkg.split("/")[0] if not pkg.startswith("@") else "/".join(pkg.split("/")[:2])
        if ext == "sinkModel":
            m, cat = JS_SINK.match(path), KIND.get(kind)
            if cat is None:
                skipped[f"sink kind {kind}"] += 1
            elif not m:
                skipped["sink path deeper than member.argument"] += 1
            else:
                lo = int(m.group(2))
                for meth in (m.group(1).split(",") if m.group(1) else ["()"]):
                    for a in range(lo, int(m.group(3) or lo) + 1):
                        sinks[(fam, pkg, cat)].add((meth.strip(), a))
        else:
            m = JS_SOURCE.match(path)
            if kind != "remote" and kind not in LOCAL_SOURCES:
                skipped[f"source kind {kind}"] += 1
            elif not m:
                skipped["source path deeper than member.returnvalue"] += 1
            else:
                for meth in (m.group(1).split(",") if m.group(1) else ["()"]):
                    sources[(pkg, meth.strip())] = (fam, kind)
    return sinks, sources, {}, skipped, len(files)


def existing_js():
    from opensast.packs import js_model
    m = js_model.load()
    return {"sink": {(t, mm, s.category) for (t, mm), ss in m.sinks.items() for s in ss},
            "source": set(m.sources), "prop": set(m.propagators)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("codeql")
    ap.add_argument("out")
    ap.add_argument("--language", action="append", choices=["java", "csharp", "javascript"])
    ap.add_argument("--include-generated", action="store_true")
    ap.add_argument("--propagators", action="store_true")
    a = ap.parse_args(argv)
    commit = subprocess.run(["git", "-C", a.codeql, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() \
        or "unknown"
    from opensast.packs import java_model, js_model
    for lang in a.language or ["java", "csharp", "javascript"]:
        if lang == "javascript":
            sinks, sources, props, skipped, nfiles = convert_js(a.codeql, a.include_generated)
            written, counts = write(a.out, lang, commit, sinks, sources, props, existing_js())
            model = js_model.load([os.path.join(a.out, lang)], builtin=True)              # must validate
            print(f"{lang}: {nfiles} CodeQL files -> {len(written)} packs; new entries: "
                  f"{dict(counts)}; loaded with the built-in packs: {len(model.packs)} packs")
            for k, n in skipped.most_common():
                print(f"  skipped {n:6}  {k}")
            continue
        sinks, sources, props, skipped, nfiles = convert(a.codeql, lang, a.include_generated, a.propagators)
        written, counts = write(a.out, lang, commit, sinks, sources, props, existing(lang))
        model = java_model.load([os.path.join(a.out, lang)], builtin=True, language=lang)   # must validate
        print(f"{lang}: {nfiles} CodeQL files -> {len(written)} packs; new entries: "
              f"{dict(counts)}; loaded with the built-in packs: {len(model.packs)} packs")
        for k, n in skipped.most_common():
            print(f"  skipped {n:6}  {k}")


if __name__ == "__main__":
    main()
