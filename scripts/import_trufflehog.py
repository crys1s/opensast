"""Port TruffleHog's self-identifying secret detectors (AGPL-3.0) to OpenSAST's detector format.

  python scripts/import_trufflehog.py TRUFFLEHOG_CHECKOUT

Writes ``opensast/secrets/trufflehog_detectors.py`` (AGPL-3.0, attributed; see THIRD_PARTY.md).

Only **self-identifying** detectors are ported: one of the detector's keywords appears inside its
regular expression (``sk_live_``, ``ghp_``, ``xoxb-``, ``hooks.slack.com``), so a match is the
credential itself. Most TruffleHog detectors are context-based instead (``PrefixRegex``: the
service's name near any 32-character hex string) and rely on calling the provider's API to verify
a hit; without verification they would be noise, so they are skipped and counted. Detectors
whose keywords OpenSAST already has a detector for are skipped too, and so is any pattern that
does not compile as a Python regular expression after the RE2 differences are translated.
"""
import argparse
import glob
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

POSIX = {"[:alnum:]": "A-Za-z0-9", "[:alpha:]": "A-Za-z", "[:digit:]": "0-9", "[:xdigit:]": "0-9A-Fa-f",
         "[:upper:]": "A-Z", "[:lower:]": "a-z", "[:space:]": r"\s", "[:punct:]": r"!-/:-@\[-`{-~", "[:word:]": r"\w"}
URL_CREDENTIALS = {"ftp", "rabbitmq", "mongodb", "redis", "jdbc", "uri", "postgres", "sqlserver", "ldap", "mysql"}
MUSTCOMPILE = re.compile(r"""regexp\.MustCompile\(\s*(`[^`]*`|"(?:[^"\\]|\\.)*")\s*\)""")
KEYWORDS = re.compile(r"func \(\w+ \*?\w+\) Keywords\(\) \[\]string \{\s*return \[\]string\{([^}]*)\}", re.S)


def to_python(rx: str) -> str:
    for k, v in POSIX.items():
        rx = rx.replace(k, v)
    rx = rx.replace(r"\z", r"\Z")
    flags = "".join(sorted(set("".join(re.findall(r"\(\?([imsU]+)\)", rx)))))   # RE2 allows them anywhere
    if flags:
        rx = "(?" + flags.replace("U", "") + ")" + re.sub(r"\(\?[imsU]+\)", "", rx) if flags.replace("U", "") \
            else re.sub(r"\(\?[imsU]+\)", "", rx)
    return rx


def go_string(lit: str) -> str:
    if lit.startswith("`"):
        return lit[1:-1]
    return bytes(lit[1:-1], "utf-8").decode("unicode_escape")


def detectors_of(path: str):
    """(name, keywords, [regex]) for one detector's Go source, or a reason it was skipped."""
    src = "\n".join(open(p, encoding="utf-8", errors="replace").read()
                    for p in glob.glob(os.path.join(path, "*.go")) if not p.endswith("_test.go"))
    km = KEYWORDS.search(src)
    if not km:
        return None, "no Keywords()"
    keywords = [go_string(k.strip()) for k in re.findall(r"`[^`]*`|\"(?:[^\"\\]|\\.)*\"", km.group(1))]
    keywords = [k for k in keywords if k]
    if "PrefixRegex" in src:
        return None, "context-based (PrefixRegex)"
    pats = [go_string(m.group(1)) for m in MUSTCOMPILE.finditer(src)]
    own, hostish = [], False
    for p in pats:
        low = p.lower().replace("\\", "")
        if not any(len(k) >= 3 and k.lower() in low for k in keywords):
            continue
        if not secret_shaped(p):
            hostish = True                       # a hostname or endpoint, paired with a key elsewhere
            continue
        own.append(to_python(p))
    if not own:
        return None, ("its keyword pattern is a hostname or endpoint, not a credential" if hostish
                      else "no pattern contains its keyword")
    return (os.path.basename(path), keywords, own), None


def secret_shaped(p: str) -> bool:
    """A pattern that matches a credential: some character class repeated at least 12 times (a
    minimum, as in ``{20,40}``; ``{2,16}`` and ``+`` match host names too), and no "any character"
    span (``.{1,50}``, ``.+``) that would match whatever surrounds it."""
    if re.search(r"(?<!\\)\.(?:[*+]|\{)", p):
        return False
    return any(int(m.group(1)) >= 12 for m in re.finditer(r"\]\{(\d+)(?:,\d*)?\}", p))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("trufflehog")
    ap.add_argument("--out", default=os.path.join(HERE, "..", "opensast", "secrets", "trufflehog_detectors.py"))
    a = ap.parse_args(argv)
    os.environ["OPENSAST_OWN_DETECTORS_ONLY"] = "1"       # OpenSAST's own, not a previous import's
    from opensast.secrets.detectors import OWN_DETECTORS, d as make_detector
    have = {k for det in OWN_DETECTORS for k in det.keywords}
    commit = subprocess.run(["git", "-C", a.trufflehog, "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip() or "unknown"
    skipped, out = {}, []
    for path in sorted(glob.glob(os.path.join(a.trufflehog, "pkg", "detectors", "*"))):
        if not os.path.isdir(path) or os.path.basename(path) in ("abstract",):
            continue
        det, why = detectors_of(path)
        if det is None:
            skipped[why] = skipped.get(why, 0) + 1
            continue
        name, keywords, pats = det
        if name in URL_CREDENTIALS:
            skipped["covered by OpenSAST's credentials-in-URL detector"] = skipped.get(
                "covered by OpenSAST's credentials-in-URL detector", 0) + 1
            continue
        if {k.lower() for k in keywords} & have:
            skipped["OpenSAST already has a detector for its keyword"] = skipped.get(
                "OpenSAST already has a detector for its keyword", 0) + 1
            continue
        good = []
        for p in pats:
            try:
                rx = re.compile(p)
                if rx.groups == 0:                        # the detector reports group 1
                    m = re.match(r"^(\(\?[ims]+\))?(.*)$", p, re.S)
                    p = f"{m.group(1) or ''}({m.group(2)})"
                make_detector("check", keywords, p)       # exactly as the generated module will
            except re.error:
                continue
            good.append(p)
        if not good:
            skipped["pattern does not compile in Python"] = skipped.get("pattern does not compile in Python", 0) + 1
            continue
        out.append((name, keywords, good))
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write('"""Secret detectors ported from TruffleHog (https://github.com/trufflesecurity/trufflehog,\n'
                 f'commit {commit}), (c) Truffle Security Co., licensed under the GNU Affero General Public License\n'
                 'v3.0. Generated by scripts/import_trufflehog.py; do not edit by hand. See THIRD_PARTY.md.\n\n'
                 'Only self-identifying detectors are here: the credential\'s own format names the service.\n"""\n'
                 'from typing import List\n\nfrom .detectors import Detector, d\n\n'
                 'TRUFFLEHOG_DETECTORS: List[Detector] = [\n')
        for name, keywords, pats in out:
            for i, p in enumerate(pats):
                label = f"{name} (TruffleHog)" if len(pats) == 1 else f"{name} {i + 1} (TruffleHog)"
                fh.write(f"    d({label!r}, {[k.lower() for k in keywords]!r}, {p!r}),\n")
        fh.write("]\n")
    n = sum(len(p) for _n, _k, p in out)
    print(f"{len(out)} detectors ({n} patterns) written to {a.out}")
    for why, c in sorted(skipped.items(), key=lambda kv: -kv[1]):
        print(f"  skipped {c:4}  {why}")


if __name__ == "__main__":
    main()
