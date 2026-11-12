"""The agent's view of the code: read-only, inside the scanned folder, without secrets.

Every path is resolved and must stay under the scan root (no ``..``, no symlinks out).
Files that usually hold credentials (``.env``, keys, ``*.pem`` ...) are refused, and lines
where the scan found a secret are withheld, so the model never sees a credential.
"""
from __future__ import annotations

import fnmatch
import os
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

MAX_READ_LINES = 400
MAX_SEARCH_HITS = 60
MAX_FILE_BYTES = 2_000_000
SECRET_FILES = (".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa*", "id_dsa*",
                "id_ecdsa*", "id_ed25519*", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials",
                "*.tfstate", "*.tfvars", "secrets.*", "*.kdbx")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache",
             "vendor", "target", ".next", "coverage"}
WITHHELD = "[line withheld by OpenSAST: it looks like it holds a secret]"
_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")


class Workspace:
    def __init__(self, root: str, secret_lines: Iterable[Tuple[str, int]] = (), deny: Iterable[str] = ()):
        self.root = os.path.realpath(root if os.path.isdir(root) else os.path.dirname(root) or ".")
        self.secret_lines: Dict[str, Set[int]] = {}
        for f, line in secret_lines:
            self.secret_lines.setdefault(f.replace("\\", "/"), set()).add(line)
        self.deny = tuple(SECRET_FILES) + tuple(deny)
        self.bytes_sent = 0
        self._scanned: Dict[str, Set[int]] = {}

    # -- paths -----------------------------------------------------------------------------------

    def resolve(self, rel: str) -> Tuple[Optional[str], str]:
        """(absolute path, relative path) for a path the model asked for, or (None, reason)."""
        rel = (rel or ".").replace("\\", "/").lstrip("/")
        full = os.path.realpath(os.path.join(self.root, rel))
        if full != self.root and not full.startswith(self.root + os.sep):
            return None, "outside the scanned folder"
        relpath = os.path.relpath(full, self.root).replace(os.sep, "/")
        name = os.path.basename(full)
        if any(fnmatch.fnmatch(name, pat) for pat in self.deny):
            return None, "a file that usually holds credentials is not shown"
        if any(part in SKIP_DIRS for part in relpath.split("/")):
            return None, "dependency, build or VCS folder"
        return full, relpath

    # -- tools -----------------------------------------------------------------------------------

    def read_file(self, path: str, start: int = 1, end: Optional[int] = None) -> str:
        full, rel = self.resolve(path)
        if full is None:
            return f"error: {path}: {rel}"
        if not os.path.isfile(full):
            return f"error: {path}: no such file"
        if os.path.getsize(full) > MAX_FILE_BYTES:
            return f"error: {path}: larger than {MAX_FILE_BYTES // 1_000_000} MB"
        lines = self._lines(full)
        if lines is None:
            return f"error: {path}: not a text file"
        start = max(1, int(start or 1))
        end = min(len(lines), int(end) if end else start + MAX_READ_LINES - 1, start + MAX_READ_LINES - 1)
        hidden = self.hidden(rel, lines)
        body = [f"{i:>5}  {WITHHELD if i in hidden else lines[i - 1]}" for i in range(start, end + 1)]
        more = f"\n(file has {len(lines)} lines; read more with start={end + 1})" if end < len(lines) else ""
        out = f"{rel} lines {start}-{end}:\n" + "\n".join(body) + more
        self.bytes_sent += len(out)
        return out

    def search(self, pattern: str, glob: Optional[str] = None) -> str:
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return f"error: bad regular expression: {exc}"
        hits: List[str] = []
        for rel in self.files(glob):
            full = os.path.join(self.root, rel)
            lines = self._lines(full)
            if lines is None:
                continue
            hidden = self.hidden(rel, lines)
            for i, line in enumerate(lines, 1):
                if i not in hidden and rx.search(line):
                    hits.append(f"{rel}:{i}: {line.strip()[:200]}")
                    if len(hits) >= MAX_SEARCH_HITS:
                        out = "\n".join(hits) + f"\n(stopped at {MAX_SEARCH_HITS} matches; narrow the search)"
                        self.bytes_sent += len(out)
                        return out
        out = "\n".join(hits) if hits else "no matches"
        self.bytes_sent += len(out)
        return out

    def list_dir(self, path: str = ".") -> str:
        full, rel = self.resolve(path)
        if full is None:
            return f"error: {path}: {rel}"
        if not os.path.isdir(full):
            return f"error: {path}: not a directory"
        out = []
        for name in sorted(os.listdir(full))[:300]:
            p = os.path.join(full, name)
            if name in SKIP_DIRS or any(fnmatch.fnmatch(name, pat) for pat in self.deny):
                continue
            out.append(name + ("/" if os.path.isdir(p) else ""))
        text = "\n".join(out) or "(empty)"
        self.bytes_sent += len(text)
        return text

    # -- helpers ---------------------------------------------------------------------------------

    def hidden(self, rel: str, lines: List[str]) -> Set[int]:
        """Lines not to show: the scan's secret findings, what the secret detectors find in
        this file now (also when the scan ran with --no-secrets), and private-key blocks."""
        if rel not in self._scanned:
            out = set(self.secret_lines.get(rel, set()))
            try:
                from .. import secrets
                for loc in secrets.scan_text(rel, "\n".join(lines)):
                    out.add(loc.line)
            except Exception:                             # noqa: BLE001 - never fail a read on this
                pass
            inside = False
            for i, line in enumerate(lines, 1):
                if _KEY_BLOCK.search(line):
                    inside = True
                if inside:
                    out.add(i)
                if _KEY_END.search(line):
                    inside = False
            self._scanned[rel] = out
        return self._scanned[rel]

    def files(self, glob: Optional[str] = None):
        for dp, dns, fns in os.walk(self.root):
            dns[:] = [d for d in dns if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d))]
            for fn in fns:
                rel = os.path.relpath(os.path.join(dp, fn), self.root).replace(os.sep, "/")
                if any(fnmatch.fnmatch(fn, pat) for pat in self.deny):
                    continue
                if glob and not (fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(fn, glob)):
                    continue
                if os.path.getsize(os.path.join(dp, fn)) <= MAX_FILE_BYTES:
                    yield rel

    @staticmethod
    def _lines(full: str) -> Optional[List[str]]:
        try:
            with open(full, "rb") as fh:
                raw = fh.read()
        except OSError:
            return None
        if b"\0" in raw[:8192]:
            return None
        return raw.decode("utf-8", "replace").splitlines()

    def context(self, rel: str, line: int, radius: int = 30) -> str:
        return self.read_file(rel, max(1, line - radius), line + radius)
