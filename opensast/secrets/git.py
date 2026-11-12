"""Scan git history: every line added by every commit on every branch.

A secret that was committed and later deleted is still in the repository and still has to
be rotated. Scanning only the working tree misses it. This module streams
``git log -p --all`` and turns the added lines of each (commit, file) pair into a chunk
for the secret scanner, keeping the line number each line has in that commit's version of
the file.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple

SEP = "\x1e"     # record separator, cannot appear in commit metadata
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Commit:
    sha: str
    author: str
    email: str
    date: str
    subject: str


@dataclass
class Chunk:
    commit: Commit
    path: str
    text: str
    lines: List[int]          # lines[i] = file line number of text line i

    def line_of(self, offset: int) -> int:
        i = self.text.count("\n", 0, offset)
        return self.lines[i] if i < len(self.lines) else (self.lines[-1] if self.lines else 1)

    def line_text(self, offset: int) -> str:
        start = self.text.rfind("\n", 0, offset) + 1
        end = self.text.find("\n", offset)
        return self.text[start:end if end != -1 else None]


def is_remote(target: str) -> bool:
    return bool(re.match(r"^(?:https?|ssh|git|file)://|^[\w.\-]+@[\w.\-]+:", target))


def clone(url: str) -> str:
    """Bare-clone a remote repository into a temporary directory; the caller removes it."""
    tmp = tempfile.mkdtemp(prefix="opensast-git-")
    subprocess.run(["git", "clone", "--quiet", "--bare", "--", url, tmp], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return tmp


def _revs(branch: Optional[str], since_commit: Optional[str]) -> List[str]:
    if since_commit:
        return [f"{since_commit}..{branch or 'HEAD'}"]
    return [branch] if branch else ["--all"]


def count_commits(repo: str, branch: Optional[str] = None, since_commit: Optional[str] = None) -> int:
    out = subprocess.run(["git", "-C", repo, "rev-list", "--count", *_revs(branch, since_commit)],
                         capture_output=True, text=True)
    return int(out.stdout.strip() or 0) if out.returncode == 0 else 0


def iter_chunks(repo: str, branch: Optional[str] = None, since_commit: Optional[str] = None,
                max_depth: Optional[int] = None, max_bytes: int = 2_000_000) -> Iterator[Chunk]:
    rev = _revs(branch, since_commit)
    cmd = ["git", "-C", repo, "-c", "core.quotepath=off", "log", "-p", "-U0", "--no-color", "--no-ext-diff",
           "--no-renames", "--full-history", "--diff-filter=AMT", f"--format={SEP}%H{SEP}%an{SEP}%ae{SEP}%aI{SEP}%s",
           *rev]
    if max_depth:
        cmd.insert(cmd.index("log") + 1, f"--max-count={max_depth}")
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        yield from _parse(proc.stdout, max_bytes)
        err = proc.stderr.read().decode("utf-8", "replace").strip() if proc.stderr else ""
        proc.wait()
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {err or proc.returncode}")


def _parse(stream, max_bytes: int) -> Iterator[Chunk]:
    commit: Optional[Commit] = None
    path: Optional[str] = None
    buf: List[str] = []
    nums: List[int] = []
    size = 0
    lineno = 0

    def flush():
        nonlocal buf, nums, size
        if commit and path and buf:
            yield Chunk(commit, path, "\n".join(buf), nums)
        buf, nums, size = [], [], 0

    for raw in stream:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if line.startswith(SEP):
            yield from flush()
            parts = line.split(SEP)
            commit = Commit(*parts[1:6]) if len(parts) >= 6 else None
            path = None
        elif line.startswith("diff --git "):
            yield from flush()
            path = None
        elif line.startswith("+++ "):
            p = line[4:]
            path = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
        elif line.startswith("@@"):
            m = HUNK.match(line)
            lineno = int(m.group(1)) if m else 0
        elif line.startswith("+") and path is not None:
            if size < max_bytes:
                buf.append(line[1:])
                nums.append(lineno)
                size += len(line)
            lineno += 1
    yield from flush()


def open_repo(target: str) -> Tuple[str, Optional[str]]:
    """Return (local path, temp dir to clean up or None)."""
    if is_remote(target):
        tmp = clone(target)
        return tmp, tmp
    if not os.path.exists(os.path.join(target, ".git")) and not os.path.exists(os.path.join(target, "HEAD")):
        raise RuntimeError(f"{target} is not a git repository")
    return target, None


def cleanup(tmp: Optional[str]) -> None:
    if tmp:
        shutil.rmtree(tmp, onerror=_force_remove)


def _force_remove(func, path, _exc):
    """git's object files are read-only on Windows: clear the flag and retry, so temporary
    clones do not pile up in %TEMP%. Anything still failing is left behind, never raised."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass
