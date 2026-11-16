"""Live scan progress on stderr, and an optional timestamped log file.

Two renderings on stderr:

* ``bar`` redraws one status line on a terminal: elapsed time, the phase, a bar, done/total,
  the rate, the time left in the phase and the item being worked on. A finished phase is kept
  as a permanent line with its duration.
* ``log`` writes a timestamped line when a phase starts and ends, and every ``interval`` seconds
  in between: for CI logs and redirected stderr.

``--log-file`` always gets the ``log`` rendering, plus the lines only a log needs (slow files,
every skipped or failed file, the time spent in each phase).

The engine and the analyzers report through ``current()``, which is a no-op until the CLI
installs a reporter, so library callers and the tests see no output and pay nothing.
"""
from __future__ import annotations

import shutil
import sys
import threading
import time
from typing import Callable, List, Optional, TextIO, Tuple

from . import activity

MODES = ("auto", "bar", "log", "off")
SLOW_FILE_SECONDS = 2.0       # a file taking longer than this is named in the log
BAR_REDRAW = 0.1              # seconds between redraws of the status line
HEARTBEAT = 0.5               # the elapsed clock keeps moving while one item takes long
BAR_WIDTH = 24
QUIET_PHASE = 1.0             # a phase this quick is kept off stderr (the log file has every phase)


def _noop(item=None, n: int = 1):
    pass


class Null:
    """The reporter when progress is off: every call does nothing."""
    active = False

    def phase(self, name: str, total: Optional[int] = None, unit: str = ""):
        activity.event("phase", name=name, total=total, unit=unit or None)

    def step(self, item=None, n: int = 1):
        pass

    def ticker(self, name: str, total: Optional[int] = None, unit: str = "") -> Callable:
        self.phase(name, total, unit)
        return _noop

    def note(self, msg: str, level: str = "info"):
        activity.event("scan.note", level=level, message=msg)

    def clear(self):
        pass

    def close(self, msg: Optional[str] = None):
        pass


def clock_text(seconds: float) -> str:
    """0:07, 4:31, 1:02:09."""
    s = int(max(0, seconds) + 0.5)
    h, rest = divmod(s, 3600)
    m, s = divmod(rest, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


class Reporter:
    active = True

    def __init__(self, mode: str = "bar", stream: Optional[TextIO] = None, log_path: Optional[str] = None,
                 interval: float = 10.0, clock: Callable[[], float] = time.monotonic, heartbeat: bool = True,
                 width: Optional[int] = None):
        if mode not in ("bar", "log", "off"):
            raise ValueError(f"progress mode must be bar, log or off, not {mode!r}")
        self.mode = mode
        self.stream = stream if stream is not None else sys.stderr
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self.interval = interval
        self.clock = clock
        self.width = width
        self.lock = threading.RLock()
        self.start = clock()
        self.name: Optional[str] = None
        self.total: Optional[int] = None
        self.unit = ""
        self.done = 0
        self.item = ""
        self.t0 = self.start
        self.last_line = self.start
        self.last_draw = 0.0
        self.drawn = 0
        self.spin = 0
        self.timings: List[Tuple[str, float, int, str]] = []
        self.announced = False
        self.closed = False
        self._stop = threading.Event()
        self._thread = None
        if heartbeat and (mode != "off" or self.log is not None):
            self._thread = threading.Thread(target=self._beat, name="opensast-progress", daemon=True)
            self._thread.start()

    # -- what the engine calls -------------------------------------------------------------------

    def phase(self, name: str, total: Optional[int] = None, unit: str = ""):
        activity.event("phase", name=name, total=total, unit=unit or None)
        with self.lock:
            self._end_phase()
            self.name, self.total, self.unit, self.done, self.item = name, total, unit, 0, ""
            self.t0 = self.last_line = self.clock()
            self._log_line(f"start: {name}" + (f" ({total:,} {unit})".rstrip() if total is not None else ""))
            self._draw(force=True)

    def step(self, item=None, n: int = 1):
        with self.lock:
            self.done += n
            if item is not None:
                self.item = str(item)
            self._tick()

    def ticker(self, name: str, total: Optional[int] = None, unit: str = "") -> Callable:
        self.phase(name, total, unit)
        return self.step

    def note(self, msg: str, level: str = "info"):
        """``info`` goes to stderr and the log file, ``debug`` to the log file only."""
        activity.event("scan.note", level=level, message=msg)
        with self.lock:
            self._line(msg, stderr=level != "debug" and self.mode != "off")
            self._draw(force=True)

    def clear(self):
        with self.lock:
            if self.drawn:
                self._write("\r" + " " * self.drawn + "\r")
                self.drawn = 0

    def close(self, msg: Optional[str] = None):
        with self.lock:
            if self.closed:
                return
            self._end_phase()
            self.name = None
            self.closed = True
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        with self.lock:
            elapsed = self.clock() - self.start
            slow = sorted(self.timings, key=lambda t: -t[1])[:3]
            top = ", ".join(f"{n} {clock_text(s)}" for n, s, _, _ in slow if s >= 1)
            self._line((msg or "finished") + f" in {clock_text(elapsed)}" + (f" (longest: {top})" if top else ""),
                       stderr=self.mode != "off")
            if self.log is not None:
                self._log("  time per phase, longest first:")
                for n, s, done, unit in sorted(self.timings, key=lambda t: -t[1]):
                    self._log(f"  {s:8.1f}s  {n}" + (f" ({done:,} {unit})" if done and unit else ""))
                self.log.close()
                self.log = None

    # -- rendering --------------------------------------------------------------------------------

    def status(self, now: Optional[float] = None) -> str:
        """The phase's state in one line, without the elapsed clock: for the bar and the log."""
        now = self.clock() if now is None else now
        took = now - self.t0
        parts = [self.name or ""]
        if self.total:
            pct = min(1.0, self.done / self.total)
            parts.append(f"{min(self.done, self.total):,}/{self.total:,} {self.unit}".rstrip() + f" ({pct:.0%})")
            left = self.eta(now)
            if left is not None:
                parts.append(f"~{clock_text(left)} left")
        elif self.done:
            parts.append(f"{self.done:,} {self.unit}".rstrip())
        if self.done and took >= 1 and self.unit:
            parts.append(f"{self.done / took:,.0f} {self.unit}/s" if self.done / took >= 10 else
                         f"{self.done / took:.1f} {self.unit}/s")
        return ", ".join(p for p in parts if p)

    def eta(self, now: Optional[float] = None) -> Optional[float]:
        """Seconds left in the phase at its average rate so far; None until there is a rate."""
        now = self.clock() if now is None else now
        took = now - self.t0
        if not self.total or self.done <= 0 or took < 0.5:
            return None
        return max(0.0, (self.total - self.done) * took / self.done)

    def bar_line(self, now: Optional[float] = None) -> str:
        now = self.clock() if now is None else now
        head = f"[{clock_text(now - self.start)}] {self.name or ''}"
        if self.total:
            pct = min(1.0, self.done / self.total)
            fill = int(pct * BAR_WIDTH)
            head += f" [{'#' * fill}{'-' * (BAR_WIDTH - fill)}] {pct:4.0%} {min(self.done, self.total):,}/{self.total:,}"
            left = self.eta(now)
            if left is not None:
                head += f" ~{clock_text(left)} left"
        else:
            head += " " + "|/-\\"[self.spin % 4] + (f" {self.done:,} {self.unit}" if self.done else "")
        if self.item:
            head += f"  {self.item}"
        width = self.width or shutil.get_terminal_size((100, 20)).columns
        return head[:max(20, width - 1)]

    def _tick(self, beat: bool = False):
        now = self.clock()
        if self.mode == "bar" and (beat or now - self.last_draw >= BAR_REDRAW):
            self._draw(now=now)
        if self.name and now - self.last_line >= self.interval:
            self.last_line = now
            self._line(self.status(now) + (f"; at {self.item}" if self.item else ""), stderr=self.mode == "log")
        elif self.mode == "log" and self.name and not self.announced and now - self.t0 >= QUIET_PHASE:
            self.announced = True        # a phase that is taking a while: say it started
            self._line(f"{self.name}...", stderr=True, log=False)

    def _draw(self, force: bool = False, now: Optional[float] = None):
        if self.mode != "bar" or not self.name or self.closed:
            return
        now = self.clock() if now is None else now
        line = self.bar_line(now)
        pad = max(0, self.drawn - len(line))
        self._write("\r" + line + " " * pad)
        self.drawn = len(line)
        self.last_draw = now

    def _end_phase(self):
        if self.name is None:
            return
        took = self.clock() - self.t0
        self.timings.append((self.name, took, self.done, self.unit))
        count = f"{self.done:,} {self.unit}, ".lstrip() if self.done and self.unit else ""
        self._line(f"done: {self.name} ({count}{took:.1f}s)", stderr=self.mode != "off" and took >= QUIET_PHASE)
        self.announced = False

    def _log_line(self, msg: str):
        self._line(msg, stderr=False)

    def _line(self, msg: str, stderr: bool, log: bool = True):
        """A permanent line: timestamped in the log file; on stderr above the status line."""
        stamp = f"{time.strftime('%H:%M:%S')} +{self.clock() - self.start:7.1f}s"
        if log:
            self._log(f"{stamp}  {msg}")
        if stderr:
            self.clear()
            self._write((f"{stamp}  {msg}" if self.mode == "log" else f"  {msg}") + "\n")

    def _log(self, text: str):
        if self.log is not None:
            self.log.write(text + "\n")
            self.log.flush()

    def _write(self, s: str):
        try:
            self.stream.write(s)
        except UnicodeEncodeError:
            enc = getattr(self.stream, "encoding", None) or "ascii"
            self.stream.write(s.encode(enc, "replace").decode(enc, "replace"))
        except (OSError, ValueError):     # a closed or broken stderr must not stop the scan
            return
        try:
            self.stream.flush()
        except (OSError, ValueError):
            pass

    def _beat(self):
        while not self._stop.wait(HEARTBEAT):
            with self.lock:
                if self.closed:
                    return
                self.spin += 1
                self._tick(beat=True)


class _Stderr:
    """sys.stderr while a bar is shown: anything else written to stderr first clears the bar,
    so warnings and messages never land in the middle of the status line."""

    def __init__(self, real: TextIO, reporter: Reporter):
        self._real, self._rep = real, reporter

    def write(self, s):
        with self._rep.lock:
            self._rep.clear()
            return self._real.write(s)

    def __getattr__(self, name):
        return getattr(self._real, name)


_current = Null()
_saved: List[tuple] = []


def current():
    return _current


def install(reporter) -> None:
    """Make ``reporter`` the one the engine reports to (the CLI does this around a scan)."""
    global _current
    _saved.append((_current, sys.stderr))
    _current = reporter
    if isinstance(reporter, Reporter) and reporter.mode == "bar":
        sys.stderr = _Stderr(sys.stderr, reporter)


def uninstall(msg: Optional[str] = None) -> None:
    global _current
    rep = _current
    if _saved:
        _current, sys.stderr = _saved.pop()
    else:
        _current = Null()
    rep.close(msg)


class muted:
    """No progress inside the block: for the scans code triage runs inside a scan."""

    def __enter__(self):
        global _current
        self._prev = _current
        _current = Null()
        return _current

    def __exit__(self, *exc):
        global _current
        _current = self._prev
        return False


def make(mode: str, log_path: Optional[str] = None, stream: Optional[TextIO] = None):
    """The reporter for ``--progress MODE --log-file PATH``: ``auto`` is a bar when stderr is a
    terminal and nothing otherwise, so piped output and CI logs are unchanged unless asked."""
    stream = stream if stream is not None else sys.stderr
    if mode == "auto":
        isatty = getattr(stream, "isatty", None)
        mode = "bar" if isatty is not None and isatty() else "off"
    if mode == "off" and not log_path:
        return Null()
    return Reporter(mode, stream=stream, log_path=log_path)
