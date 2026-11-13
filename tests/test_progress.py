"""Scan progress (opensast.progress): the status line, the time left, the log lines, and that the
engine, the CLI and the report are unchanged when progress is off (the default off a terminal)."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from opensast import progress
from opensast.cli import main
from opensast.engine import ScanOptions, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples", "vulnerable")


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


class TTY(io.StringIO):
    def isatty(self):
        return True


def reporter(mode="bar", log_path=None, interval=10.0):
    clock, out = Clock(), io.StringIO()
    rep = progress.Reporter(mode, stream=out, log_path=log_path, interval=interval, clock=clock, heartbeat=False,
                            width=200)
    return rep, clock, out


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Rendering(unittest.TestCase):
    def test_bar_shows_phase_count_percent_and_time_left(self):
        rep, clock, out = reporter()
        rep.phase("reading and parsing files", 200, "files")
        clock.t += 10
        for i in range(50):
            rep.step(f"src/f{i}.py")
        line = rep.bar_line()
        self.assertIn("reading and parsing files", line)
        self.assertIn("50/200", line)
        self.assertIn("25%", line)
        self.assertIn("~0:30 left", line)          # 50 in 10 s, 150 to go at the same rate
        self.assertIn("src/f49.py", line)
        self.assertTrue(line.startswith("[0:10]"))
        self.assertEqual(rep.eta(), 30.0)
        rep.close()

    def test_no_time_left_before_there_is_a_rate(self):
        rep, clock, _ = reporter()
        rep.phase("java: taint analysis", 10, "methods")
        self.assertIsNone(rep.eta())
        self.assertNotIn("left", rep.bar_line())
        rep.close()

    def test_phase_without_total_shows_a_spinner_not_a_bar(self):
        rep, clock, _ = reporter()
        rep.phase("routes: inventory")
        self.assertNotIn("[#", rep.bar_line())
        self.assertNotIn("%", rep.bar_line())
        rep.close()

    def test_bar_line_fits_the_terminal(self):
        rep, clock, _ = reporter()
        rep.width = 60
        rep.phase("reading and parsing files", 10, "files")
        rep.step("a/very/long/path/" * 10 + "file.py")
        self.assertLessEqual(len(rep.bar_line()), 59)
        rep.close()

    def test_clock_text(self):
        self.assertEqual(progress.clock_text(7), "0:07")
        self.assertEqual(progress.clock_text(271), "4:31")
        self.assertEqual(progress.clock_text(3729), "1:02:09")


class Lines(unittest.TestCase):
    def test_quick_phases_stay_off_stderr_but_slow_ones_are_kept(self):
        rep, clock, out = reporter("log")
        rep.phase("discovering files")
        clock.t += 0.2
        rep.phase("reading and parsing files", 4, "files")
        clock.t += 5
        rep.step("a.py", n=4)
        rep.close()
        text = out.getvalue()
        self.assertNotIn("done: discovering files", text)
        self.assertIn("done: reading and parsing files (4 files, 5.0s)", text)
        self.assertIn("finished in 0:05", text)

    def test_log_mode_reports_every_interval(self):
        rep, clock, out = reporter("log", interval=10)
        rep.phase("java: taint analysis", 100, "methods")
        clock.t += 11
        rep.step("A.java: A.run")
        self.assertIn("java: taint analysis, 1/100 methods (1%)", out.getvalue())
        self.assertIn("at A.java: A.run", out.getvalue())
        rep.close()

    def test_log_file_has_every_phase_debug_notes_and_timings(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scan.log")
            rep, clock, out = reporter("off", log_path=path)
            rep.phase("discovering files")
            rep.note("slow file: big.js took 3.0s", level="debug")
            clock.t += 2
            rep.phase("python: taint analysis", 3, "units")
            rep.step(n=3)
            rep.close()
            log = read(path)
        self.assertEqual(out.getvalue(), "")                     # off: nothing on stderr
        self.assertIn("start: discovering files", log)
        self.assertIn("slow file: big.js took 3.0s", log)
        self.assertIn("done: discovering files", log)
        self.assertIn("time per phase, longest first:", log)
        self.assertRegex(log, r"2\.0s  discovering files")

    def test_debug_notes_never_reach_stderr(self):
        rep, clock, out = reporter("log")
        rep.note("skipped: x.min.js: minified", level="debug")
        rep.note("1,234 file(s) to scan")
        rep.close()
        self.assertNotIn("x.min.js", out.getvalue())
        self.assertIn("1,234 file(s) to scan", out.getvalue())

    def test_unencodable_item_does_not_break_the_scan(self):
        class Ascii(io.StringIO):
            encoding = "ascii"

            def write(self, s):
                s.encode("ascii")
                return super().write(s)

        rep = progress.Reporter("bar", stream=Ascii(), clock=Clock(), heartbeat=False, width=120)
        rep.phase("reading and parsing files", 2, "files")
        rep.step("src/caf\u00e9/\u65e5\u672c.py")
        rep.close()


class Installation(unittest.TestCase):
    def test_default_reporter_is_a_no_op(self):
        self.assertFalse(progress.current().active)
        err = io.StringIO()
        with redirect_stderr(err):
            scan(SAMPLES, ScanOptions())
        self.assertEqual(err.getvalue(), "")

    def test_auto_is_off_unless_stderr_is_a_terminal(self):
        self.assertIsInstance(progress.make("auto", stream=io.StringIO()), progress.Null)
        rep = progress.make("auto", stream=TTY())
        self.assertEqual(rep.mode, "bar")
        rep.close()
        self.assertIsInstance(progress.make("off", stream=TTY()), progress.Null)

    def test_other_stderr_output_clears_the_bar_first(self):
        tty = TTY()
        rep = progress.Reporter("bar", stream=tty, clock=Clock(), heartbeat=False, width=80)
        saved = sys.stderr
        sys.stderr = tty
        try:
            progress.install(rep)
            rep.phase("reading and parsing files", 10, "files")
            rep.step("a.py")
            self.assertGreater(rep.drawn, 0)
            print("warning: something", file=sys.stderr)
            self.assertEqual(rep.drawn, 0)
            self.assertIn("\r" + " " * 10, tty.getvalue())
            progress.uninstall()
            self.assertIs(sys.stderr, tty)
        finally:
            sys.stderr = saved
        self.assertFalse(progress.current().active)

    def test_muted_hides_a_nested_scan(self):
        rep, clock, out = reporter("log")
        progress.install(rep)
        try:
            with progress.muted():
                self.assertFalse(progress.current().active)
            self.assertIs(progress.current(), rep)
        finally:
            progress.uninstall()


class Engine(unittest.TestCase):
    def test_scan_reports_its_phases(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scan.log")
            rep = progress.Reporter("off", log_path=path, heartbeat=False)
            progress.install(rep)
            try:
                result = scan(SAMPLES, ScanOptions())
            finally:
                progress.uninstall()
            log = read(path)
        n = result.files_scanned
        self.assertIn(f"start: reading and parsing files ({n} files)", log)
        self.assertIn(f"done: reading and parsing files ({n} files", log)
        for phase in ("discovering files", "python: call summaries", "python: taint analysis",
                      "java: types and calls", "java: taint analysis", "routes: inventory"):
            self.assertIn(phase, log)
        self.assertIn(f"scan: {len(result.findings)} finding(s)", log)

    def test_findings_are_the_same_with_progress_on(self):
        plain = scan(SAMPLES, ScanOptions())
        rep, clock, out = reporter("log")
        progress.install(rep)
        try:
            tracked = scan(SAMPLES, ScanOptions())
        finally:
            progress.uninstall()
        key = lambda r: sorted((f.rule.id, f.file, f.line) for f in r.findings)   # noqa: E731
        self.assertEqual(key(plain), key(tracked))


class CLI(unittest.TestCase):
    def test_log_file_and_unchanged_report(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "scan.log")
            code, out, err = run_cli("scan", SAMPLES, "-f", "json", "--fail-on", "NEVER", "--progress", "off",
                                     "--log-file", log)
            code2, out2, err2 = run_cli("scan", SAMPLES, "-f", "json", "--fail-on", "NEVER")
            text = read(log)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(err2, "")
        self.assertEqual(len(json.loads(out)["findings"]), len(json.loads(out2)["findings"]))
        self.assertIn("finished in", text)
        self.assertFalse(progress.current().active)

    def test_log_mode_on_stderr(self):
        code, out, err = run_cli("scan", SAMPLES, "-f", "json", "--fail-on", "NEVER", "--progress", "log")
        self.assertEqual(code, 0)
        self.assertIn("file(s) to scan", err)
        self.assertIn("finished in", err)
        json.loads(out)                                          # stdout is still just the report

    def test_bad_log_file_is_a_usage_error(self):
        code, out, err = run_cli("scan", SAMPLES, "--log-file", os.path.join(ROOT, "no", "such", "dir", "x.log"))
        self.assertEqual(code, 2)
        self.assertIn("--log-file", err)

    def test_error_closes_the_reporter_as_stopped(self):
        code, out, err = run_cli("scan", SAMPLES, "--progress", "log", "--models", os.path.join(ROOT, "nope.toml"))
        self.assertEqual(code, 2)
        self.assertIn("stopped in", err)
        self.assertFalse(progress.current().active)


if __name__ == "__main__":
    unittest.main()
