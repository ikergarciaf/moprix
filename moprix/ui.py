"""Tiny terminal UI helpers: colors and a progress counter (no dependencies)."""

from __future__ import annotations

import os
import sys
import time

_enabled = False


def setup(force: bool | None = None) -> None:
    """Enable colors when stdout is a TTY, unless NO_COLOR is set (https://no-color.org)."""
    global _enabled
    if force is not None:
        _enabled = force
        return
    if os.environ.get("FORCE_COLOR") and "NO_COLOR" not in os.environ:
        _enabled = True
        return
    _enabled = (sys.stdout.isatty()
                and "NO_COLOR" not in os.environ
                and os.environ.get("TERM") != "dumb")


def _wrap(code: str, text) -> str:
    return f"\033[{code}m{text}\033[0m" if _enabled else str(text)


def red(t): return _wrap("31", t)
def green(t): return _wrap("32", t)
def yellow(t): return _wrap("33", t)
def blue(t): return _wrap("34", t)
def cyan(t): return _wrap("36", t)
def bold(t): return _wrap("1", t)
def dim(t): return _wrap("2", t)


_SEVERITY = {"high": red, "medium": yellow, "low": cyan}


def severity(level: str, width: int = 0) -> str:
    """Colored severity label. Pad *before* coloring so ANSI codes don't break alignment."""
    return _SEVERITY.get(level, dim)(level.upper().ljust(width))


def status(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(f"{blue('[*]')} {msg}", file=sys.stderr)


def warn(msg: str) -> None:
    print(f"{yellow('[!]')} {msg}", file=sys.stderr)


def error(msg: str) -> None:
    print(f"{red('[x]')} {msg}", file=sys.stderr)


class Progress:
    """Single-line progress counter with elapsed time, silent outside a TTY."""

    def __init__(self, label: str, enabled: bool = True):
        self.label = label
        self.enabled = enabled and sys.stderr.isatty()
        self._last = -1
        self._started = time.monotonic()
        self._finished = False

    @staticmethod
    def _elapsed(seconds: float) -> str:
        whole = max(0, int(seconds))
        minutes, seconds = divmod(whole, 60)
        hours, minutes = divmod(minutes, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}" if hours else f"{minutes:02d}:{seconds:02d}"

    def __call__(self, done: int, total: int) -> None:
        if not self.enabled or self._finished:
            return
        pct = min(100, max(0, done * 100 // total)) if total > 0 else (100 if done > 0 else 0)
        if pct != self._last or done == total:
            self._last = pct
            elapsed = self._elapsed(time.monotonic() - self._started)
            print(
                f"\r{blue('[*]')} {self.label}: {done}/{total} ({pct}%) · {elapsed}",
                end="",
                file=sys.stderr,
                flush=True,
            )

    def close(self, completed: bool = True) -> None:
        if self.enabled and not self._finished:
            elapsed = self._elapsed(time.monotonic() - self._started)
            if self._last >= 0:
                print(file=sys.stderr)
            state = "completed in" if completed else "stopped after"
            print(f"{green('[+]')} {self.label} {state} {elapsed}.", file=sys.stderr)
        self._finished = True
