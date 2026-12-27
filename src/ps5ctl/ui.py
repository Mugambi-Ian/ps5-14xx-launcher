"""Clean, thread-safe, Claude Code-style terminal UI (stdlib-only, TTY & Windows aware)."""

from __future__ import annotations

import os
import re
import shutil
import sys
import threading
import time
from typing import Iterable


_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _enable_windows_vt() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _supports_unicode() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in enc


def sanitize(text: str) -> str:
    """Strip ANSI escape sequences and non-printable control characters from untrusted output."""
    cleaned = _ANSI_RE.sub("", text or "")
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", " ")
    cleaned = _CTRL_RE.sub("", cleaned)
    return cleaned


def truncate(text: str, max_len: int) -> str:
    if max_len <= 3 or len(text) <= max_len:
        return text
    return text[: max_len - 1] + ("…" if _supports_unicode() else ".")


class Console:
    """Thread-safe terminal renderer with subtle color, tree connectors, and live spinners."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
        self.is_dumb = os.environ.get("TERM", "").lower() == "dumb"
        self.use_color = (
            self.is_tty
            and not self.is_dumb
            and not os.environ.get("NO_COLOR")
            and _enable_windows_vt()
        )
        self.can_animate = self.is_tty and not self.is_dumb and _enable_windows_vt()
        self.unicode = _supports_unicode()
        self._active_spinner: _Spinner | None = None

        if self.unicode:
            self.g_dot = "●"
            self.g_ok = "✓"
            self.g_err = "✗"
            self.g_warn = "⚠"
            self.g_skip = "○"
            self.g_branch = "⎿"
            self.g_rule = "─"
            self.g_frames = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
        else:
            self.g_dot = "*"
            self.g_ok = "+"
            self.g_err = "x"
            self.g_warn = "!"
            self.g_skip = "-"
            self.g_branch = "|-"
            self.g_rule = "-"
            self.g_frames = ("-", "\\", "|", "/")

    def width(self) -> int:
        try:
            return max(60, min(110, shutil.get_terminal_size((88, 24)).columns))
        except Exception:
            return 88

    def _style(self, text: str, code: str) -> str:
        if not self.use_color:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self._style(text, "1")

    def dim(self, text: str) -> str:
        return self._style(text, "2")

    def cyan(self, text: str) -> str:
        return self._style(text, "36")

    def green(self, text: str) -> str:
        return self._style(text, "32")

    def yellow(self, text: str) -> str:
        return self._style(text, "33")

    def red(self, text: str) -> str:
        return self._style(text, "31")

    def _clear_spinner_line_locked(self) -> None:
        if self._active_spinner is not None and self.can_animate:
            sys.stdout.write("\r\033[2K")
            sys.stdout.flush()

    def _write_line(self, line: str, err: bool = False) -> None:
        stream = sys.stderr if err else sys.stdout
        with self._lock:
            self._clear_spinner_line_locked()
            stream.write(line + "\n")
            stream.flush()

    def blank(self) -> None:
        self._write_line("")

    def header(self, title: str, subtitle: str = "") -> None:
        w = self.width()
        head = f"{self.cyan(self.g_dot)} {self.bold(sanitize(title))}"
        if subtitle:
            head += f"  {self.dim(sanitize(subtitle))}"
        rule = self.dim(self.g_rule * min(w, 64))
        self._write_line("")
        self._write_line(head)
        self._write_line(rule)

    def section(self, title: str) -> None:
        self._write_line("")
        self._write_line(f"{self.cyan(self.g_dot)} {self.bold(sanitize(title))}")

    def kv_block(self, rows: Iterable[tuple[str, str, str]]) -> None:
        items = [(sanitize(k), sanitize(v), sanitize(note)) for k, v, note in rows]
        if not items:
            return
        pad = max(len(k) for k, _, _ in items)
        max_w = self.width()
        for k, v, note in items:
            prefix = f"  {self.dim(k.ljust(pad))}  "
            val_text = v
            if note:
                avail = max(20, max_w - pad - 6 - len(v))
                val_text = f"{v}  {self.dim(truncate(note, avail))}"
            self._write_line(prefix + val_text)

    def sub(self, text: str, err: bool = False) -> None:
        cleaned = sanitize(text)
        for idx, line in enumerate(cleaned.splitlines() or [""]):
            if not line.strip():
                continue
            lead = f"  {self.dim(self.g_branch)}  " if idx == 0 else "     "
            self._write_line(lead + self.dim(truncate(line.strip(), self.width() - 6)), err=err)

    def ok(self, message: str, detail: str = "") -> None:
        self._write_line(f"{self.green(self.g_ok)} {sanitize(message)}")
        if detail:
            self.sub(detail)

    def info(self, message: str, detail: str = "") -> None:
        self._write_line(f"{self.cyan(self.g_dot)} {sanitize(message)}")
        if detail:
            self.sub(detail)

    def skip(self, message: str, detail: str = "") -> None:
        self._write_line(f"{self.dim(self.g_skip)} {self.dim(sanitize(message))}")
        if detail:
            self.sub(detail)

    def warn(self, message: str, detail: str = "") -> None:
        self._write_line(f"{self.yellow(self.g_warn)} {self.yellow(sanitize(message))}", err=True)
        if detail:
            self.sub(detail, err=True)

    def err(self, message: str, detail: str = "") -> None:
        self._write_line(f"{self.red(self.g_err)} {self.red(sanitize(message))}", err=True)
        if detail:
            self.sub(detail, err=True)

    def table(self, headers: list[str], rows: list[list[str]]) -> None:
        clean_rows = [[sanitize(str(cell)) for cell in row] for row in rows]
        widths = [len(h) for h in headers]
        for row in clean_rows:
            for i, cell in enumerate(row):
                if i < len(widths):
                    widths[i] = max(widths[i], len(cell))
        # Clamp last column so rows don't wrap awkwardly
        max_w = self.width()
        if len(widths) > 1:
            fixed = sum(widths[:-1]) + 2 * (len(widths) - 1) + 2
            widths[-1] = min(widths[-1], max(18, max_w - fixed))

        hdr_line = "  " + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
        sep_line = "  " + "  ".join(self.g_rule * widths[i] for i in range(len(headers)))
        self._write_line(self.dim(hdr_line))
        self._write_line(self.dim(sep_line))
        for row in clean_rows:
            parts = []
            for i, cell in enumerate(row):
                if i == len(widths) - 1:
                    parts.append(truncate(cell, widths[i]))
                else:
                    parts.append(cell.ljust(widths[i]))
            self._write_line("  " + "  ".join(parts))

    def prompt(self, question: str) -> str:
        with self._lock:
            self._clear_spinner_line_locked()
        return input(f"{self.cyan('?')} {sanitize(question)}").strip()

    def spinner(self, label: str) -> "_Spinner":
        return _Spinner(self, label)


class _Spinner:
    """In-place animated status line on TTY; single clean line when piped."""

    def __init__(self, console: Console, label: str) -> None:
        self.ui = console
        self._label = sanitize(label)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start = 0.0

    def update(self, label: str) -> None:
        with self.ui._lock:
            self._label = sanitize(label)

    def _run(self) -> None:
        idx = 0
        while not self._stop.is_set():
            elapsed = int(time.monotonic() - self._start)
            with self.ui._lock:
                frame = self.ui.cyan(self.ui.g_frames[idx % len(self.ui.g_frames)])
                suffix = self.ui.dim(f" ({elapsed}s)") if elapsed >= 1 else ""
                text = truncate(self._label, max(24, self.ui.width() - 10))
                sys.stdout.write(f"\r\033[2K{frame} {text}{suffix}")
                sys.stdout.flush()
            idx += 1
            self._stop.wait(0.1)

    def __enter__(self) -> "_Spinner":
        self._start = time.monotonic()
        if self.ui.can_animate:
            with self.ui._lock:
                self.ui._active_spinner = self
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        else:
            self.ui.info(self._label)
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self.ui._lock:
            if self.ui.can_animate:
                sys.stdout.write("\r\033[2K")
                sys.stdout.flush()
            if self.ui._active_spinner is self:
                self.ui._active_spinner = None


ui = Console()
