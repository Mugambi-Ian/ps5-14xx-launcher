"""Clean, thread-safe, width-aware Claude Code-style terminal UI (stdlib-only)."""

from __future__ import annotations

import os
import re
import shutil
import sys
import textwrap
import threading
import time
from typing import Callable, Iterable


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


def visible_len(text: str) -> int:
    """Length of text excluding ANSI escape codes."""
    return len(_ANSI_RE.sub("", text))


def truncate(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= 2:
        return text[:max_len]
    return text[: max_len - 1] + ("…" if _supports_unicode() else ".")


class Console:
    """Thread-safe terminal renderer with strict width bounds, hanging indents, and live spinners."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
        self.is_dumb = os.environ.get("TERM", "").lower() == "dumb"
        vt_ok = _enable_windows_vt()
        self.use_color = self.is_tty and not self.is_dumb and not os.environ.get("NO_COLOR") and vt_ok
        self.can_animate = self.is_tty and not self.is_dumb and vt_ok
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

    def term_columns(self) -> int:
        """Actual terminal column width (never inflated above real pane width)."""
        try:
            cols = shutil.get_terminal_size((80, 24)).columns
            return max(20, cols)
        except Exception:
            return 80

    def width(self) -> int:
        """Safe usable line width: leaves 1 column margin so terminals never auto-wrap."""
        return max(20, min(100, self.term_columns() - 1))

    def _style(self, text: str, code: str) -> str:
        if not self.use_color or not text:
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
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()

    def _write_line(self, line: str, err: bool = False) -> None:
        stream = sys.stderr if err else sys.stdout
        with self._lock:
            self._clear_spinner_line_locked()
            if err:
                sys.stdout.flush()
            # Emit leading \r on TTYs as a safety net against any subprocess toggling -onlcr.
            prefix = "\r" if self.is_tty else ""
            stream.write(prefix + line + "\n")
            stream.flush()

    def _emit_wrapped(
        self,
        first_prefix_plain: str,
        first_prefix_styled: str,
        cont_prefix: str,
        text: str,
        style_fn: Callable[[str], str] | None = None,
        err: bool = False,
    ) -> None:
        cleaned = sanitize(text)
        avail = max(12, self.width() - len(first_prefix_plain))
        paragraphs = [p.strip() for p in cleaned.splitlines() if p.strip()]
        if not paragraphs:
            return

        first_line_emitted = False
        for para in paragraphs:
            wrapped = textwrap.wrap(
                para,
                width=avail,
                break_long_words=True,
                break_on_hyphens=False,
            ) or [para]
            for seg in wrapped:
                styled_seg = style_fn(seg) if style_fn else seg
                if not first_line_emitted:
                    self._write_line(first_prefix_styled + styled_seg, err=err)
                    first_line_emitted = True
                else:
                    self._write_line(cont_prefix + styled_seg, err=err)

    def blank(self) -> None:
        self._write_line("")

    def header(self, title: str, subtitle: str = "") -> None:
        w = self.width()
        clean_title = sanitize(title)
        clean_sub = sanitize(subtitle)
        head_plain = f"{self.g_dot} {clean_title}"
        head = f"{self.cyan(self.g_dot)} {self.bold(clean_title)}"
        self._write_line("")
        if clean_sub and len(head_plain) + 2 + len(clean_sub) <= w:
            self._write_line(f"{head}  {self.dim(clean_sub)}")
        else:
            self._write_line(head)
            if clean_sub:
                self._emit_wrapped("  ", "  ", "  ", clean_sub, style_fn=self.dim)
        self._write_line(self.dim(self.g_rule * min(w, 60)))

    def section(self, title: str) -> None:
        self._write_line("")
        self._emit_wrapped(
            f"{self.g_dot} ",
            f"{self.cyan(self.g_dot)} ",
            "  ",
            title,
            style_fn=self.bold,
        )

    def kv_block(self, rows: Iterable[tuple[str, str, str]]) -> None:
        items = [(sanitize(k), sanitize(v), sanitize(note)) for k, v, note in rows]
        if not items:
            return
        w = self.width()
        pad = max(len(k) for k, _, _ in items)
        indent_len = 2 + pad + 2
        cont_indent = " " * indent_len

        for k, v, note in items:
            lead_plain = f"  {k.ljust(pad)}  "
            lead_styled = f"  {self.dim(k.ljust(pad))}  "
            # Fit key + value + note on one line if it stays strictly inside terminal width.
            if note and (indent_len + len(v) + 2 + len(note) <= w):
                self._write_line(f"{lead_styled}{v}  {self.dim(note)}")
            elif not note and (indent_len + len(v) <= w):
                self._write_line(f"{lead_styled}{v}")
            else:
                # Wrap value cleanly under the value column, then place note aligned underneath.
                if indent_len + len(v) <= w:
                    self._write_line(f"{lead_styled}{v}")
                else:
                    self._emit_wrapped(lead_plain, lead_styled, cont_indent, v)
                if note:
                    self._emit_wrapped(cont_indent, cont_indent, cont_indent, note, style_fn=self.dim)

    def sub(self, text: str, err: bool = False) -> None:
        lead_plain = f"  {self.g_branch}  "
        lead_styled = f"  {self.dim(self.g_branch)}  "
        cont = " " * len(lead_plain)
        self._emit_wrapped(lead_plain, lead_styled, cont, text, style_fn=self.dim, err=err)

    def log_line(self, timestamp: str, message: str) -> None:
        """Compact aligned log entry with hanging indent (e.g. for live host.js traffic)."""
        ts = sanitize(timestamp)
        lead_plain = f"  {ts}  " if ts else "  "
        lead_styled = f"  {self.dim(ts)}  " if ts else "  "
        cont = " " * len(lead_plain)
        self._emit_wrapped(lead_plain, lead_styled, cont, message, style_fn=self.dim)

    def ok(self, message: str, detail: str = "") -> None:
        self._emit_wrapped(f"{self.g_ok} ", f"{self.green(self.g_ok)} ", "  ", message)
        if detail:
            self.sub(detail)

    def info(self, message: str, detail: str = "") -> None:
        self._emit_wrapped(f"{self.g_dot} ", f"{self.cyan(self.g_dot)} ", "  ", message)
        if detail:
            self.sub(detail)

    def skip(self, message: str, detail: str = "") -> None:
        self._emit_wrapped(f"{self.g_skip} ", f"{self.dim(self.g_skip)} ", "  ", message, style_fn=self.dim)
        if detail:
            self.sub(detail)

    def warn(self, message: str, detail: str = "") -> None:
        self._emit_wrapped(f"{self.g_warn} ", f"{self.yellow(self.g_warn)} ", "  ", message, style_fn=self.yellow, err=True)
        if detail:
            self.sub(detail, err=True)

    def err(self, message: str, detail: str = "") -> None:
        self._emit_wrapped(f"{self.g_err} ", f"{self.red(self.g_err)} ", "  ", message, style_fn=self.red, err=True)
        if detail:
            self.sub(detail, err=True)

    def table(self, headers: list[str], rows: list[list[str]]) -> None:
        clean_rows = [[sanitize(str(cell)) for cell in row] for row in rows]
        widths = [len(h) for h in headers]
        for row in clean_rows:
            for i, cell in enumerate(row):
                if i < len(widths):
                    widths[i] = max(widths[i], len(cell))

        w = self.width()
        gaps = 2 * (len(widths) - 1) + 2
        if sum(widths) + gaps > w and len(widths) > 1:
            # Shrink columns from right to left so total width NEVER exceeds terminal width.
            overflow = (sum(widths) + gaps) - w
            for idx in range(len(widths) - 1, -1, -1):
                if overflow <= 0:
                    break
                min_col = max(len(headers[idx]), 8)
                can_cut = max(0, widths[idx] - min_col)
                cut = min(can_cut, overflow)
                widths[idx] -= cut
                overflow -= cut

        hdr_line = "  " + "  ".join(truncate(h, widths[i]).ljust(widths[i]) for i, h in enumerate(headers))
        sep_line = "  " + "  ".join(self.g_rule * widths[i] for i in range(len(headers)))
        self._write_line(self.dim(hdr_line.rstrip()))
        self._write_line(self.dim(sep_line.rstrip()))
        for row in clean_rows:
            parts = []
            for i, cell in enumerate(row):
                fitted = truncate(cell, widths[i])
                parts.append(fitted if i == len(row) - 1 else fitted.ljust(widths[i]))
            self._write_line("  " + "  ".join(parts))

    def prompt(self, question: str) -> str:
        with self._lock:
            self._clear_spinner_line_locked()
        return input(f"{self.cyan('?')} {sanitize(question)}").strip()

    def spinner(self, label: str) -> "_Spinner":
        return _Spinner(self, label)


class _Spinner:
    """Single-line animated status on TTY that strictly never exceeds terminal width."""

    def __init__(self, console: Console, label: str) -> None:
        self.ui = console
        self._label = sanitize(label)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start = 0.0
        self._animated = False

    def update(self, label: str) -> None:
        with self.ui._lock:
            self._label = sanitize(label)

    def _run(self) -> None:
        idx = 0
        while not self._stop.is_set():
            elapsed = int(time.monotonic() - self._start)
            with self.ui._lock:
                frame_raw = self.ui.g_frames[idx % len(self.ui.g_frames)]
                suffix_raw = f" ({elapsed}s)" if elapsed >= 1 else ""
                # Reserve 1 safety column so the spinner can NEVER trigger terminal line wrap.
                max_cols = self.ui.term_columns() - 1
                budget = max_cols - len(frame_raw) - 1 - len(suffix_raw)
                text = truncate(self._label, max(1, budget))
                line = f"{self.ui.cyan(frame_raw)} {text}{self.ui.dim(suffix_raw)}"
                sys.stdout.write(f"\r\033[K{line}")
                sys.stdout.flush()
            idx += 1
            self._stop.wait(0.1)

    def __enter__(self) -> "_Spinner":
        self._start = time.monotonic()
        if self.ui.can_animate and self.ui.term_columns() >= 30:
            self._animated = True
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
            if self._animated:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()
            if self.ui._active_spinner is self:
                self.ui._active_spinner = None


ui = Console()
