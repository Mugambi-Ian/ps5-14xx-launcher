"""Shared PS5 transfer, title extraction, and target resolution utilities."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import ftplib
import io
import json
import os
from pathlib import Path
from queue import Empty, Queue
import shutil
import socket
import threading
import time
from typing import Any, Callable
from zipfile import ZipFile

from .net import (
    detect_default_route,
    discover_ps5_across_interfaces,
    is_valid_ipv4,
    list_host_interfaces,
)
from .paths import DOWNLOADS_DIR, load_state, save_state
from .services import PS5UploadClient


def resolve_ps5_ip(
    cli_ip: str | None,
    catalog: dict[str, Any],
    *,
    prefer_wired: bool = True,
) -> tuple[str, str]:
    """Resolve PS5 IPv4 from CLI -> env -> multi-interface discovery (wired preferred) -> saved session."""
    if cli_ip:
        if not is_valid_ipv4(cli_ip):
            raise ValueError(f"Invalid PS5 IPv4: {cli_ip}")
        return cli_ip, "CLI"
    env_ip = os.environ.get("PS5_ADDR", "").strip()
    if env_ip:
        if not is_valid_ipv4(env_ip):
            raise ValueError(f"Invalid PS5_ADDR env IPv4: {env_ip}")
        return env_ip, "PS5_ADDR env"

    state = load_state()
    route = detect_default_route()
    interfaces = list_host_interfaces(include_link_local=True)
    if interfaces:
        cands = discover_ps5_across_interfaces(
            interfaces,
            route.gateway,
            set(catalog["sony_ouis"]),
            shadowmount_port=catalog["ports"]["shadowmount"],
            last_ps5_ip=str(state.get("ps5_ip", "")),
            prefer_wired=prefer_wired,
        )
        if cands and cands[0].score >= 35:
            updates: dict[str, Any] = {"ps5_ip": cands[0].ip}
            if cands[0].iface_kind in {"wired", "sharing"} and cands[0].host_ip:
                updates["host_ip"] = cands[0].host_ip
                updates["direct_iface"] = cands[0].iface
            save_state(updates)
            return cands[0].ip, cands[0].reason

    if state.get("ps5_ip") and is_valid_ipv4(str(state["ps5_ip"])):
        return str(state["ps5_ip"]), "last session"
    raise ValueError("Could not infer PS5 IPv4 on LAN. Pass --ps5-ip <IPv4>.")


def normalize_ps5_path(remote_path: str) -> str:
    raw = (remote_path or "").strip()
    if not raw.startswith("/"):
        raise ValueError(f"PS5 destination must be an absolute path starting with '/': {remote_path!r}")
    parts = [p for p in raw.split("/") if p]
    if any(p == ".." for p in parts):
        raise ValueError(f"PS5 destination must not contain '..': {remote_path!r}")
    return "/" + "/".join(parts)


def is_ps5_title_dir(path: Path) -> bool:
    return path.is_dir() and (path / "eboot.bin").is_file() and (path / "sce_sys" / "param.json").is_file()


def read_title_id_from_dir(path: Path) -> str:
    param_path = path / "sce_sys" / "param.json"
    if param_path.is_file():
        try:
            data = json.loads(param_path.read_text(encoding="utf-8"))
            tid = str(data.get("titleId") or "").strip()
            if tid:
                return tid
        except (OSError, ValueError):
            pass
    return path.name


def find_title_prefixes_in_zip(zip_path: Path) -> list[tuple[str, str]]:
    """Return (title_id, archive_prefix) pairs for complete PS5 PPSA* title folders in a ZIP."""
    found: list[tuple[str, str]] = []
    with ZipFile(zip_path) as archive:
        names = set(archive.namelist())
        for name in sorted(names):
            if not name.endswith("/eboot.bin"):
                continue
            prefix = name[: -len("/eboot.bin")]
            if f"{prefix}/sce_sys/param.json" not in names:
                continue
            title_id = prefix.rsplit("/", 1)[-1]
            if title_id.upper().startswith("PPSA"):
                found.append((title_id, prefix))
    return found


def extract_title_folder(zip_path: Path, prefix: str, title_id: str, dest_root: Path = DOWNLOADS_DIR / "extracted") -> Path:
    destination = dest_root / title_id
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True, exist_ok=True)
    prefix = prefix.rstrip("/") + "/"
    dest_resolved = str(destination.resolve())
    with ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if not info.filename.startswith(prefix):
                continue
            rel = info.filename[len(prefix):]
            if not rel:
                continue
            target = (destination / rel).resolve()
            if os.path.commonpath((dest_resolved, str(target))) != dest_resolved:
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out, length=1024 * 1024)
    if not is_ps5_title_dir(destination):
        raise RuntimeError(f"Archive {zip_path.name} did not extract a complete PS5 title folder for {title_id}")
    return destination


def count_local_payload(path: Path) -> tuple[int, int]:
    """Return (file_count, total_bytes) for a file or directory."""
    if path.is_file():
        return 1, path.stat().st_size
    files = 0
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            files += 1
            total += p.stat().st_size
    return files, total


def format_bytes(size: int) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(size)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{size} B"


def format_duration(seconds: float) -> str:
    secs = max(0, int(round(seconds)))
    if secs < 60:
        return f"{secs}s"
    mins, rem = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {rem:02d}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h {mins:02d}m"


def format_rate(bytes_per_sec: float) -> str:
    return f"{format_bytes(int(max(0.0, bytes_per_sec)))}/s"


class TransferMeter:
    """Smoothed transfer throughput (sliding window) and ETA tracker."""

    def __init__(self, total_bytes: int, total_files: int = 1, window_secs: float = 3.0) -> None:
        self.total_bytes = max(0, total_bytes)
        self.total_files = max(1, total_files)
        self.window_secs = window_secs
        now = time.monotonic()
        self.start_time = now
        self.last_emit = 0.0
        self._samples: deque[tuple[float, int]] = deque([(now, 0)])
        self.done_bytes = 0
        self.done_files = 0

    def update(self, done_bytes: int, done_files: int = 0, now: float | None = None) -> tuple[float, float | None]:
        ts = time.monotonic() if now is None else now
        self.done_bytes = max(0, done_bytes)
        self.done_files = max(0, done_files)
        self._samples.append((ts, self.done_bytes))
        cutoff = ts - self.window_secs
        while len(self._samples) > 2 and self._samples[0][0] < cutoff:
            self._samples.popleft()

        oldest_t, oldest_b = self._samples[0]
        dt = ts - oldest_t
        rate = (self.done_bytes - oldest_b) / dt if dt > 0.05 else 0.0
        if rate <= 0 and (ts - self.start_time) > 0.05 and self.done_bytes > 0:
            rate = self.done_bytes / (ts - self.start_time)

        remaining = max(0, self.total_bytes - self.done_bytes)
        eta = (remaining / rate) if (rate > 0 and self.total_bytes > 0) else None
        return rate, eta

    def should_emit(self, interval: float = 0.12) -> bool:
        now = time.monotonic()
        if now - self.last_emit >= interval or (self.total_bytes > 0 and self.done_bytes >= self.total_bytes):
            self.last_emit = now
            return True
        return False

    def format_status(self, label: str, rate: float, eta: float | None, show_files: bool = False) -> str:
        pct = int((self.done_bytes * 100) / self.total_bytes) if self.total_bytes > 0 else 100
        parts = [label]
        if show_files and self.total_files > 1:
            parts.append(f"{self.done_files:,}/{self.total_files:,}")
        parts.append(f"{pct}%")
        parts.append(f"{format_bytes(self.done_bytes)}/{format_bytes(self.total_bytes)}")
        if rate > 0:
            parts.append(format_rate(rate))
        if eta is not None:
            parts.append(f"ETA {format_duration(eta)}")
        return " · ".join(parts)

    def format_summary(self, now: float | None = None) -> str:
        elapsed = max(0.01, (time.monotonic() if now is None else now) - self.start_time)
        avg_rate = self.done_bytes / elapsed if self.done_bytes > 0 else (self.total_bytes / elapsed if self.total_bytes > 0 else 0.0)
        return f"{format_duration(elapsed)} · avg {format_rate(avg_rate)}"


def _ftp_ensure_dir(ftp: ftplib.FTP, remote_dir: str, created: set[str]) -> None:
    norm = normalize_ps5_path(remote_dir)
    if norm in created or norm == "/":
        return
    cur = ""
    for part in norm.strip("/").split("/"):
        cur += "/" + part
        if cur in created:
            continue
        try:
            ftp.mkd(cur)
        except ftplib.error_perm:
            pass
        created.add(cur)


_FTP_BLOCKSIZE = 2 * 1024 * 1024  # 2 MB chunks to saturate Gigabit / 2.5GbE LAN
_FTP_SNDBUF_CANDIDATES = (4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024)
_FTP_MAX_WORKERS = 16
_FTP_TRANSIENT_ERRORS = (
    EOFError,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    TimeoutError,
    socket.timeout,
    ftplib.error_temp,
)


def _tune_data_socket(conn: socket.socket) -> None:
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    for size in _FTP_SNDBUF_CANDIDATES:
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, size)
            break
        except OSError:
            continue
    if hasattr(socket, "IP_TOS"):
        try:
            conn.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0x08)  # IPTOS_THROUGHPUT
        except OSError:
            pass


def _open_tuned_ftp(host: str, port: int) -> ftplib.FTP:
    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=20)
    if ftp.sock is not None:
        try:
            ftp.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    ftp.login()
    # Set binary mode once per session instead of repeating TYPE I on every file.
    ftp.voidcmd("TYPE I")
    return ftp


def _close_ftp_quiet(ftp: ftplib.FTP) -> None:
    try:
        ftp.quit()
    except Exception:
        try:
            ftp.close()
        except Exception:
            pass


def _stor_binary_tuned(
    ftp: ftplib.FTP,
    remote_file: str,
    local_file: Path,
    on_chunk: Callable[[int], None] | None = None,
) -> None:
    file_size = local_file.stat().st_size
    with ftp.transfercmd(f"STOR {remote_file}") as conn:
        _tune_data_socket(conn)
        with local_file.open("rb") as f:
            if file_size == 0:
                pass
            else:
                use_sendfile = hasattr(conn, "sendfile") and hasattr(os, "sendfile")
                offset = 0
                if use_sendfile:
                    try:
                        while offset < file_size:
                            chunk = min(_FTP_BLOCKSIZE, file_size - offset)
                            sent = conn.sendfile(f, offset=offset, count=chunk)
                            if sent <= 0:
                                break
                            offset += sent
                            if on_chunk:
                                on_chunk(sent)
                    except _FTP_TRANSIENT_ERRORS:
                        raise
                    except (OSError, AttributeError, ValueError):
                        # Fallback to buffered userspace read/sendall from current offset.
                        f.seek(offset)
                        use_sendfile = False
                if not use_sendfile:
                    while True:
                        buf = f.read(_FTP_BLOCKSIZE)
                        if not buf:
                            break
                        conn.sendall(buf)
                        if on_chunk:
                            on_chunk(len(buf))
    ftp.voidresp()


def open_ftp(host: str, port: int = 2121) -> ftplib.FTP:
    """Open an anonymous tuned FTP connection to the PS5."""
    return _open_tuned_ftp(host, port)


def ftp_file_size(ftp: ftplib.FTP, remote_file: str) -> int | None:
    """Return remote file byte size over FTP, or None if missing/unavailable."""
    norm = normalize_ps5_path(remote_file)
    try:
        size = ftp.size(norm)
        return int(size) if size is not None else None
    except ftplib.all_errors:
        return None


def ftp_upload_bytes(ftp: ftplib.FTP, remote_file: str, data: bytes) -> None:
    """Upload raw bytes to a remote PS5 path over an existing FTP session."""
    norm = normalize_ps5_path(remote_file)
    parent = norm.rsplit("/", 1)[0] or "/"
    _ftp_ensure_dir(ftp, parent, set())
    ftp.storbinary(f"STOR {norm}", io.BytesIO(data))


def ftp_upload_local_file(ftp: ftplib.FTP, local_file: Path, remote_file: str) -> int:
    """Upload a local file to a remote PS5 path over an existing FTP session."""
    norm = normalize_ps5_path(remote_file)
    parent = norm.rsplit("/", 1)[0] or "/"
    _ftp_ensure_dir(ftp, parent, set())
    _stor_binary_tuned(ftp, norm, local_file)
    return local_file.stat().st_size


def upload_file_ftp(
    host: str,
    port: int,
    local_file: Path,
    remote_file: str,
    skip_existing: bool = False,
    on_progress: Callable[[int, int], None] | None = None,
) -> int:
    remote_norm = normalize_ps5_path(remote_file)
    remote_parent = remote_norm.rsplit("/", 1)[0] or "/"
    total = local_file.stat().st_size

    for attempt in range(3):
        sent = 0
        ftp = _open_tuned_ftp(host, port)
        try:
            _ftp_ensure_dir(ftp, remote_parent, set())
            if skip_existing and ftp_file_size(ftp, remote_norm) == total:
                if on_progress:
                    on_progress(total, total)
                return total

            def _on_chunk(n: int) -> None:
                nonlocal sent
                sent += n
                if on_progress:
                    on_progress(sent, total)

            _stor_binary_tuned(ftp, remote_norm, local_file, on_chunk=_on_chunk)
            return total
        except _FTP_TRANSIENT_ERRORS:
            if attempt >= 2:
                raise
            time.sleep(0.35 * (attempt + 1))
        finally:
            _close_ftp_quiet(ftp)
    return total


def _sort_files_lpt(files: list[Path]) -> list[tuple[Path, int]]:
    """Sort files largest-first (Longest Processing Time) so big files don't tail on 1 worker."""
    sized = [(p, p.stat().st_size) for p in files]
    sized.sort(key=lambda item: (-item[1], item[0].as_posix()))
    return sized


def upload_dir_ftp(
    host: str,
    port: int,
    local_dir: Path,
    remote_dir: str,
    workers: int = 6,
    skip_existing: bool = False,
    on_progress: Callable[[int, int, int, int], None] | None = None,
) -> tuple[int, int]:
    """Upload a directory over parallel zero-copy FTP connections. Returns (files_sent, bytes_sent)."""
    remote_root = normalize_ps5_path(remote_dir)
    all_files = [p for p in local_dir.rglob("*") if p.is_file()]
    sized_files = _sort_files_lpt(all_files)
    total_files = len(sized_files)
    total_bytes = sum(sz for _, sz in sized_files)

    # 1. Pre-create all unique remote directories once on a single control connection.
    unique_dirs = {remote_root}
    for p, _ in sized_files:
        rel_parent = p.relative_to(local_dir).parent.as_posix()
        if rel_parent and rel_parent != ".":
            unique_dirs.add(f"{remote_root}/{rel_parent}")

    prep_ftp = _open_tuned_ftp(host, port)
    try:
        created: set[str] = set()
        for d in sorted(unique_dirs):
            _ftp_ensure_dir(prep_ftp, d, created)
    finally:
        _close_ftp_quiet(prep_ftp)

    if total_files == 0:
        return 0, 0

    # 2. Fan out file uploads (largest first) across N persistent zero-copy FTP workers.
    num_workers = max(1, min(workers, total_files, _FTP_MAX_WORKERS))
    work_q: Queue[tuple[Path, str, int]] = Queue()
    for p, sz in sized_files:
        rel = p.relative_to(local_dir).as_posix()
        work_q.put((p, f"{remote_root}/{rel}", sz))

    prog_lock = threading.Lock()
    sent_files = 0
    sent_bytes = 0

    def _worker() -> None:
        nonlocal sent_files, sent_bytes
        ftp = _open_tuned_ftp(host, port)
        try:
            while True:
                try:
                    local_path, remote_path, file_size = work_q.get_nowait()
                except Empty:
                    break

                if skip_existing and ftp_file_size(ftp, remote_path) == file_size:
                    with prog_lock:
                        sent_bytes += file_size
                        sent_files += 1
                        if on_progress:
                            on_progress(sent_files, total_files, sent_bytes, total_bytes)
                    continue

                for attempt in range(3):
                    file_sent = 0

                    def _on_chunk(n: int) -> None:
                        nonlocal sent_bytes, file_sent
                        file_sent += n
                        with prog_lock:
                            sent_bytes += n
                            if on_progress:
                                on_progress(sent_files, total_files, sent_bytes, total_bytes)

                    try:
                        _stor_binary_tuned(ftp, remote_path, local_path, on_chunk=_on_chunk)
                        break
                    except _FTP_TRANSIENT_ERRORS:
                        # Roll back partial byte count before retrying on a fresh connection.
                        if file_sent:
                            with prog_lock:
                                sent_bytes = max(0, sent_bytes - file_sent)
                        _close_ftp_quiet(ftp)
                        if attempt >= 2:
                            raise
                        time.sleep(0.35 * (attempt + 1))
                        ftp = _open_tuned_ftp(host, port)

                with prog_lock:
                    sent_files += 1
                    if on_progress:
                        on_progress(sent_files, total_files, sent_bytes, total_bytes)
        finally:
            _close_ftp_quiet(ftp)

    with ThreadPoolExecutor(max_workers=num_workers) as pool:
        futs = [pool.submit(_worker) for _ in range(num_workers)]
        for fut in as_completed(futs):
            fut.result()

    return sent_files, sent_bytes


def upload_file(
    local_file: Path,
    remote_file: str,
    ps5_ip: str,
    engine_url: str,
    ftp_port: int = 2121,
    via: str = "auto",
    skip_existing: bool = False,
    on_progress: Callable[[int, int], None] | None = None,
) -> tuple[str, str | None]:
    """Upload a single file via PS5Upload AVA1 (preferred, with auto-helper) or zero-copy tuned FTP."""
    remote_norm = normalize_ps5_path(remote_file)
    total = local_file.stat().st_size
    fallback_note: str | None = None

    if via in {"auto", "ps5upload"}:
        client = PS5UploadClient(engine_url)
        ready = client.is_ready()
        if not ready and via == "ps5upload":
            ready = client.launch_if_installed()
        if ready:
            try:
                def _job_prog(_df: int, _tf: int, db: int, tb: int) -> None:
                    if on_progress:
                        on_progress(db, tb or total)

                client.upload_file(ps5_ip, local_file, remote_norm, on_progress=_job_prog)
                return "PS5Upload (AVA1)", None
            except Exception as exc:
                if via == "ps5upload":
                    raise
                fallback_note = f"PS5Upload unavailable ({exc}); fell back to zero-copy FTP :{ftp_port}"
        elif via == "ps5upload":
            raise RuntimeError(f"PS5Upload engine is not reachable at {engine_url}")
        else:
            fallback_note = f"PS5Upload engine not running; using zero-copy FTP :{ftp_port}"

    upload_file_ftp(
        ps5_ip,
        ftp_port,
        local_file,
        remote_norm,
        skip_existing=skip_existing,
        on_progress=on_progress,
    )
    return f"FTP :{ftp_port} (zero-copy)", fallback_note


def upload_directory(
    local_dir: Path,
    remote_dir: str,
    ps5_ip: str,
    engine_url: str,
    ftp_port: int = 2121,
    via: str = "auto",
    workers: int = 6,
    skip_existing: bool = False,
    on_progress: Callable[[int, int, int, int], None] | None = None,
) -> tuple[str, str | None]:
    """Upload a directory via PS5Upload AVA1 (preferred, with auto-helper) or parallel zero-copy FTP."""
    remote_norm = normalize_ps5_path(remote_dir)
    fallback_note: str | None = None

    if via in {"auto", "ps5upload"}:
        client = PS5UploadClient(engine_url)
        ready = client.is_ready()
        if not ready and via == "ps5upload":
            ready = client.launch_if_installed()
        if ready:
            try:
                client.upload_dir(
                    ps5_ip,
                    local_dir,
                    remote_norm,
                    skip_existing=True if (skip_existing or via == "auto") else False,
                    on_progress=on_progress,
                )
                return "PS5Upload (AVA1)", None
            except Exception as exc:
                if via == "ps5upload":
                    raise
                fallback_note = f"PS5Upload unavailable ({exc}); fell back to parallel FTP :{ftp_port} ({workers}w)"
        elif via == "ps5upload":
            raise RuntimeError(f"PS5Upload engine is not reachable at {engine_url}")
        else:
            fallback_note = f"PS5Upload engine not running; using parallel zero-copy FTP :{ftp_port} ({workers}w)"

    upload_dir_ftp(
        ps5_ip,
        ftp_port,
        local_dir,
        remote_norm,
        workers=workers,
        skip_existing=skip_existing,
        on_progress=on_progress,
    )
    return f"FTP :{ftp_port} ({workers}w · zero-copy)", fallback_note
