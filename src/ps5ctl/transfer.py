"""Shared PS5 transfer, title extraction, and target resolution utilities."""

from __future__ import annotations

from collections import deque
import ftplib
import json
import os
from pathlib import Path
import shutil
import time
from typing import Any, Callable
from zipfile import ZipFile

from .net import detect_default_route, discover_ps5_candidates, is_valid_ipv4, rank_host_ips
from .paths import DOWNLOADS_DIR, load_state, save_state
from .services import PS5UploadClient


def resolve_ps5_ip(cli_ip: str | None, catalog: dict[str, Any]) -> tuple[str, str]:
    """Resolve PS5 IPv4 from CLI -> env -> LAN discovery -> saved session."""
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
    host_ips = rank_host_ips(route, last_host_ip=str(state.get("host_ip", "")))
    if host_ips:
        cands = discover_ps5_candidates(
            host_ips[0].ip,
            host_ips[0].netmask,
            route.gateway,
            set(catalog["sony_ouis"]),
            shadowmount_port=catalog["ports"]["shadowmount"],
            last_ps5_ip=str(state.get("ps5_ip", "")),
        )
        if cands and cands[0].score >= 35:
            save_state({"ps5_ip": cands[0].ip})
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


def upload_file_ftp(
    host: str,
    port: int,
    local_file: Path,
    remote_file: str,
    on_progress: Callable[[int, int], None] | None = None,
) -> int:
    remote_norm = normalize_ps5_path(remote_file)
    remote_parent = remote_norm.rsplit("/", 1)[0] or "/"
    total = local_file.stat().st_size
    sent = 0

    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=15)
    try:
        ftp.login()
        _ftp_ensure_dir(ftp, remote_parent, set())

        def _cb(chunk: bytes) -> None:
            nonlocal sent
            sent += len(chunk)
            if on_progress:
                on_progress(sent, total)

        with local_file.open("rb") as f:
            ftp.storbinary(f"STOR {remote_norm}", f, blocksize=65536, callback=_cb)
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()
    return total


def upload_dir_ftp(
    host: str,
    port: int,
    local_dir: Path,
    remote_dir: str,
    on_progress: Callable[[int, int, int, int], None] | None = None,
) -> tuple[int, int]:
    """Upload a directory recursively over FTP, caching MKD calls. Returns (files_sent, bytes_sent)."""
    remote_root = normalize_ps5_path(remote_dir)
    all_files = [p for p in sorted(local_dir.rglob("*")) if p.is_file()]
    total_files = len(all_files)
    total_bytes = sum(p.stat().st_size for p in all_files)
    sent_files = 0
    sent_bytes = 0
    created_dirs: set[str] = set()

    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=15)
    try:
        ftp.login()
        _ftp_ensure_dir(ftp, remote_root, created_dirs)

        for p in all_files:
            rel = p.relative_to(local_dir)
            remote_file = f"{remote_root}/{rel.as_posix()}"
            remote_parent = remote_file.rsplit("/", 1)[0]
            _ftp_ensure_dir(ftp, remote_parent, created_dirs)

            def _cb(chunk: bytes) -> None:
                nonlocal sent_bytes
                sent_bytes += len(chunk)
                if on_progress:
                    on_progress(sent_files, total_files, sent_bytes, total_bytes)

            with p.open("rb") as f:
                ftp.storbinary(f"STOR {remote_file}", f, blocksize=65536, callback=_cb)
            sent_files += 1
            if on_progress:
                on_progress(sent_files, total_files, sent_bytes, total_bytes)
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()

    return sent_files, sent_bytes


def upload_directory(
    local_dir: Path,
    remote_dir: str,
    ps5_ip: str,
    engine_url: str,
    ftp_port: int = 2121,
    via: str = "auto",
    on_progress: Callable[[int, int, int, int], None] | None = None,
) -> tuple[str, str | None]:
    """Upload a directory via PS5Upload (preferred) or FTP fallback.

    Returns (transport_used, fallback_note).
    """
    remote_norm = normalize_ps5_path(remote_dir)
    fallback_note: str | None = None

    if via in {"auto", "ps5upload"}:
        client = PS5UploadClient(engine_url)
        if client.is_ready():
            try:
                client.upload_dir(ps5_ip, local_dir, remote_norm, on_progress=on_progress)
                return "PS5Upload", None
            except Exception as exc:
                if via == "ps5upload":
                    raise
                fallback_note = f"PS5Upload unavailable ({exc}); fell back to FTP :{ftp_port}"
        elif via == "ps5upload":
            raise RuntimeError(f"PS5Upload engine is not reachable at {engine_url}")
        else:
            fallback_note = f"PS5Upload engine not running; using FTP :{ftp_port}"

    upload_dir_ftp(ps5_ip, ftp_port, local_dir, remote_norm, on_progress=on_progress)
    return f"FTP :{ftp_port}", fallback_note
