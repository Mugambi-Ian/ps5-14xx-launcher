"""`ps5ctl dump`: Upload a local file or directory to a destination path on the PS5."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..paths import load_catalog
from ..services import ShadowMountClient
from ..transfer import (
    TransferMeter,
    count_local_payload,
    format_bytes,
    is_ps5_title_dir,
    normalize_ps5_path,
    resolve_ps5_ip,
    upload_directory,
    upload_file,
)
from ..ui import ui


def resolve_remote_dest(source: Path, raw_dest: str) -> str:
    """Resolve smart PS5 destination path (handles trailing '/' for files and /data/homebrew for title dirs)."""
    trailing_slash = raw_dest.rstrip() != "/" and raw_dest.endswith("/")
    norm = normalize_ps5_path(raw_dest)
    if source.is_file() and trailing_slash:
        return f"{norm}/{source.name}"
    if source.is_dir() and is_ps5_title_dir(source) and norm == "/data/homebrew":
        return f"/data/homebrew/{source.name}"
    return norm


def run_dump(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    source = Path(args.source).expanduser().resolve()
    if not source.exists():
        raise FileNotFoundError(f"Source path not found: {source}")

    remote_dest = resolve_remote_dest(source, args.dest)
    file_count, total_bytes = count_local_payload(source)
    kind = "directory" if source.is_dir() else "file"

    with ui.spinner("Resolving PS5 target..."):
        ps5_ip, ps5_reason = resolve_ps5_ip(args.ps5_ip, catalog)

    ui.header("ps5ctl dump", f"{kind} · {file_count:,} file(s) · {format_bytes(total_bytes)}")
    ui.kv_block(
        [
            ("Source", str(source), ""),
            ("PS5 Target", ps5_ip, ps5_reason),
            ("Destination", remote_dest, f"via {args.via}"),
        ]
    )

    if args.dry_run:
        ui.blank()
        ui.ok("Dry run complete", "Nothing was transferred")
        return 0

    ui.blank()
    meter = TransferMeter(total_bytes=total_bytes, total_files=file_count)
    if source.is_file():
        with ui.spinner(f"Uploading {source.name} -> {remote_dest}...") as sp:
            def _file_prog(sent: int, _total: int) -> None:
                rate, eta = meter.update(sent, 0)
                if meter.should_emit():
                    sp.update(meter.format_status(source.name, rate, eta, show_files=False))

            transport, note = upload_file(
                source,
                remote_dest,
                ps5_ip=ps5_ip,
                engine_url=args.engine_url,
                ftp_port=args.ftp_port,
                via=args.via,
                skip_existing=getattr(args, "skip_existing", False),
                on_progress=_file_prog,
            )
        meter.update(total_bytes, 1)
        if note:
            ui.sub(note)
        ui.ok(
            f"Uploaded {source.name} ({format_bytes(total_bytes)} in {meter.format_summary()})",
            f"{ps5_ip}:{remote_dest} via {transport}",
        )
    else:
        with ui.spinner(f"Uploading {source.name} ({file_count:,} files) -> {remote_dest}...") as sp:
            def _dir_prog(done_f: int, _tot_f: int, done_b: int, _tot_b: int) -> None:
                rate, eta = meter.update(done_b, done_f)
                if meter.should_emit():
                    sp.update(meter.format_status(source.name, rate, eta, show_files=True))

            transport, note = upload_directory(
                source,
                remote_dest,
                ps5_ip=ps5_ip,
                engine_url=args.engine_url,
                ftp_port=args.ftp_port,
                via=args.via,
                workers=args.workers,
                skip_existing=getattr(args, "skip_existing", False),
                on_progress=_dir_prog,
            )
        meter.update(total_bytes, file_count)
        if note:
            ui.sub(note)
        ui.ok(
            f"Uploaded {file_count:,} file(s) ({format_bytes(total_bytes)} in {meter.format_summary()})",
            f"{ps5_ip}:{remote_dest} via {transport}",
        )

    should_scan = args.scan or (remote_dest.startswith("/data/homebrew/") and is_ps5_title_dir(source) and not args.no_scan)
    if should_scan:
        sm = ShadowMountClient(ps5_ip, args.shadowmount_port)
        if sm.is_ready():
            try:
                res = sm.scan(reset_attempts=False)
                detail = "scan deferred (game running)" if res.get("scan_deferred") else "scanning /data/homebrew"
                ui.ok("ShadowMountPlus scan triggered", detail)
            except Exception as exc:
                ui.warn("ShadowMountPlus scan failed", str(exc))
        elif args.scan:
            ui.warn(f"ShadowMountPlus API not reachable on {ps5_ip}:{args.shadowmount_port}")

    return 0
