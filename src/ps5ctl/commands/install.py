"""`ps5ctl install`: Install a local .pkg, .zip, PS5 title folder, or .elf payload onto the PS5."""

from __future__ import annotations

import argparse
from pathlib import Path
from zipfile import BadZipFile

from ..elfldr import send_elf, verify_elf64_x86_64
from ..paths import load_catalog
from ..services import PS5UploadClient, ShadowMountClient
from ..transfer import (
    TransferMeter,
    count_local_payload,
    extract_title_folder,
    find_title_prefixes_in_zip,
    format_bytes,
    is_ps5_title_dir,
    read_title_id_from_dir,
    resolve_ps5_ip,
    upload_directory,
    upload_file_ftp,
)
from ..ui import ui


def detect_install_kind(path: Path) -> str:
    if path.is_dir():
        if is_ps5_title_dir(path):
            return "title_dir"
        raise ValueError(f"Directory is not a complete PS5 title folder (missing eboot.bin or sce_sys/param.json): {path}")
    suffix = path.suffix.lower()
    if suffix == ".pkg":
        return "pkg"
    if suffix == ".zip":
        return "zip"
    if suffix in {".elf", ".bin"}:
        return "elf"
    raise ValueError(f"Unsupported install target {path.name!r} (expected .pkg, .zip, .elf, or PS5 title folder)")


def _check_pkg_header(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            magic = f.read(4)
        return magic in {b"\x7fCNT", b"\x7fPKG"}
    except OSError:
        return False


def _trigger_scan(ps5_ip: str, shadowmount_port: int) -> None:
    sm = ShadowMountClient(ps5_ip, shadowmount_port)
    if sm.is_ready():
        try:
            res = sm.scan(reset_attempts=False)
            detail = "scan deferred (game running)" if res.get("scan_deferred") else "scanning /data/homebrew"
            ui.ok("ShadowMountPlus scan triggered", detail)
        except Exception as exc:
            ui.warn("ShadowMountPlus scan failed", str(exc))
    else:
        ui.warn(
            f"ShadowMountPlus API not reachable on {ps5_ip}:{shadowmount_port}",
            f"Open http://{ps5_ip}:{shadowmount_port}/ to scan /data/homebrew",
        )


def run_install(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    target = Path(args.path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Install path not found: {target}")

    kind = detect_install_kind(target)
    file_count, total_bytes = count_local_payload(target)

    with ui.spinner("Resolving PS5 target..."):
        ps5_ip, ps5_reason = resolve_ps5_ip(args.ps5_ip, catalog)

    ui.header("ps5ctl install", f"{kind} · {target.name} · {format_bytes(total_bytes)}")
    ui.kv_block(
        [
            ("Source", str(target), f"{file_count:,} file(s)"),
            ("PS5 Target", ps5_ip, ps5_reason),
        ]
    )

    if kind == "elf":
        ok, detail = verify_elf64_x86_64(target)
        if not ok:
            raise ValueError(f"{target.name}: {detail}")
        if args.dry_run:
            ui.blank()
            ui.ok(f"Dry run: would send {target.name} to {ps5_ip}:{args.elf_port}")
            return 0
        ui.blank()
        with ui.spinner(f"Sending {target.name} to {ps5_ip}:{args.elf_port}..."):
            sent, resp, closed = send_elf(target, ps5_ip, args.elf_port, eof_wait=8.0)
        ui.ok(f"Sent {target.name} ({sent:,} bytes)", resp or ("loader closed cleanly" if closed else ""))
        return 0

    if kind == "pkg":
        if total_bytes == 0:
            raise ValueError(f"PKG file is empty: {target}")
        if not _check_pkg_header(target):
            ui.warn("Unexpected PKG magic header (expected 7f434e54 / 7f504b47)", "continuing anyway")
        if args.dry_run:
            ui.blank()
            ui.ok(f"Dry run: would install {target.name} on {ps5_ip}")
            return 0

        ui.blank()
        client = PS5UploadClient(args.engine_url)
        if args.via in {"auto", "ps5upload"} and client.is_ready():
            try:
                with ui.spinner(f"Installing {target.name} via PS5Upload..."):
                    client.install_pkg(ps5_ip, target)
                ui.ok(f"Installed {target.name}", f"on {ps5_ip} via PS5Upload")
                return 0
            except Exception as exc:
                if args.via == "ps5upload":
                    raise
                ui.warn("PS5Upload PKG install failed — staging via FTP to /data/nexHEN/pkgs/", str(exc))
        elif args.via == "ps5upload":
            raise RuntimeError(f"PS5Upload engine is not reachable at {args.engine_url}")

        remote_pkg = f"/data/nexHEN/pkgs/{target.name}"
        meter = TransferMeter(total_bytes=total_bytes, total_files=1)
        with ui.spinner(f"Uploading {target.name} -> {remote_pkg}...") as sp:
            def _prog(sent: int, _total: int) -> None:
                rate, eta = meter.update(sent, 0)
                if meter.should_emit():
                    sp.update(meter.format_status(target.name, rate, eta, show_files=False))

            upload_file_ftp(
                ps5_ip,
                args.ftp_port,
                target,
                remote_pkg,
                skip_existing=getattr(args, "skip_existing", False),
                on_progress=_prog,
            )
        meter.update(total_bytes, 1)
        ui.ok(
            f"Staged {target.name} ({format_bytes(total_bytes)} in {meter.format_summary()})",
            f"{remote_pkg} — install via nexHEN Toolbox -> Package Installer or ShadowMountPlus Packages",
        )
        return 0

    if kind == "title_dir":
        title_id = read_title_id_from_dir(target)
        remote_dir = f"/data/homebrew/{title_id}"
        if args.dry_run:
            ui.blank()
            ui.ok(f"Dry run: would upload {title_id} -> {ps5_ip}:{remote_dir} and scan")
            return 0
        ui.blank()
        meter = TransferMeter(total_bytes=total_bytes, total_files=file_count)
        with ui.spinner(f"Uploading {title_id} ({file_count:,} files) -> {remote_dir}...") as sp:
            def _dir_prog(done_f: int, _tot_f: int, done_b: int, _tot_b: int) -> None:
                rate, eta = meter.update(done_b, done_f)
                if meter.should_emit():
                    sp.update(meter.format_status(title_id, rate, eta, show_files=True))

            transport, note = upload_directory(
                target,
                remote_dir,
                ps5_ip,
                args.engine_url,
                ftp_port=args.ftp_port,
                via=args.via,
                workers=args.workers,
                skip_existing=getattr(args, "skip_existing", False),
                on_progress=_dir_prog,
            )
        meter.update(total_bytes, file_count)
        if note:
            ui.sub(note)
        ui.ok(f"Uploaded {title_id} ({format_bytes(total_bytes)} in {meter.format_summary()})", f"{remote_dir} via {transport}")
        if not args.no_scan:
            _trigger_scan(ps5_ip, args.shadowmount_port)
        return 0

    if kind == "zip":
        try:
            titles = find_title_prefixes_in_zip(target)
        except (OSError, BadZipFile) as exc:
            raise ValueError(f"Cannot read ZIP archive {target.name}: {exc}") from exc
        if not titles:
            raise ValueError(f"No complete PS5 PPSA* title folder (eboot.bin + sce_sys/param.json) found in {target.name}")
        if args.dry_run:
            ui.blank()
            for title_id, _ in titles:
                ui.ok(f"Dry run: would extract & upload {title_id} -> {ps5_ip}:/data/homebrew/{title_id}")
            return 0

        ui.blank()
        for title_id, prefix in titles:
            with ui.spinner(f"Extracting {title_id} from {target.name}..."):
                extracted = extract_title_folder(target, prefix, title_id)
            f_cnt, b_tot = count_local_payload(extracted)
            remote_dir = f"/data/homebrew/{title_id}"
            meter = TransferMeter(total_bytes=b_tot, total_files=f_cnt)
            with ui.spinner(f"Uploading {title_id} ({f_cnt:,} files) -> {remote_dir}...") as sp:
                def _zip_prog(done_f: int, _tot_f: int, done_b: int, _tot_b: int) -> None:
                    rate, eta = meter.update(done_b, done_f)
                    if meter.should_emit():
                        sp.update(meter.format_status(title_id, rate, eta, show_files=True))

                transport, note = upload_directory(
                    extracted,
                    remote_dir,
                    ps5_ip,
                    args.engine_url,
                    ftp_port=args.ftp_port,
                    via=args.via,
                    workers=args.workers,
                    skip_existing=getattr(args, "skip_existing", False),
                    on_progress=_zip_prog,
                )
            meter.update(b_tot, f_cnt)
            if note:
                ui.sub(note)
            ui.ok(f"Uploaded {title_id} ({format_bytes(b_tot)} in {meter.format_summary()})", f"{remote_dir} via {transport}")

        if not args.no_scan:
            _trigger_scan(ps5_ip, args.shadowmount_port)
        return 0

    raise ValueError(f"Unhandled install kind: {kind}")
