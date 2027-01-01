"""`ps5ctl autoloader`: Install eymenhuda ElNino Autoloader and sync /data/ps5_autoloader/autoload.txt."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from ..downloads import ensure_payload
from ..elfldr import send_elf
from ..net import is_valid_port, tcp_probe
from ..paths import load_catalog, load_state, save_state
from ..payload_spec import (
    DEFAULT_AUTOLOAD_PAYLOADS,
    NANODNS_DELAY_MS,
    NEXHEN_DELAY_MS,
    find_payload_order_warnings,
    parse_payload_selection,
    resolve_payload_specs,
)
from ..transfer import ftp_file_size, ftp_upload_bytes, ftp_upload_local_file, open_ftp, resolve_ps5_ip
from ..ui import ui


REMOTE_AUTOLOADER_ELF = "/data/elnino_autoloader/autoload.elf"
REMOTE_PS5_AUTOLOADER_DIR = "/data/ps5_autoloader"
REMOTE_AUTOLOAD_TXT = "/data/ps5_autoloader/autoload.txt"
REMOTE_NANODNS_INI = "/data/nanodns/nanodns.ini"


def build_nanodns_ini(dns_filter: dict[str, Any] | None = None) -> str:
    """Build /data/nanodns/nanodns.ini with gateway-first upstream and Sony update blocks."""
    if dns_filter is None:
        dns_filter = load_catalog().get("dns_filter", {})
    overrides = [str(m).strip() for m in dns_filter.get("overrides", []) if str(m).strip()]
    exceptions = [str(m).strip() for m in dns_filter.get("exceptions", []) if str(m).strip()]
    lines = [
        "# Managed by ps5ctl (drakmor/nanoDNS)",
        "[general]",
        "log=/data/nanodns/nanodns.log",
        "debug=0",
        "quiet=0",
        "bind=127.0.0.1",
        "bind6=::1",
        "",
        "[upstream]",
        "server=gateway",
        "server=1.1.1.1",
        "server=8.8.8.8",
        "server=77.88.8.8",
        "timeout_ms=1500",
        "",
        "[overrides]",
    ]
    for mask in overrides:
        lines.append(f"{mask}=0.0.0.0")
    lines.extend(["", "[exceptions]"])
    lines.extend(exceptions)
    return "\n".join(lines) + "\n"


def build_autoload_txt(entries: list[tuple[str, int]]) -> str:
    """Build deterministic ps5_autoloader/autoload.txt content from (filename, delay_after_ms) pairs."""
    lines = [
        "# Managed by ps5ctl (ElNino offline autoloader)",
        "# Runs automatically when launching 'ElNino eymenhuda's Fork' from the PS5 home screen.",
    ]
    valid = [(name.strip(), max(0, int(delay_ms))) for name, delay_ms in entries if name and name.strip()]
    for idx, (name, delay_ms) in enumerate(valid):
        lines.append(name)
        if delay_ms > 0 and idx < len(valid) - 1:
            lines.append(f"!{delay_ms}")
    return "\n".join(lines) + "\n"


def stage_ps5_autoloader_dir(
    ps5_ip: str,
    ftp_port: int,
    payload_plan: list[tuple[Path, int]],
    force_sync: bool = False,
) -> tuple[bool, bool, int]:
    """Upload payload ELFs + autoload.txt into /data/ps5_autoloader over FTP.

    Returns (ftp_ok, autoloader_already_installed, uploaded_elf_count).
    """
    if not tcp_probe(ps5_ip, ftp_port, timeout=1.5):
        return False, False, 0

    ftp = open_ftp(ps5_ip, ftp_port)
    uploaded = 0
    try:
        installed = ftp_file_size(ftp, REMOTE_AUTOLOADER_ELF) is not None
        entries: list[tuple[str, int]] = []
        for elf_path, delay_ms in payload_plan:
            remote_elf = f"{REMOTE_PS5_AUTOLOADER_DIR}/{elf_path.name}"
            local_size = elf_path.stat().st_size
            remote_size = None if force_sync else ftp_file_size(ftp, remote_elf)
            if remote_size != local_size:
                ftp_upload_local_file(ftp, elf_path, remote_elf)
                uploaded += 1
            entries.append((elf_path.name, delay_ms))

        if entries:
            txt = build_autoload_txt(entries)
            ftp_upload_bytes(ftp, REMOTE_AUTOLOAD_TXT, txt.encode("utf-8"))
        if any("nanodns" in name.lower() for name, _ in entries):
            ftp_upload_bytes(ftp, REMOTE_NANODNS_INI, build_nanodns_ini().encode("utf-8"))
        return True, installed, uploaded
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()


def setup_elnino_autoloader(
    ps5_ip: str,
    elf_port: int,
    ftp_port: int,
    autoloader_elf: Path,
    payload_plan: list[tuple[Path, int]],
    *,
    reinstall: bool = False,
    sync_only: bool = False,
    force_sync: bool = False,
) -> bool:
    """Stage /data/ps5_autoloader/ (nanoDNS + stack) and install ElNino Autoloader if needed.

    Returns True if the installer ELF was sent during this call.
    """
    ftp_ok = False
    already_installed = False
    uploaded = 0
    stage_err: Exception | None = None

    if payload_plan:
        with ui.spinner(f"Staging /data/ps5_autoloader/ on {ps5_ip}:{ftp_port}..."):
            try:
                ftp_ok, already_installed, uploaded = stage_ps5_autoloader_dir(
                    ps5_ip, ftp_port, payload_plan, force_sync=force_sync
                )
            except Exception as exc:
                stage_err = exc

        if stage_err is not None:
            ui.warn("Could not stage /data/ps5_autoloader/ over FTP", str(stage_err))
        elif not ftp_ok:
            ui.warn(
                f"PS5 FTP :{ftp_port} not reachable — skipped /data/ps5_autoloader/ sync",
                "Run ./ps5ctl autoloader once nexHEN FTP is active to sync autoload.txt",
            )
        else:
            names = " -> ".join(p.name for p, _ in payload_plan)
            sync_note = f"{uploaded} ELF(s) uploaded" if uploaded else "all ELFs already up to date"
            ui.ok(f"Synced {REMOTE_AUTOLOAD_TXT}", f"{names} ({sync_note})")
            if any("nanodns" in p.name.lower() for p, _ in payload_plan):
                ui.ok(f"Synced {REMOTE_NANODNS_INI}", "upstream=gateway -> 1.1.1.1 -> 8.8.8.8 · Sony domains blocked")
    else:
        if tcp_probe(ps5_ip, ftp_port, timeout=1.5):
            try:
                ftp = open_ftp(ps5_ip, ftp_port)
                try:
                    ftp_ok = True
                    already_installed = ftp_file_size(ftp, REMOTE_AUTOLOADER_ELF) is not None
                finally:
                    try:
                        ftp.quit()
                    except Exception:
                        ftp.close()
            except Exception:
                pass

    if sync_only:
        return False

    if already_installed and not reinstall:
        ui.skip(
            "ElNino Autoloader already installed",
            f"{REMOTE_AUTOLOADER_ELF} present · use --reinstall to refresh cache",
        )
        return False

    if not tcp_probe(ps5_ip, elf_port, timeout=2.0):
        raise RuntimeError(f"PS5 elfldr is not reachable at {ps5_ip}:{elf_port}.")

    with ui.spinner(f"Sending {autoloader_elf.name} to {ps5_ip}:{elf_port}..."):
        sent, resp, closed = send_elf(autoloader_elf, ps5_ip, elf_port, eof_wait=10.0)
    detail = resp if resp else ("browser caching exploit -> 'ElNino eymenhuda's Fork'" if closed else "")
    ui.ok(f"Sent {autoloader_elf.name} ({sent:,} bytes)", detail)
    ui.sub(
        "After the browser finishes & exits: reboot PS5 once, set Primary DNS to 127.0.0.1 "
        "(Secondary 0.0.0.0), and launch 'ElNino eymenhuda's Fork' offline from the home screen"
    )
    return True


def build_default_payload_plan(
    catalog: dict[str, Any],
    *,
    kstuff_delay: int = 7,
    update_payloads: bool = False,
    strict_checksums: bool = False,
    nanodns_path: Path | None = None,
    kstuff_path: Path | None = None,
    nexhen_path: Path | None = None,
    shadowmount_path: Path | None = None,
    include_nanodns: bool = True,
    include_kstuff: bool = True,
    include_nexhen: bool = True,
    include_shadowmount: bool = True,
) -> list[tuple[Path, int]]:
    """Build the canonical offline payload sequence matching `ps5ctl host`."""
    plan: list[tuple[Path, int]] = []
    if include_nanodns:
        p = nanodns_path or ensure_payload("nanodns", catalog, update=update_payloads, strict=strict_checksums)
        plan.append((p, NANODNS_DELAY_MS))
    if include_kstuff:
        p = kstuff_path or ensure_payload("kstuff", catalog, update=update_payloads, strict=strict_checksums)
        plan.append((p, max(0, int(kstuff_delay)) * 1000))
    if include_nexhen:
        p = nexhen_path or ensure_payload("nexhen", catalog, update=update_payloads, strict=strict_checksums)
        plan.append((p, NEXHEN_DELAY_MS))
    if include_shadowmount:
        p = shadowmount_path or ensure_payload("shadowmount", catalog, update=update_payloads, strict=strict_checksums)
        plan.append((p, 0))
    return plan


def _resolve_payload_plan(args: argparse.Namespace, catalog: dict[str, Any]) -> list[tuple[Path, int]]:
    nanodns_only = getattr(args, "nanodns_only", False)
    raw_payloads = getattr(args, "payloads", None)
    if nanodns_only and raw_payloads:
        raise ValueError("Cannot combine --nanodns-only with --payloads.")

    skip_names: set[str] = set()
    if getattr(args, "skip_nanodns", False):
        skip_names.add("nanodns")
    if getattr(args, "skip_kstuff", False):
        skip_names.add("kstuff")
    if getattr(args, "skip_nexhen", False):
        skip_names.add("nexhen")
    if getattr(args, "skip_shadowmount", False):
        skip_names.add("shadowmount")

    specs = parse_payload_selection(
        ["nanodns"] if nanodns_only else raw_payloads,
        catalog,
        default_names=DEFAULT_AUTOLOAD_PAYLOADS,
        skip_names=skip_names,
        disallow_names={"autoloader"},
        allow_none=False,
    )
    for warning in find_payload_order_warnings(specs):
        ui.warn("Risky autoload order", warning)
    custom_overrides = {
        "nanodns": Path(args.nanodns) if getattr(args, "nanodns", None) else None,
        "kstuff": Path(args.kstuff) if getattr(args, "kstuff", None) else None,
        "nexhen": Path(args.nexhen) if getattr(args, "nexhen", None) else None,
        "shadowmount": Path(args.shadowmount) if getattr(args, "shadowmount", None) else None,
    }
    resolved = resolve_payload_specs(
        specs,
        catalog,
        kstuff_delay=int(args.kstuff_delay),
        update_payloads=args.update_payloads,
        strict_checksums=args.strict_checksums,
        custom_overrides=custom_overrides,
    )
    return [(item.path, item.delay_ms) for item in resolved]


def run_autoloader(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    state = load_state()

    with ui.spinner("Resolving PS5 target..."):
        ps5_ip, ps5_reason = resolve_ps5_ip(args.ps5_ip, catalog)
    elf_port = args.elf_port or int(state.get("elf_port", catalog["ports"]["elfldr"]))
    ftp_port = args.ftp_port
    if not is_valid_port(elf_port):
        raise ValueError(f"Invalid ELF port: {elf_port}")
    if not is_valid_port(ftp_port):
        raise ValueError(f"Invalid FTP port: {ftp_port}")

    autoloader_elf = ensure_payload(
        "autoloader", catalog, update=args.update_payloads, strict=args.strict_checksums,
        custom_path=Path(args.autoloader) if args.autoloader else None,
    )
    payload_plan = _resolve_payload_plan(args, catalog)

    ui.header("ps5ctl autoloader", "eymenhuda ElNino · offline homescreen cache")
    entries_desc = " -> ".join(p.name for p, _ in payload_plan) or "(none)"
    kv_rows = [
        ("PS5 Target", f"{ps5_ip} (elfldr :{elf_port} · FTP :{ftp_port})", ps5_reason),
        ("Installer", autoloader_elf.name, "caches ElNino offline & adds home screen app"),
        ("Autoload", REMOTE_AUTOLOAD_TXT, entries_desc),
    ]
    if any("nanodns" in p.name.lower() for p, _ in payload_plan):
        kv_rows.append(("nanoDNS", REMOTE_NANODNS_INI, "server=gateway -> 1.1.1.1 -> 8.8.8.8 · Sony blocked"))
    ui.kv_block(kv_rows)

    if args.dry_run:
        ui.blank()
        ui.section("Generated autoload.txt")
        for line in build_autoload_txt([(p.name, d) for p, d in payload_plan]).splitlines():
            ui.sub(line)
        ui.ok("Dry run complete", "Nothing was sent to PS5")
        return 0

    save_state({"ps5_ip": ps5_ip, "elf_port": elf_port})
    setup_elnino_autoloader(
        ps5_ip=ps5_ip,
        elf_port=elf_port,
        ftp_port=ftp_port,
        autoloader_elf=autoloader_elf,
        payload_plan=payload_plan,
        reinstall=args.reinstall,
        sync_only=args.sync_only,
        force_sync=bool(args.update_payloads or getattr(args, "force_sync", False)),
    )
    return 0
