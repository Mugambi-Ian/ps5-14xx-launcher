"""`ps5ctl payload`: List, verify, update, or send PS5 payloads to elfldr."""

from __future__ import annotations

import argparse
import time

from ..downloads import check_upstream_payload_status, ensure_payload, resolve_cached_payload, sha256_file
from ..elfldr import send_elf, verify_elf64_x86_64
from ..net import is_valid_ipv4, is_valid_port
from ..paths import load_catalog, load_state, save_state
from ..payload_spec import (
    DEFAULT_AUTOLOAD_PAYLOADS,
    DEFAULT_HOST_PAYLOADS,
    find_payload_order_warnings,
    parse_payload_selection,
    resolve_payload_specs,
)
from ..services import ShadowMountClient, detect_active_kstuff_session, probe_nexhen_service
from ..transfer import resolve_ps5_ip
from ..ui import ui
from .autoloader import REMOTE_AUTOLOAD_TXT, build_default_payload_plan, stage_ps5_autoloader_dir


def _resolve_target(args: argparse.Namespace, catalog: dict) -> tuple[str, int]:
    state = load_state()
    with ui.spinner("Discovering PS5 on LAN..."):
        ps5_ip, _ = resolve_ps5_ip(args.ps5_ip, catalog)
    elf_port = args.elf_port or int(state.get("elf_port", catalog["ports"]["elfldr"]))

    if not ps5_ip or not is_valid_ipv4(ps5_ip):
        raise ValueError("Could not determine PS5 IPv4 address. Pass --ps5-ip <IPv4>.")
    if not is_valid_port(elf_port):
        raise ValueError(f"Invalid ELF port: {elf_port}")
    return ps5_ip, elf_port


def run_payload(args: argparse.Namespace) -> int:
    catalog = load_catalog()

    if args.payload_action == "list":
        ui.header("ps5ctl payload list")
        rows = []
        for name, spec in catalog["payloads"].items():
            cached = resolve_cached_payload(name, catalog)
            if cached:
                ok, _ = verify_elf64_x86_64(cached)
                status = f"{'valid' if ok else 'INVALID'} · {sha256_file(cached)[:12]}…"
            else:
                status = "not downloaded"
            rows.append([name, spec["label"], spec["repo"], status])
        ui.table(["NAME", "LABEL", "REPO", "STATUS"], rows)
        return 0

    if args.payload_action == "verify":
        ui.header("ps5ctl payload verify")
        errors = 0
        for name in catalog["payloads"]:
            cached = resolve_cached_payload(name, catalog)
            if not cached:
                ui.skip(f"{name}", "not cached")
                continue
            ok, detail = verify_elf64_x86_64(cached)
            digest = sha256_file(cached)
            if ok:
                ui.ok(f"{name} ({cached.name})", f"{detail} · sha256 {digest}")
            else:
                ui.err(f"{name} ({cached.name})", detail)
                errors += 1
        return 1 if errors else 0

    if args.payload_action == "update":
        ui.header("ps5ctl payload update", "audit upstream & update safely (no live Kstuff re-injection)")
        raw_targets = list(getattr(args, "targets", None) or [])
        specs = parse_payload_selection(
            raw_targets or ["all"],
            catalog,
            default_names=DEFAULT_HOST_PAYLOADS,
            allow_none=False,
        )
        names = [s.value for s in specs if s.kind == "catalog"]
        if len(names) != len(specs):
            raise ValueError("`ps5ctl payload update` only accepts cataloged payload names.")

        statuses: list[dict] = []
        rows: list[list[str]] = []
        with ui.spinner("Auditing upstream GitHub releases..."):
            for name in names:
                try:
                    info = check_upstream_payload_status(name, catalog)
                    statuses.append(info)
                    tag_col = info["latest_tag"] or "-"
                    if info["pinned_tag"] and info["pinned_tag"] != info["latest_tag"]:
                        tag_col = f"{info['pinned_tag']} (latest {info['latest_tag']})"
                    state_label = {
                        "up_to_date": "up to date",
                        "update_available": "UPDATE AVAILABLE",
                        "not_cached": "not cached",
                    }.get(info["state"], info["state"])
                    rows.append([name, tag_col, info["published_at"] or "-", state_label])
                except Exception as exc:
                    rows.append([name, "-", "-", f"check failed: {exc}"])
        ui.table(["PAYLOAD", "RELEASE", "DATE", "STATUS"], rows)

        if args.check:
            return 0

        updated_names: list[str] = []
        for info in statuses:
            name = info["name"]
            if info["state"] == "up_to_date":
                ui.skip(f"{name} already up to date", f"{info['local_name']} ({info['local_sha'][:12]}…)")
                continue
            # Respect pinned releases when pinned_tag matches latest stable (avoids unstable beta jumps).
            use_update_flag = not (info["pinned_tag"] and info["pinned_tag"] == info["latest_tag"])
            path = ensure_payload(name, catalog, update=use_update_flag)
            updated_names.append(f"{name}:{path.name}")

        if getattr(args, "sync_autoloader", False):
            ftp_port = int(getattr(args, "ftp_port", 2121))
            if not is_valid_port(ftp_port):
                raise ValueError(f"Invalid FTP port: {ftp_port}")
            with ui.spinner("Resolving PS5 target for autoloader sync..."):
                ps5_ip, _ = resolve_ps5_ip(args.ps5_ip, catalog)
            autoload_plan = build_default_payload_plan(
                catalog,
                kstuff_delay=int(getattr(args, "kstuff_delay", 7)),
            )
            with ui.spinner(f"Force-syncing /data/ps5_autoloader/ on {ps5_ip}:{ftp_port}..."):
                ftp_ok, _, uploaded = stage_ps5_autoloader_dir(
                    ps5_ip, ftp_port, autoload_plan, force_sync=True
                )
            if ftp_ok:
                ui.ok(
                    f"Synced {REMOTE_AUTOLOAD_TXT} ({uploaded} ELF(s) uploaded)",
                    "Reboot PS5 cleanly so updated payloads load on a fresh kernel session (zero live-reload panics)",
                )
            else:
                ui.warn(
                    f"PS5 FTP :{ftp_port} not reachable at {ps5_ip}",
                    "Run `./ps5ctl autoloader --sync-only --force-sync` once PS5 is online",
                )
        elif updated_names:
            ui.sub(
                "Cache updated safely without touching a live PS5 session. "
                "Reboot PS5 cleanly before loading updated Kstuff, or run `./ps5ctl autoloader --sync-only --force-sync`."
            )
        return 0

    if args.payload_action == "send":
        kstuff_delay = int(getattr(args, "kstuff_delay", 7))
        delay_override = getattr(args, "delay", None)
        force = bool(getattr(args, "force", False))
        shadowmount_port = int(getattr(args, "shadowmount_port", 10101))
        if delay_override is not None and delay_override < 0:
            raise ValueError("--delay must be >= 0.")

        specs = parse_payload_selection(
            list(args.targets),
            catalog,
            default_names=DEFAULT_HOST_PAYLOADS,
            allow_none=False,
        )
        for warning in find_payload_order_warnings(specs):
            ui.warn("Risky payload order", warning)

        resolved = resolve_payload_specs(
            specs,
            catalog,
            kstuff_delay=kstuff_delay,
            update_payloads=args.update,
            strict_checksums=args.strict_checksums,
        )

        ps5_ip, elf_port = _resolve_target(args, catalog)
        if args.dry_run:
            seq = " -> ".join(item.path.name for item in resolved)
            ui.ok(f"Dry run: {seq} -> {ps5_ip}:{elf_port}")
            return 0

        nexhen_ports = catalog["ports"]["nexhen_services"]
        total = len(resolved)
        for idx, item in enumerate(resolved):
            if not force:
                if item.name == "kstuff":
                    active = detect_active_kstuff_session(ps5_ip, nexhen_ports, shadowmount_port)
                    if active:
                        ui.skip(
                            f"Active session detected via {active} — skipping Kstuff re-injection",
                            "Reboot cleanly before loading Kstuff again, or pass --force",
                        )
                        continue
                elif item.name == "nexhen":
                    existing = probe_nexhen_service(ps5_ip, nexhen_ports)
                    if existing:
                        ui.skip(f"nexHEN already active on port {existing}", "pass --force to override")
                        continue
                elif item.name == "shadowmount":
                    if ShadowMountClient(ps5_ip, shadowmount_port).is_ready(timeout=1.2):
                        ui.skip(f"ShadowMountPlus already active on :{shadowmount_port}", "pass --force to override")
                        continue

            with ui.spinner(f"Sending {item.path.name} to {ps5_ip}:{elf_port}..."):
                sent, resp, closed = send_elf(
                    item.path,
                    ps5_ip,
                    elf_port,
                    eof_wait=10.0 if item.name in {"kstuff", "nexhen"} else 8.0,
                )
            ui.ok(
                f"Sent {item.path.name} ({sent:,} bytes) to {ps5_ip}:{elf_port}",
                resp if resp else ("loader closed cleanly" if closed else ""),
            )
            if idx < total - 1:
                wait_s = float(delay_override) if delay_override is not None else (item.delay_ms / 1000.0)
                if wait_s > 0:
                    with ui.spinner(f"Waiting {wait_s:g}s before next payload..."):
                        time.sleep(wait_s)

        save_state({"ps5_ip": ps5_ip, "elf_port": elf_port})
        return 0

    raise ValueError(f"Unknown payload action: {args.payload_action}")
