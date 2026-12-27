"""`ps5ctl payload`: List, verify, update, or send PS5 payloads to elfldr."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..downloads import ensure_payload, resolve_cached_payload, sha256_file
from ..elfldr import send_elf, verify_elf64_x86_64
from ..net import detect_default_route, discover_ps5_candidates, is_valid_ipv4, is_valid_port, rank_host_ips
from ..paths import load_catalog, load_state, save_state
from ..ui import ui


def _resolve_target(args: argparse.Namespace, catalog: dict) -> tuple[str, int]:
    state = load_state()
    ps5_ip = args.ps5_ip or str(state.get("ps5_ip", ""))
    elf_port = args.elf_port or int(state.get("elf_port", catalog["ports"]["elfldr"]))

    if not ps5_ip:
        route = detect_default_route()
        host_ips = rank_host_ips(route)
        if host_ips:
            with ui.spinner("Discovering PS5 on LAN..."):
                cands = discover_ps5_candidates(
                    host_ips[0].ip, host_ips[0].netmask, route.gateway, set(catalog["sony_ouis"])
                )
            if cands and cands[0].score >= 35:
                ps5_ip = cands[0].ip
                if not args.elf_port:
                    elf_port = cands[0].elf_port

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

    if args.payload_action == "send":
        target = args.target
        if target in catalog["payloads"]:
            elf_path = ensure_payload(target, catalog, update=args.update, strict=args.strict_checksums)
        else:
            elf_path = Path(target)
            ok, detail = verify_elf64_x86_64(elf_path)
            if not ok:
                raise ValueError(f"{elf_path}: {detail}")

        ps5_ip, elf_port = _resolve_target(args, catalog)
        if args.dry_run:
            ui.ok(f"Dry run: {elf_path.name} -> {ps5_ip}:{elf_port}")
            return 0

        with ui.spinner(f"Sending {elf_path.name} to {ps5_ip}:{elf_port}..."):
            sent, resp, closed = send_elf(elf_path, ps5_ip, elf_port, eof_wait=8.0)
        ui.ok(
            f"Sent {elf_path.name} ({sent:,} bytes) to {ps5_ip}:{elf_port}",
            resp if resp else ("loader closed cleanly" if closed else ""),
        )
        save_state({"ps5_ip": ps5_ip, "elf_port": elf_port})
        return 0

    raise ValueError(f"Unknown payload action: {args.payload_action}")
