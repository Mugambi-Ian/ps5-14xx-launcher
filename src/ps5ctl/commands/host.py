"""`ps5ctl host`: Cross-platform PS5 14.xx exploit host and hands-free payload sequence."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import time
from typing import Any

from ..downloads import ensure_payload
from ..elfldr import send_elf
from .autoloader import build_default_payload_plan, setup_elnino_autoloader
from ..net import (
    check_host_port,
    detect_default_route,
    discover_ps5_candidates,
    find_free_port,
    infer_upstream_dns,
    is_valid_ipv4,
    is_valid_port,
    os_kind,
    rank_host_ips,
    tcp_probe,
)
from ..paths import HOST_ROOT, load_catalog, load_state, save_state
from ..services import (
    HostSupervisor,
    PS5UploadClient,
    ShadowMountClient,
    detect_privilege_cmd,
    find_node,
    probe_nexhen_service,
)
from ..ui import sanitize, ui


def _select_host_ip(args: argparse.Namespace, route, state: dict[str, Any]) -> tuple[str, str, str, str]:
    candidates = rank_host_ips(route, last_host_ip=str(state.get("host_ip", "")))
    if args.ip:
        if not is_valid_ipv4(args.ip):
            raise ValueError(f"Invalid host IPv4: {args.ip}")
        for c in candidates:
            if c.ip == args.ip:
                return c.ip, c.iface, c.netmask, "provided via --ip"
        return args.ip, "", "255.255.255.0", "provided via --ip"

    if not candidates:
        if not args.interactive:
            raise ValueError("No active LAN IPv4 address could be inferred. Pass --ip <IPv4>.")
        entered = ui.prompt("No active LAN IPv4 found. Enter this host's LAN IPv4: ")
        if not is_valid_ipv4(entered):
            raise ValueError(f"Invalid host IPv4: {entered}")
        return entered, "", "255.255.255.0", "entered manually"

    if not args.interactive or len(candidates) == 1:
        top = candidates[0]
        return top.ip, top.iface, top.netmask, top.reason

    ui.section("Host LAN IPv4 candidates")
    for idx, c in enumerate(candidates, 1):
        tag = " (recommended)" if idx == 1 else ""
        ui.sub(f"{idx}) {c.ip}  {c.iface} ({c.cidr}) — {c.reason}{tag}")
    choice = ui.prompt("Select host LAN IP [1] (or type IPv4): ") or "1"
    if is_valid_ipv4(choice):
        return choice, "", "255.255.255.0", "entered manually"
    if choice.isdigit() and 1 <= int(choice) <= len(candidates):
        picked = candidates[int(choice) - 1]
        return picked.ip, picked.iface, picked.netmask, picked.reason
    raise ValueError(f"Invalid host IP selection: {choice}")


def _select_host_port(
    proto: str,
    bind_ip: str,
    default_port: int,
    explicit_port: int | None,
    fallbacks: list[int],
    interactive: bool,
) -> tuple[int, str]:
    if explicit_port is not None:
        if not is_valid_port(explicit_port):
            raise ValueError(f"Invalid {proto.upper()} port: {explicit_port}")
        return explicit_port, "CLI"

    status, detail = check_host_port(proto, bind_ip, default_port)
    if status != "in_use":
        return default_port, detail

    alt = find_free_port(proto, bind_ip, fallbacks)
    ui.warn(
        f"Host {proto.upper()} port {default_port} on {bind_ip} is occupied by {detail}",
        f"PS5 User's Guide requires port {default_port} directly (free alternate: {alt})",
    )
    if not interactive:
        return default_port, f"conflict: {detail}; alt {alt}"
    choice = ui.prompt(f"{proto.upper()} port [{default_port}] (or type {alt}): ")
    if not choice:
        return default_port, f"conflict: {detail}"
    if not choice.isdigit() or not is_valid_port(int(choice)):
        raise ValueError(f"Invalid port: {choice}")
    port = int(choice)
    return port, f"alternate (port {default_port} busy)"


def _wait_for_elfldr(
    supervisor: HostSupervisor,
    host_ip: str,
    netmask: str,
    upstream: str,
    ps5_addr: str,
    elf_port: int,
    shadowmount_port: int,
    sony_ouis: set[str],
    interactive: bool,
    poll_secs: float = 2.0,
    settle_secs: float = 6.0,
) -> tuple[str, int]:
    if interactive:
        ui.prompt("Press Enter once the PS5 exploit finishes and elfldr is ready: ")

    seen_dns = False
    seen_elfldr_dl = False
    tick = 0

    with ui.spinner(f"Waiting for PS5 elfldr on {ps5_addr or 'LAN'}:{elf_port}...") as sp:
        while True:
            log_text = supervisor.read_log()
            if not seen_dns and "dns match " in log_text:
                seen_dns = True
                sp.update("PS5 opened User's Guide — waiting for elfldr.elf...")
                ui.sub("PS5 opened User's Guide (manuals.playstation matched)")
            if not seen_elfldr_dl and "elfldr.elf" in log_text:
                seen_elfldr_dl = True
                sp.update(f"PS5 fetched elfldr.elf — probing TCP {elf_port}...")
                ui.sub(f"PS5 fetched elfldr.elf; waiting for port {elf_port}")

            if ps5_addr:
                if tcp_probe(ps5_addr, elf_port, timeout=1.2):
                    break
                alt_port = 9021 if elf_port == 9020 else 9020
                if tcp_probe(ps5_addr, alt_port, timeout=0.9):
                    elf_port = alt_port
                    break

            if not ps5_addr or tick % 5 == 4:
                found = False
                for cand in discover_ps5_candidates(host_ip, netmask, upstream, sony_ouis, shadowmount_port):
                    if 9021 in cand.open_ports or 9020 in cand.open_ports:
                        ps5_addr = cand.ip
                        elf_port = cand.elf_port
                        found = True
                        break
                    if not ps5_addr and cand.score >= 75:
                        ps5_addr = cand.ip
                        sp.update(f"Detected PS5 at {ps5_addr} — waiting for TCP {elf_port}...")
                if found:
                    break

            if not supervisor.is_alive():
                raise RuntimeError("Exploit host exited unexpectedly while waiting for PS5.")
            tick += 1
            time.sleep(poll_secs)

    ui.ok(f"PS5 elfldr ready at {ps5_addr}:{elf_port}")

    if not seen_elfldr_dl and "elfldr.elf" in supervisor.read_log():
        seen_elfldr_dl = True
    if seen_elfldr_dl and settle_secs > 0:
        with ui.spinner(f"Settling elfldr + Payload Manager ({int(settle_secs)}s)..."):
            time.sleep(settle_secs)
        if not tcp_probe(ps5_addr, elf_port, timeout=2.5):
            raise RuntimeError(f"PS5 elfldr at {ps5_addr}:{elf_port} stopped responding during settle.")

    return ps5_addr, elf_port


_HOST_LOG_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2}T(\d{2}:\d{2}:\d{2})(?:\.\d+)?Z?)\]\s*(.*)$")


def _stream_log_forever(supervisor: HostSupervisor) -> None:
    assert supervisor.log_file is not None
    with supervisor.log_file.open("r", encoding="utf-8", errors="replace") as f:
        f.seek(0, 2)
        while supervisor.is_alive():
            line = f.readline()
            if line:
                cleaned = sanitize(line).strip()
                if not cleaned:
                    continue
                m = _HOST_LOG_RE.match(cleaned)
                if m:
                    ui.log_line(m.group(2), m.group(3))
                else:
                    ui.log_line("", cleaned)
            else:
                time.sleep(0.25)


def run_host(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    ports_cfg = catalog["ports"]
    sony_ouis = set(catalog["sony_ouis"])
    state = load_state()

    node_bin, node_ver = find_node()
    route = detect_default_route()

    host_ip, host_iface, host_mask, ip_reason = _select_host_ip(args, route, state)
    if args.upstream:
        if not is_valid_ipv4(args.upstream):
            raise ValueError(f"Invalid upstream DNS IPv4: {args.upstream}")
        upstream, upstream_reason = args.upstream, "CLI"
    else:
        upstream, upstream_reason = infer_upstream_dns(host_ip, route, last_upstream=str(state.get("upstream", "")))

    dns_port, dns_reason = _select_host_port(
        "udp", host_ip, ports_cfg["dns"], args.dns_port, [5353, 5300, 5354, 5355], args.interactive
    )
    https_port, https_reason = _select_host_port(
        "tcp", host_ip, ports_cfg["https"], args.https_port, [8443, 4443, 8444, 9443], args.interactive
    )

    shadowmount_port = args.shadowmount_port
    if not is_valid_port(shadowmount_port):
        raise ValueError(f"Invalid ShadowMountPlus port: {shadowmount_port}")

    ps5_addr = args.ps5_ip or ""
    ps5_reason = "CLI" if ps5_addr else ""
    elf_port = args.elf_port or ports_cfg["elfldr"]
    elf_reason = "CLI" if args.elf_port else "elfldr default"

    if not args.host_only and not ps5_addr:
        with ui.spinner(f"Scanning LAN ({host_ip}/{host_mask}) for PS5..."):
            cands = discover_ps5_candidates(
                host_ip, host_mask, upstream, sony_ouis, shadowmount_port, last_ps5_ip=str(state.get("ps5_ip", ""))
            )
        if cands and not args.interactive:
            if cands[0].score >= 35:
                ps5_addr = cands[0].ip
                ps5_reason = cands[0].reason
                if not args.elf_port:
                    elf_port = cands[0].elf_port
                    elf_reason = cands[0].elf_port_reason
            else:
                ps5_reason = "auto-detect when exploit runs"
        elif cands and args.interactive:
            ui.section("PS5 LAN candidates")
            for idx, c in enumerate(cands, 1):
                tag = " (recommended)" if idx == 1 and c.score >= 35 else ""
                ui.sub(f"{idx}) {c.ip}:{c.elf_port} — {c.reason}{tag}")
            prompt = "Select PS5 IP [1] (or type IPv4): " if cands[0].score >= 35 else "Pick number, enter IPv4, or Enter to auto-detect: "
            choice = ui.prompt(prompt)
            if not choice and cands[0].score >= 35:
                choice = "1"
            if is_valid_ipv4(choice):
                ps5_addr, ps5_reason = choice, "manual"
            elif choice.isdigit() and 1 <= int(choice) <= len(cands):
                picked = cands[int(choice) - 1]
                ps5_addr, ps5_reason = picked.ip, picked.reason
                if not args.elf_port:
                    elf_port, elf_reason = picked.elf_port, picked.elf_port_reason
            elif not choice:
                ps5_reason = "auto-detect when exploit runs"
            else:
                raise ValueError(f"Invalid PS5 selection: {choice}")
        else:
            ps5_reason = "auto-detect when exploit runs"

    if ps5_addr:
        if not is_valid_ipv4(ps5_addr):
            raise ValueError(f"Invalid PS5 IPv4: {ps5_addr}")
        if ps5_addr == host_ip:
            raise ValueError(f"Host IP ({host_ip}) and PS5 IP ({ps5_addr}) cannot be identical.")
    if not is_valid_port(elf_port):
        raise ValueError(f"Invalid ELF port: {elf_port}")

    priv_cmd = detect_privilege_cmd(dns_port, https_port, node_bin)

    port_note = dns_reason if dns_reason == https_reason else f"{dns_reason} / {https_reason}"
    ui.header("ps5ctl host", f"{os_kind()} · Node {node_ver}")
    rows: list[tuple[str, str, str]] = [
        ("Host IP", f"{host_ip} ({host_iface})" if host_iface else host_ip, ip_reason),
        ("DNS / HTTPS", f"UDP {dns_port}, TCP {https_port}", port_note),
        ("Upstream DNS", upstream, upstream_reason),
    ]
    if not args.host_only:
        rows.append(("PS5 Target", f"{ps5_addr or '<auto-detect>'}:{elf_port}", f"{ps5_reason} · {elf_reason}"))
        mode = "manual (--interactive)" if args.interactive else f"auto (Kstuff settle {args.kstuff_delay}s)"
        rows.append(("Progression", mode, f"ShadowMountPlus :{shadowmount_port}"))
    rows.append(("Privilege", priv_cmd or "none (direct)", str(HOST_ROOT.name)))
    ui.kv_block(rows)

    if args.dry_run:
        ui.blank()
        ui.ok("Dry run complete", "Host was not started")
        return 0

    if args.interactive:
        confirm = ui.prompt("Start exploit host with these settings? [Y/n] ").lower()
        if confirm in {"n", "no"}:
            ui.skip("Cancelled")
            return 0

    save_state({"host_ip": host_ip, "upstream": upstream, "ps5_ip": ps5_addr, "elf_port": elf_port})

    if not args.no_ps5upload:
        PS5UploadClient(args.engine_url).launch_if_installed()

    ui.section("Starting exploit host")
    with HostSupervisor(
        node_bin=node_bin,
        ip=host_ip,
        upstream=upstream,
        dns_port=dns_port,
        https_port=https_port,
        priv_cmd=priv_cmd,
        dns_rules=catalog.get("dns_filter"),
    ) as supervisor:
        ui.ok(f"Host listening on DNS {host_ip}:{dns_port} and HTTPS {host_ip}:{https_port}")

        if not args.host_only:
            nanodns_path = (
                ensure_payload(
                    "nanodns", catalog, update=args.update_payloads, strict=args.strict_checksums,
                    custom_path=Path(args.nanodns) if args.nanodns else None,
                )
                if not args.skip_nanodns
                else None
            )
            kstuff_path = (
                ensure_payload(
                    "kstuff", catalog, update=args.update_payloads, strict=args.strict_checksums,
                    custom_path=Path(args.kstuff) if args.kstuff else None,
                )
                if not args.skip_kstuff
                else None
            )
            nexhen_path = (
                ensure_payload(
                    "nexhen", catalog, update=args.update_payloads, strict=args.strict_checksums,
                    custom_path=Path(args.nexhen) if args.nexhen else None,
                )
                if not args.skip_nexhen
                else None
            )
            shadowmount_path = (
                ensure_payload(
                    "shadowmount", catalog, update=args.update_payloads, strict=args.strict_checksums,
                    custom_path=Path(args.shadowmount) if args.shadowmount else None,
                )
                if not args.skip_shadowmount
                else None
            )
            autoloader_path = (
                ensure_payload(
                    "autoloader", catalog, update=args.update_payloads, strict=args.strict_checksums,
                    custom_path=Path(args.autoloader) if args.autoloader else None,
                )
                if not args.skip_autoloader
                else None
            )

            ui.section("Step 1 · Exploit PS5")
            ui.sub(f"Set PS5 Primary DNS to {host_ip} (Secondary 0.0.0.0) and open Settings -> User's Guide")
            ps5_addr, elf_port = _wait_for_elfldr(
                supervisor, host_ip, host_mask, upstream, ps5_addr, elf_port,
                shadowmount_port, sony_ouis, args.interactive,
            )
            save_state({"ps5_ip": ps5_addr, "elf_port": elf_port})

            if nanodns_path is not None:
                ui.section("Step 2 · nanoDNS")
                with ui.spinner(f"Sending {nanodns_path.name} to {ps5_addr}:{elf_port}..."):
                    sent, resp, closed = send_elf(nanodns_path, ps5_addr, elf_port, eof_wait=2.5)
                ui.ok(f"Sent {nanodns_path.name} ({sent:,} bytes)", resp if resp else ("loader closed cleanly" if closed else ""))
                if not args.interactive:
                    time.sleep(1.5)

            if kstuff_path is not None:
                ui.section("Step 3 · Kstuff 14.xx")
                with ui.spinner(f"Sending {kstuff_path.name} to {ps5_addr}:{elf_port}..."):
                    sent, resp, closed = send_elf(kstuff_path, ps5_addr, elf_port, eof_wait=10.0)
                ui.ok(f"Sent {kstuff_path.name} ({sent:,} bytes)", resp if resp else ("loader closed cleanly" if closed else ""))
                if args.interactive:
                    ui.prompt("Press Enter after Kstuff reports FPKG ready on the PS5: ")
                else:
                    if args.kstuff_delay > 0:
                        with ui.spinner(f"Waiting {args.kstuff_delay}s for Kstuff kernel patches to settle..."):
                            time.sleep(args.kstuff_delay)
                    alive = False
                    for _ in range(5):
                        if tcp_probe(ps5_addr, elf_port, timeout=2.0):
                            alive = True
                            break
                        time.sleep(1.0)
                    if not alive:
                        raise RuntimeError(f"PS5 elfldr ({ps5_addr}:{elf_port}) stopped responding after Kstuff.")
                    ui.ok("Kstuff settled", f"elfldr responsive on {ps5_addr}:{elf_port}")

            if nexhen_path is not None:
                ui.section("Step 4 · nexHEN")
                nexhen_ports = ports_cfg["nexhen_services"]
                existing = probe_nexhen_service(ps5_addr, nexhen_ports)
                if existing:
                    ui.skip(f"nexHEN already active on port {existing}", "skipping re-injection")
                else:
                    with ui.spinner(f"Sending {nexhen_path.name} to {ps5_addr}:{elf_port}..."):
                        sent, resp, _ = send_elf(nexhen_path, ps5_addr, elf_port, eof_wait=10.0)
                    ui.ok(f"Sent {nexhen_path.name} ({sent:,} bytes)", resp)
                    if args.interactive:
                        if shadowmount_path is not None:
                            ui.prompt("Press Enter after nexHEN Toolbox initializes: ")
                    else:
                        detected = None
                        with ui.spinner(f"Probing nexHEN services ({'/'.join(map(str, nexhen_ports))})..."):
                            for _ in range(12):
                                detected = probe_nexhen_service(ps5_addr, nexhen_ports)
                                if detected:
                                    break
                                time.sleep(1.0)
                        if detected:
                            ui.ok(f"nexHEN active on port {detected}")
                            time.sleep(2.0)
                        elif tcp_probe(ps5_addr, elf_port, timeout=2.5):
                            ui.ok("nexHEN sent", "optional network daemons disabled; elfldr healthy")
                        else:
                            raise RuntimeError(f"PS5 elfldr ({ps5_addr}:{elf_port}) stopped responding after nexHEN.")

            if shadowmount_path is not None:
                ui.section("Step 5 · ShadowMountPlus & Scan")
                sm = ShadowMountClient(ps5_addr, shadowmount_port)
                if sm.is_ready():
                    ui.skip(f"ShadowMountPlus already active on port {shadowmount_port}", "skipping re-injection")
                else:
                    with ui.spinner(f"Sending {shadowmount_path.name} to {ps5_addr}:{elf_port}..."):
                        sent, resp, _ = send_elf(shadowmount_path, ps5_addr, elf_port, eof_wait=8.0)
                    ui.ok(f"Sent {shadowmount_path.name} ({sent:,} bytes)", resp)
                    ready = False
                    with ui.spinner(f"Waiting for ShadowMountPlus API on :{shadowmount_port}..."):
                        for _ in range(30):
                            if sm.is_ready():
                                ready = True
                                break
                            time.sleep(1.0)
                    if ready:
                        ui.ok(f"ShadowMountPlus API ready on {ps5_addr}:{shadowmount_port}")
                    else:
                        ui.warn(
                            f"ShadowMountPlus API did not answer on :{shadowmount_port}",
                            f"Open http://{ps5_addr}:{shadowmount_port}/ to scan manually",
                        )

                if sm.is_ready():
                    scan_err = None
                    scan_res = None
                    with ui.spinner("Triggering library scan (POST /api/v1/scan)..."):
                        try:
                            scan_res = sm.scan(reset_attempts=False)
                        except Exception as exc:
                            scan_err = exc
                    if scan_err is not None:
                        ui.warn("ShadowMountPlus scan failed", str(scan_err))
                    else:
                        deferred = (scan_res or {}).get("scan_deferred")
                        detail = "scan deferred (game running)" if deferred else "scanning /data/homebrew"
                        ui.ok("ShadowMountPlus scan triggered", detail)

            if autoloader_path is not None:
                ui.section("Step 6 · ElNino Autoloader")
                autoload_plan = build_default_payload_plan(
                    catalog,
                    kstuff_delay=int(args.kstuff_delay),
                    update_payloads=args.update_payloads,
                    strict_checksums=args.strict_checksums,
                    nanodns_path=nanodns_path,
                    kstuff_path=kstuff_path,
                    nexhen_path=nexhen_path,
                    shadowmount_path=shadowmount_path,
                )

                run_step = True
                if args.interactive:
                    choice = ui.prompt(
                        "Sync /data/ps5_autoloader/ & install ElNino Autoloader if missing? [Y/n] "
                    ).lower()
                    if choice in {"n", "no"}:
                        ui.skip("Skipped ElNino Autoloader")
                        run_step = False
                if run_step:
                    setup_elnino_autoloader(
                        ps5_ip=ps5_addr,
                        elf_port=elf_port,
                        ftp_port=args.ftp_port,
                        autoloader_elf=autoloader_path,
                        payload_plan=autoload_plan,
                        reinstall=args.reinstall_autoloader,
                        force_sync=args.update_payloads,
                    )

        ui.section(f"Host active (DNS {host_ip}:{dns_port} · HTTPS {host_ip}:{https_port})")
        ui.sub("Press Ctrl-C to stop")
        _stream_log_forever(supervisor)

    return 0
