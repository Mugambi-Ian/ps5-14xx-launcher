"""`ps5ctl host`: Cross-platform PS5 14.xx exploit host and hands-free payload sequence."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time
from typing import Any

from ..downloads import ensure_payload
from ..elfldr import send_elf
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
        entered = input("No active LAN IPv4 found. Enter this host's LAN IPv4: ").strip()
        if not is_valid_ipv4(entered):
            raise ValueError(f"Invalid host IPv4: {entered}")
        return entered, "", "255.255.255.0", "entered manually"

    if not args.interactive or len(candidates) == 1:
        top = candidates[0]
        return top.ip, top.iface, top.netmask, f"inferred ({top.reason})"

    print("Inferred host LAN IPv4 candidates:")
    for idx, c in enumerate(candidates, 1):
        tag = " [Recommended]" if idx == 1 else ""
        print(f"  {idx}) {c.ip:15s}  ({c.iface}, {c.cidr})  {c.reason}{tag}")
    choice = input("Select host LAN IP [1] (or type IPv4): ").strip() or "1"
    if is_valid_ipv4(choice):
        return choice, "", "255.255.255.0", "entered manually"
    if choice.isdigit() and 1 <= int(choice) <= len(candidates):
        picked = candidates[int(choice) - 1]
        return picked.ip, picked.iface, picked.netmask, f"inferred ({picked.reason})"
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
        return explicit_port, "provided via CLI"

    status, detail = check_host_port(proto, bind_ip, default_port)
    if status != "in_use":
        return default_port, f"inferred protocol default ({detail})"

    alt = find_free_port(proto, bind_ip, fallbacks)
    print(f"WARNING: Host {proto.upper()} port {default_port} on {bind_ip} appears occupied by {detail}.", file=sys.stderr)
    print(
        f"WARNING: PS5 User's Guide requires port {default_port} directly (alternate port {alt} needs redirection).",
        file=sys.stderr,
    )
    if not interactive:
        return default_port, f"protocol required (conflict: {detail}; free alt: {alt})"
    choice = input(f"{proto.upper()} port [{default_port}] (or type {alt} for free alternate): ").strip()
    if not choice:
        return default_port, f"protocol default (warning: {detail} active)"
    if not choice.isdigit() or not is_valid_port(int(choice)):
        raise ValueError(f"Invalid port: {choice}")
    port = int(choice)
    return port, f"free alternate (port {default_port} busy: {detail})"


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
    settle_secs: float = 4.0,
) -> tuple[str, int]:
    if interactive:
        input("When the PS5 exploit finishes and elfldr is ready, press Enter to continue... ")
    else:
        print(f"Waiting for PS5 elfldr (polling every {int(poll_secs)}s; press Ctrl-C to stop)...")

    seen_dns = False
    seen_elfldr_dl = False
    tick = 0

    while True:
        log_text = supervisor.read_log()
        if not seen_dns and "dns match " in log_text:
            seen_dns = True
            print("  [host] PS5 opened User's Guide (manuals.playstation matched).")
        if not seen_elfldr_dl and "elfldr.elf" in log_text:
            seen_elfldr_dl = True
            print(f"  [host] PS5 fetched elfldr.elf; waiting for TCP {elf_port} to open...")

        if ps5_addr:
            if tcp_probe(ps5_addr, elf_port, timeout=1.2):
                print(f"PS5 ELF loader detected on {ps5_addr}:{elf_port}.")
                break
            alt_port = 9021 if elf_port == 9020 else 9020
            if tcp_probe(ps5_addr, alt_port, timeout=0.9):
                print(f"PS5 ELF loader detected on alternate port {ps5_addr}:{alt_port} (switching from {elf_port}).")
                elf_port = alt_port
                break

        if not ps5_addr or tick % 5 == 4:
            for cand in discover_ps5_candidates(host_ip, netmask, upstream, sony_ouis, shadowmount_port):
                if 9021 in cand.open_ports or 9020 in cand.open_ports:
                    ps5_addr = cand.ip
                    elf_port = cand.elf_port
                    print(f"Auto-detected active PS5 ELF loader at {ps5_addr}:{elf_port} ({cand.reason}).")
                    break
                if not ps5_addr and cand.score >= 75:
                    ps5_addr = cand.ip
                    print(f"  [lan] Detected PS5 at {ps5_addr} ({cand.reason}); waiting for port {elf_port}...")
            else:
                if not supervisor.is_alive():
                    raise RuntimeError("Exploit host exited unexpectedly while waiting for PS5.")
                tick += 1
                time.sleep(poll_secs)
                continue
            break

        if not supervisor.is_alive():
            raise RuntimeError("Exploit host exited unexpectedly while waiting for PS5.")
        tick += 1
        time.sleep(poll_secs)

    if not seen_elfldr_dl and "elfldr.elf" in supervisor.read_log():
        seen_elfldr_dl = True
    if seen_elfldr_dl and settle_secs > 0:
        print(f"Letting elfldr + Payload Manager settle ({int(settle_secs)}s)...")
        time.sleep(settle_secs)
        if not tcp_probe(ps5_addr, elf_port, timeout=2.5):
            raise RuntimeError(f"PS5 elfldr at {ps5_addr}:{elf_port} stopped responding during settle.")

    return ps5_addr, elf_port


def _stream_log_forever(supervisor: HostSupervisor) -> None:
    assert supervisor.log_file is not None
    with supervisor.log_file.open("r", encoding="utf-8", errors="replace") as f:
        f.seek(0, 2)
        while supervisor.is_alive():
            line = f.readline()
            if line:
                sys.stdout.write(line)
                sys.stdout.flush()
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
        upstream, upstream_reason = args.upstream, "provided via --upstream"
    else:
        upstream, up_detail = infer_upstream_dns(host_ip, route, last_upstream=str(state.get("upstream", "")))
        upstream_reason = f"inferred ({up_detail})"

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
    ps5_reason = "provided via --ps5-ip" if ps5_addr else ""
    elf_port = args.elf_port or ports_cfg["elfldr"]
    elf_reason = "provided via --elf-port" if args.elf_port else "ElNino elfldr protocol default"

    if not args.host_only and not ps5_addr:
        print(f"Scanning LAN ({host_ip}/{host_mask}) for PS5 (UDP 987, Sony OUI, active ports)...")
        cands = discover_ps5_candidates(
            host_ip, host_mask, upstream, sony_ouis, shadowmount_port, last_ps5_ip=str(state.get("ps5_ip", ""))
        )
        if cands and (not args.interactive):
            if cands[0].score >= 35:
                ps5_addr = cands[0].ip
                ps5_reason = f"inferred ({cands[0].reason})"
                if not args.elf_port:
                    elf_port = cands[0].elf_port
                    elf_reason = cands[0].elf_port_reason
            else:
                ps5_reason = "will auto-detect on LAN once PS5 runs exploit"
        elif cands and args.interactive:
            print("Inferred PS5 target candidates:")
            for idx, c in enumerate(cands, 1):
                tag = " [Recommended]" if idx == 1 and c.score >= 35 else ""
                print(f"  {idx}) {c.ip:15s}  port {c.elf_port:<5d}  {c.reason}{tag}")
            prompt = "Select PS5 IP [1] (or type IPv4): " if cands[0].score >= 35 else "Pick number, enter IPv4, or press Enter to detect after exploit: "
            choice = input(prompt).strip()
            if not choice and cands[0].score >= 35:
                choice = "1"
            if is_valid_ipv4(choice):
                ps5_addr, ps5_reason = choice, "entered manually"
            elif choice.isdigit() and 1 <= int(choice) <= len(cands):
                picked = cands[int(choice) - 1]
                ps5_addr, ps5_reason = picked.ip, f"inferred ({picked.reason})"
                if not args.elf_port:
                    elf_port, elf_reason = picked.elf_port, picked.elf_port_reason
            elif not choice:
                ps5_reason = "will auto-detect after exploit"
            else:
                raise ValueError(f"Invalid PS5 selection: {choice}")
        else:
            ps5_reason = "will auto-detect on LAN once PS5 runs exploit"

    if ps5_addr:
        if not is_valid_ipv4(ps5_addr):
            raise ValueError(f"Invalid PS5 IPv4: {ps5_addr}")
        if ps5_addr == host_ip:
            raise ValueError(f"Host IP ({host_ip}) and PS5 IP ({ps5_addr}) cannot be identical.")
    if not is_valid_port(elf_port):
        raise ValueError(f"Invalid ELF port: {elf_port}")

    priv_cmd = detect_privilege_cmd(dns_port, https_port, node_bin)

    iface_label = f" ({host_iface})" if host_iface else ""
    print(f"\nPS5 14.xx host recommendations ({os_kind()})")
    print(f"  Host files:          {HOST_ROOT}")
    print(f"  Host LAN IP:         {host_ip}{iface_label}  [{ip_reason}]")
    print(f"  Host DNS / HTTPS:    UDP {dns_port} ({dns_reason}), TCP {https_port} ({https_reason})")
    print(f"  Upstream DNS:        {upstream}  [{upstream_reason}]")
    if not args.host_only:
        print(f"  PS5 target:          {ps5_addr or '<auto-detect on exploit>'}:{elf_port}  [{ps5_reason}; {elf_reason}]")
        print(f"  ShadowMountPlus API: port {shadowmount_port}")
        mode = "manual (--interactive)" if args.interactive else f"automatic (probe-driven; Kstuff settle {args.kstuff_delay}s)"
        print(f"  Stage progression:   {mode}")
    print(f"  Node.js:             {node_bin} ({node_ver})")
    print(f"  Privilege elevation: {priv_cmd or 'none (direct)'}")

    if args.dry_run:
        print("\nDry run complete; host was not started.")
        return 0

    if args.interactive:
        confirm = input("Start exploit host with these recommendations? [Y/n] ").strip().lower()
        if confirm in {"n", "no"}:
            print("Cancelled.")
            return 0

    save_state({"host_ip": host_ip, "upstream": upstream, "ps5_ip": ps5_addr, "elf_port": elf_port})

    if not args.no_ps5upload:
        PS5UploadClient(args.engine_url).launch_if_installed()

    with HostSupervisor(
        node_bin=node_bin,
        ip=host_ip,
        upstream=upstream,
        dns_port=dns_port,
        https_port=https_port,
        priv_cmd=priv_cmd,
    ) as supervisor:
        print(supervisor.read_log().strip())
        print(f"PS5 exploit host listening (DNS {host_ip}:{dns_port}, HTTPS {host_ip}:{https_port}).")

        if not args.host_only:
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

            print("\n=== Step 1: Exploit PS5 (Auto-Detecting elfldr) ===")
            print(f"On the PS5: set Primary DNS to {host_ip} (Secondary 0.0.0.0), then open Settings -> User's Guide.")
            ps5_addr, elf_port = _wait_for_elfldr(
                supervisor, host_ip, host_mask, upstream, ps5_addr, elf_port,
                shadowmount_port, sony_ouis, args.interactive,
            )
            save_state({"ps5_ip": ps5_addr, "elf_port": elf_port})

            # Established PS5 14.xx protocol order: Kstuff FIRST -> nexHEN -> ShadowMountPlus -> Scan
            if kstuff_path is not None:
                print("\n=== Step 2: Load Kstuff 14.xx (Kernel FPKG/FSELF Patches) ===")
                sent, resp, closed = send_elf(kstuff_path, ps5_addr, elf_port, eof_wait=10.0)
                if resp:
                    print(resp)
                print(f"Sent Kstuff ({sent} bytes{', loader closed cleanly' if closed else ''}).")
                if args.interactive:
                    input("After Kstuff reports FPKG ready on the PS5, press Enter to continue... ")
                else:
                    if args.kstuff_delay > 0:
                        print(f"Waiting {args.kstuff_delay}s for Kstuff kernel patches to settle...")
                        time.sleep(args.kstuff_delay)
                    if not any(tcp_probe(ps5_addr, elf_port, timeout=2.0) or (time.sleep(1.0) and False) for _ in range(5)):
                        raise RuntimeError(f"PS5 elfldr ({ps5_addr}:{elf_port}) stopped responding after Kstuff.")
                    print(f"PS5 elfldr ({ps5_addr}:{elf_port}) verified responsive after Kstuff.")

            if nexhen_path is not None:
                print("\n=== Step 3: Load nexHEN ===")
                nexhen_ports = ports_cfg["nexhen_services"]
                existing = probe_nexhen_service(ps5_addr, nexhen_ports)
                if existing:
                    print(f"nexHEN service already active on {ps5_addr}:{existing}; skipping re-injection.")
                else:
                    sent, resp, closed = send_elf(nexhen_path, ps5_addr, elf_port, eof_wait=10.0)
                    if resp:
                        print(resp)
                    print(f"Sent nexHEN ({sent} bytes{', loader closed cleanly' if closed else ''}).")
                    if args.interactive:
                        if shadowmount_path is not None:
                            input("After nexHEN Toolbox initializes, press Enter to load ShadowMountPlus... ")
                    else:
                        print(f"Probing nexHEN services ({'/'.join(map(str, nexhen_ports))})...")
                        detected = None
                        for _ in range(12):
                            detected = probe_nexhen_service(ps5_addr, nexhen_ports)
                            if detected:
                                break
                            time.sleep(1.0)
                        if detected:
                            print(f"nexHEN verified active (port {detected} open); settling 2s...")
                            time.sleep(2.0)
                        elif tcp_probe(ps5_addr, elf_port, timeout=2.5):
                            print("nexHEN network daemons not exposed (or disabled), but PS5 elfldr is healthy; proceeding.")
                        else:
                            raise RuntimeError(f"PS5 elfldr ({ps5_addr}:{elf_port}) stopped responding after nexHEN.")

            if shadowmount_path is not None:
                print("\n=== Step 4: Load ShadowMountPlus & Auto-Scan Homebrew ===")
                sm = ShadowMountClient(ps5_addr, shadowmount_port)
                if sm.is_ready():
                    print(f"ShadowMountPlus API already running on {ps5_addr}:{shadowmount_port}; skipping re-injection.")
                else:
                    sent, resp, _ = send_elf(shadowmount_path, ps5_addr, elf_port, eof_wait=8.0)
                    if resp:
                        print(resp)
                    print(f"Sent ShadowMountPlus ({sent} bytes). Polling API on port {shadowmount_port}...")
                    for sec in range(1, 31):
                        if sm.is_ready():
                            print(f"ShadowMountPlus API ready ({sec}s).")
                            break
                        time.sleep(1.0)
                    else:
                        print(
                            f"WARNING: ShadowMountPlus API did not answer on {ps5_addr}:{shadowmount_port}. "
                            f"Open http://{ps5_addr}:{shadowmount_port}/ to scan manually.",
                            file=sys.stderr,
                        )
                if sm.is_ready():
                    print("Triggering ShadowMountPlus library scan (POST /api/v1/scan)...")
                    try:
                        res = sm.scan(reset_attempts=False)
                        print(f"Scan response: {res}")
                    except Exception as exc:
                        print(f"WARNING: Scan request failed: {exc}", file=sys.stderr)

        print(f"\nExploit host remains running (DNS {host_ip}:{dns_port}, HTTPS {host_ip}:{https_port}). Press Ctrl-C to stop.")
        _stream_log_forever(supervisor)

    return 0
