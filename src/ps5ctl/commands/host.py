"""`ps5ctl host`: Cross-platform PS5 14.xx exploit host and hands-free payload sequence."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import time
from typing import Any

from ..elfldr import send_elf
from ..payload_spec import (
    DEFAULT_HOST_PAYLOADS,
    find_payload_order_warnings,
    format_payload_sequence,
    parse_payload_selection,
    resolve_payload_specs,
)
from .autoloader import setup_elnino_autoloader
from ..net import (
    DEFAULT_DIRECT_HOST_IP,
    DEFAULT_DIRECT_NETMASK,
    HostInterface,
    check_host_port,
    configure_direct_interface,
    detect_default_route,
    discover_ps5_candidates,
    find_free_port,
    format_interface_tag,
    infer_direct_peer_ip,
    infer_upstream_dns,
    is_slow_ethernet_media,
    is_valid_ipv4,
    is_valid_port,
    list_direct_interfaces,
    os_kind,
    rank_host_ips,
    tcp_probe,
)
from ..paths import HOST_ROOT, load_catalog, load_state, save_state
from ..services import (
    HostSupervisor,
    PS5UploadClient,
    ShadowMountClient,
    detect_active_kstuff_session,
    detect_privilege_cmd,
    find_node,
    probe_nexhen_service,
)
from ..ui import sanitize, ui


def _select_direct_host_ip(
    args: argparse.Namespace,
    route,
    state: dict[str, Any],
) -> tuple[str, str, str, str, HostInterface, bool]:
    """Select (and mark whether static config is needed) a direct wired Ethernet / sharing interface."""
    preferred_iface = (getattr(args, "iface", None) or "").strip()
    if args.ip and not is_valid_ipv4(args.ip):
        raise ValueError(f"Invalid host IPv4: {args.ip}")

    candidates = list_direct_interfaces(
        route,
        last_host_ip=str(state.get("host_ip", "")),
        preferred_iface=preferred_iface,
    )
    if not candidates:
        hint = (
            f"Interface {preferred_iface!r} was not found or is inactive."
            if preferred_iface
            else "No active wired Ethernet / USB-LAN adapter detected."
        )
        raise ValueError(
            f"{hint} Plug the Ethernet cable directly between your PS5 and USB-LAN adapter "
            "(ensure PS5 is powered on so link is active), or pass --iface <enX>."
        )

    picked = candidates[0]
    if args.interactive and len(candidates) > 1 and not preferred_iface:
        ui.section("Direct wired LAN adapters")
        for idx, c in enumerate(candidates, 1):
            ip_label = c.cidr if c.ip else "unconfigured (will assign 10.10.10.1/24)"
            tag = " (recommended)" if idx == 1 else ""
            ui.sub(f"{idx}) {c.iface}  {format_interface_tag(c)}  [{ip_label}]{tag}")
        choice = ui.prompt("Select direct LAN adapter [1]: ") or "1"
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            picked = candidates[int(choice) - 1]
        else:
            raise ValueError(f"Invalid direct adapter selection: {choice}")

    if args.ip:
        target_ip = args.ip
        target_mask = picked.netmask if (picked.ip == args.ip) else DEFAULT_DIRECT_NETMASK
        needs_config = picked.ip != target_ip
        reason = f"direct {format_interface_tag(picked)} (--ip)"
        return target_ip, picked.iface, target_mask, reason, picked, needs_config

    if picked.ip and not picked.is_link_local:
        reason = f"direct {format_interface_tag(picked)}"
        return picked.ip, picked.iface, picked.netmask, reason, picked, False

    target_ip = DEFAULT_DIRECT_HOST_IP
    target_mask = DEFAULT_DIRECT_NETMASK
    reason = f"direct {format_interface_tag(picked)} (auto-static {target_ip}/24)"
    return target_ip, picked.iface, target_mask, reason, picked, True


def _select_host_ip(args: argparse.Namespace, route, state: dict[str, Any]) -> tuple[str, str, str, str]:
    preferred_iface = (getattr(args, "iface", None) or "").strip()
    candidates = rank_host_ips(
        route,
        last_host_ip=str(state.get("host_ip", "")),
        preferred_iface=preferred_iface,
    )
    if args.ip:
        if not is_valid_ipv4(args.ip):
            raise ValueError(f"Invalid host IPv4: {args.ip}")
        for c in candidates:
            if c.ip == args.ip:
                return c.ip, c.iface, c.netmask, "provided via --ip"
        return args.ip, preferred_iface, "255.255.255.0", "provided via --ip"

    if preferred_iface:
        for c in candidates:
            if c.iface == preferred_iface:
                return c.ip, c.iface, c.netmask, f"selected interface ({c.iface})"
        raise ValueError(
            f"Interface {preferred_iface!r} has no IPv4 address. "
            f"Use `ps5ctl host --direct --iface {preferred_iface}` to auto-configure a static direct LAN IP."
        )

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
        link = format_interface_tag(c)
        ui.sub(f"{idx}) {c.ip}  {c.iface} ({link}, {c.cidr}) — {c.reason}{tag}")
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
    extra_probe_ips: list[str] | None = None,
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
                for cand in discover_ps5_candidates(
                    host_ip,
                    netmask,
                    upstream,
                    sony_ouis,
                    shadowmount_port,
                    extra_ips=extra_probe_ips,
                ):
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


def _select_host_payloads(args: argparse.Namespace, catalog: dict[str, Any]):
    raw_payloads = getattr(args, "payloads", None)
    skip_names: set[str] = set()
    if getattr(args, "skip_nanodns", False):
        skip_names.add("nanodns")
    if getattr(args, "skip_kstuff", False):
        skip_names.add("kstuff")
    if getattr(args, "skip_nexhen", False):
        skip_names.add("nexhen")
    if getattr(args, "skip_shadowmount", False):
        skip_names.add("shadowmount")
    if getattr(args, "skip_autoloader", False):
        skip_names.add("autoloader")

    specs = parse_payload_selection(
        raw_payloads,
        catalog,
        default_names=DEFAULT_HOST_PAYLOADS,
        skip_names=skip_names,
        allow_none=True,
    )
    if getattr(args, "host_only", False):
        if raw_payloads and specs:
            raise ValueError("Cannot combine --host-only with --payloads.")
        return []
    return specs


def run_host(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    ports_cfg = catalog["ports"]
    sony_ouis = set(catalog["sony_ouis"])
    state = load_state()

    selected_specs = _select_host_payloads(args, catalog)
    effective_host_only = bool(args.host_only) or len(selected_specs) == 0

    node_bin, node_ver = find_node()
    route = detect_default_route()

    direct_mode = bool(getattr(args, "direct", False))
    offline_mode = bool(getattr(args, "offline", False))
    direct_iface_obj: HostInterface | None = None
    needs_direct_config = False

    if direct_mode:
        host_ip, host_iface, host_mask, ip_reason, direct_iface_obj, needs_direct_config = _select_direct_host_ip(
            args, route, state
        )
    else:
        host_ip, host_iface, host_mask, ip_reason = _select_host_ip(args, route, state)

    if offline_mode or (args.upstream and args.upstream.strip().lower() in {"none", "offline", "0.0.0.0"}):
        upstream, upstream_reason = "none", "offline direct LAN (no upstream forwarding)"
    elif args.upstream:
        if not is_valid_ipv4(args.upstream):
            raise ValueError(f"Invalid upstream DNS IPv4: {args.upstream}")
        upstream, upstream_reason = args.upstream, "CLI"
    else:
        upstream, upstream_reason = infer_upstream_dns(host_ip, route, last_upstream=str(state.get("upstream", "")))

    direct_peer_hint = infer_direct_peer_ip(host_ip, host_mask) if direct_mode else ""

    if needs_direct_config:
        # Interface does not hold `host_ip` yet; defer socket conflict check until after configuration.
        dns_port = args.dns_port or ports_cfg["dns"]
        https_port = args.https_port or ports_cfg["https"]
        if not is_valid_port(dns_port) or not is_valid_port(https_port):
            raise ValueError(f"Invalid DNS/HTTPS port: {dns_port}/{https_port}")
        dns_reason = "pending direct IP config"
        https_reason = "pending direct IP config"
    else:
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

    if not effective_host_only and not ps5_addr:
        if needs_direct_config:
            ps5_addr = direct_peer_hint
            ps5_reason = "direct LAN peer (configure on PS5)"
        else:
            extra_ips = [direct_peer_hint] if direct_peer_hint else None
            with ui.spinner(f"Scanning LAN ({host_ip}/{host_mask}) for PS5..."):
                cands = discover_ps5_candidates(
                    host_ip,
                    host_mask,
                    upstream,
                    sony_ouis,
                    shadowmount_port,
                    last_ps5_ip=str(state.get("ps5_ip", "")),
                    extra_ips=extra_ips,
                )
            if cands and not args.interactive:
                if cands[0].score >= 35:
                    ps5_addr = cands[0].ip
                    ps5_reason = cands[0].reason
                    if not args.elf_port:
                        elf_port = cands[0].elf_port
                        elf_reason = cands[0].elf_port_reason
                elif direct_peer_hint:
                    ps5_addr = direct_peer_hint
                    ps5_reason = "direct LAN peer (waiting for PS5)"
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
                    ps5_addr = direct_peer_hint
                    ps5_reason = "direct LAN peer" if direct_peer_hint else "auto-detect when exploit runs"
                else:
                    raise ValueError(f"Invalid PS5 selection: {choice}")
            elif direct_peer_hint:
                ps5_addr = direct_peer_hint
                ps5_reason = "direct LAN peer (waiting for PS5)"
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
    mode_banner = f"{os_kind()} · direct LAN · Node {node_ver}" if direct_mode else f"{os_kind()} · Node {node_ver}"
    ui.header("ps5ctl host", mode_banner)
    rows: list[tuple[str, str, str]] = [
        ("Host IP", f"{host_ip} ({host_iface})" if host_iface else host_ip, ip_reason),
        ("DNS / HTTPS", f"UDP {dns_port}, TCP {https_port}", port_note),
        ("Upstream DNS", upstream, upstream_reason),
    ]
    if direct_iface_obj is not None:
        link_state = format_interface_tag(direct_iface_obj)
        if needs_direct_config:
            link_state += f" -> will configure {host_ip}/{host_mask}"
        rows.append(("Direct Link", f"{host_iface} ({link_state})", "Wi-Fi default route preserved"))
    if not effective_host_only:
        rows.append(("PS5 Target", f"{ps5_addr or '<auto-detect>'}:{elf_port}", f"{ps5_reason} · {elf_reason}"))
        payload_note = "custom selection (--payloads)" if getattr(args, "payloads", None) else "default sequence"
        rows.append(("Payloads", format_payload_sequence(selected_specs), payload_note))
        selected_names = {s.value for s in selected_specs if s.kind == "catalog"}
        if args.interactive:
            mode = "manual (--interactive)"
        elif "kstuff" in selected_names:
            mode = f"auto (Kstuff settle {args.kstuff_delay}s)"
        else:
            mode = "auto"
        sm_note = f"ShadowMountPlus :{shadowmount_port}" if "shadowmount" in selected_names else ""
        rows.append(("Progression", mode, sm_note))
    else:
        rows.append(("Payloads", "none", "--host-only" if args.host_only else "all skipped"))
    rows.append(("Privilege", priv_cmd or "none (direct)", str(HOST_ROOT.name)))
    ui.kv_block(rows)

    if direct_iface_obj is not None and is_slow_ethernet_media(direct_iface_obj.media):
        ui.warn(
            f"Adapter {host_iface} negotiated at {direct_iface_obj.media} (~11 MB/s max)",
            "Use a Gigabit USB 3.0 adapter + Cat5e/Cat6 cable for 80-112 MB/s uploads",
        )
    for warning in find_payload_order_warnings(selected_specs):
        ui.warn("Risky payload order", warning)
    if direct_iface_obj is not None and direct_iface_obj.kind == "sharing" and "conflict" in dns_reason:
        ui.warn(
            "macOS Internet Sharing occupies UDP 53 on bridge100",
            "Disable Internet Sharing and re-run `ps5ctl host --direct` for clean static 10.10.10.1/24 hosting",
        )

    if direct_mode:
        ui.section("PS5 Wired LAN Settings (Manual)")
        ui.sub(f"IP Address: {ps5_addr or direct_peer_hint}  ·  Subnet Mask: {host_mask}")
        ui.sub(f"Default Gateway: {host_ip}  ·  Primary DNS: {host_ip}  ·  Secondary DNS: 0.0.0.0")
        if os_kind() == "windows":
            ui.sub("Windows note: run as Administrator to auto-assign IP, and allow Node.js on Public networks if Firewall prompts")

    if args.dry_run:
        ui.blank()
        ui.ok("Dry run complete", "Host was not started")
        return 0

    if args.interactive:
        confirm = ui.prompt("Start exploit host with these settings? [Y/n] ").lower()
        if confirm in {"n", "no"}:
            ui.skip("Cancelled")
            return 0

    if needs_direct_config:
        ui.section(f"Configuring direct LAN ({host_iface})")
        method, svc = configure_direct_interface(host_iface, host_ip, host_mask)
        if os_kind() == "windows" and svc:
            revert_hint = f'revert later: netsh interface ipv4 set address name="{svc}" source=dhcp'
        elif svc:
            revert_hint = f'revert later: sudo networksetup -setdhcp "{svc}"'
        else:
            revert_hint = ""
        ui.ok(f"Configured {host_iface} -> {host_ip}/{host_mask} via {method}", revert_hint)
        dns_port, dns_reason = _select_host_port(
            "udp", host_ip, ports_cfg["dns"], args.dns_port, [5353, 5300, 5354, 5355], args.interactive
        )
        https_port, https_reason = _select_host_port(
            "tcp", host_ip, ports_cfg["https"], args.https_port, [8443, 4443, 8444, 9443], args.interactive
        )

    save_state(
        {
            "host_ip": host_ip,
            "upstream": upstream,
            "ps5_ip": ps5_addr,
            "elf_port": elf_port,
            "direct_iface": host_iface if direct_mode else None,
        }
    )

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

        if not effective_host_only:
            custom_overrides = {
                "nanodns": Path(args.nanodns) if args.nanodns else None,
                "kstuff": Path(args.kstuff) if args.kstuff else None,
                "nexhen": Path(args.nexhen) if args.nexhen else None,
                "shadowmount": Path(args.shadowmount) if args.shadowmount else None,
                "autoloader": Path(args.autoloader) if args.autoloader else None,
            }
            resolved_payloads = resolve_payload_specs(
                selected_specs,
                catalog,
                kstuff_delay=int(args.kstuff_delay),
                update_payloads=args.update_payloads,
                strict_checksums=args.strict_checksums,
                custom_overrides=custom_overrides,
            )

            ui.section("Step 1 · Exploit PS5")
            ui.sub(f"Set PS5 Primary DNS to {host_ip} (Secondary 0.0.0.0) and open Settings -> User's Guide")
            ps5_addr, elf_port = _wait_for_elfldr(
                supervisor, host_ip, host_mask, upstream, ps5_addr, elf_port,
                shadowmount_port, sony_ouis, args.interactive,
                extra_probe_ips=[direct_peer_hint] if direct_peer_hint else None,
            )
            save_state({"ps5_ip": ps5_addr, "elf_port": elf_port})

            total_payloads = len(resolved_payloads)
            for idx, item in enumerate(resolved_payloads):
                step_num = idx + 2
                has_next = idx < total_payloads - 1

                if item.name == "nanodns":
                    ui.section(f"Step {step_num} · nanoDNS")
                    with ui.spinner(f"Sending {item.path.name} to {ps5_addr}:{elf_port}..."):
                        sent, resp, closed = send_elf(item.path, ps5_addr, elf_port, eof_wait=2.5)
                    ui.ok(f"Sent {item.path.name} ({sent:,} bytes)", resp if resp else ("loader closed cleanly" if closed else ""))
                    if not args.interactive and has_next:
                        time.sleep(1.5)

                elif item.name == "kstuff":
                    ui.section(f"Step {step_num} · {item.label}")
                    active_session = (
                        None
                        if getattr(args, "force_kstuff", False)
                        else detect_active_kstuff_session(ps5_addr, ports_cfg["nexhen_services"], shadowmount_port)
                    )
                    if active_session:
                        ui.skip(
                            f"Active session detected via {active_session} — skipping Kstuff re-injection",
                            "Re-injecting Kstuff over an active session risks a kernel panic (reboot cleanly or pass --force-kstuff)",
                        )
                    else:
                        with ui.spinner(f"Sending {item.path.name} to {ps5_addr}:{elf_port}..."):
                            sent, resp, closed = send_elf(item.path, ps5_addr, elf_port, eof_wait=10.0)
                        ui.ok(f"Sent {item.path.name} ({sent:,} bytes)", resp if resp else ("loader closed cleanly" if closed else ""))
                        if args.interactive:
                            if has_next:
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

                elif item.name == "nexhen":
                    ui.section(f"Step {step_num} · nexHEN")
                    nexhen_ports = ports_cfg["nexhen_services"]
                    existing = probe_nexhen_service(ps5_addr, nexhen_ports)
                    if existing:
                        ui.skip(f"nexHEN already active on port {existing}", "skipping re-injection")
                    else:
                        with ui.spinner(f"Sending {item.path.name} to {ps5_addr}:{elf_port}..."):
                            sent, resp, _ = send_elf(item.path, ps5_addr, elf_port, eof_wait=10.0)
                        ui.ok(f"Sent {item.path.name} ({sent:,} bytes)", resp)
                        if args.interactive:
                            if has_next:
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
                                if has_next:
                                    time.sleep(2.0)
                            elif tcp_probe(ps5_addr, elf_port, timeout=2.5):
                                ui.ok("nexHEN sent", "optional network daemons disabled; elfldr healthy")
                            else:
                                raise RuntimeError(f"PS5 elfldr ({ps5_addr}:{elf_port}) stopped responding after nexHEN.")

                elif item.name == "shadowmount":
                    ui.section(f"Step {step_num} · ShadowMountPlus & Scan")
                    sm = ShadowMountClient(ps5_addr, shadowmount_port)
                    if sm.is_ready():
                        ui.skip(f"ShadowMountPlus already active on port {shadowmount_port}", "skipping re-injection")
                    else:
                        with ui.spinner(f"Sending {item.path.name} to {ps5_addr}:{elf_port}..."):
                            sent, resp, _ = send_elf(item.path, ps5_addr, elf_port, eof_wait=8.0)
                        ui.ok(f"Sent {item.path.name} ({sent:,} bytes)", resp)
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

                elif item.name == "autoloader":
                    ui.section(f"Step {step_num} · ElNino Autoloader")
                    autoload_plan = [
                        (p.path, p.delay_ms)
                        for p in resolved_payloads
                        if p.name != "autoloader"
                    ]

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
                            autoloader_elf=item.path,
                            payload_plan=autoload_plan,
                            reinstall=args.reinstall_autoloader,
                            force_sync=args.update_payloads,
                        )

                else:
                    ui.section(f"Step {step_num} · {item.label}")
                    with ui.spinner(f"Sending {item.path.name} to {ps5_addr}:{elf_port}..."):
                        sent, resp, closed = send_elf(item.path, ps5_addr, elf_port, eof_wait=8.0)
                    ui.ok(f"Sent {item.path.name} ({sent:,} bytes)", resp if resp else ("loader closed cleanly" if closed else ""))
                    if args.interactive:
                        if has_next:
                            ui.prompt(f"Press Enter after {item.label} finishes initializing: ")
                    elif has_next:
                        time.sleep(item.delay_ms / 1000.0)

        ui.section(f"Host active (DNS {host_ip}:{dns_port} · HTTPS {host_ip}:{https_port})")
        ui.sub("Press Ctrl-C to stop")
        _stream_log_forever(supervisor)

    return 0
