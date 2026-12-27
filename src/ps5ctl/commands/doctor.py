"""`ps5ctl doctor`: Non-destructive environment, network, port, PS5, and payload diagnostics."""

from __future__ import annotations

import argparse
import platform

from ..downloads import resolve_cached_payload, sha256_file
from ..elfldr import verify_elf64_x86_64
from ..net import (
    check_host_port,
    detect_default_route,
    discover_ps5_candidates,
    infer_upstream_dns,
    os_kind,
    rank_host_ips,
)
from ..paths import HOST_CERT, HOST_JS, load_catalog, load_state
from ..services import PS5UploadClient, ShadowMountClient, detect_privilege_cmd, find_node, probe_nexhen_service
from ..ui import ui


def run_doctor(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    ports = catalog["ports"]
    state = load_state()
    issues = 0

    ui.header("ps5ctl doctor", f"{os_kind()} ({platform.machine()}) · Python {platform.python_version()}")

    # 1. Runtime & host assets
    try:
        node_bin, node_ver = find_node()
        ui.ok(f"Node.js {node_ver}", node_bin)
    except Exception as exc:
        ui.err("Node.js unavailable", str(exc))
        issues += 1
        node_bin = ""

    if HOST_JS.is_file() and HOST_CERT.is_file():
        ui.ok("Host assets present", "ps5-14xx-host/tools/host.js + certs/localhost.pem")
    else:
        ui.err("Missing submodule host assets", "Run: git submodule update --init --recursive")
        issues += 1

    # 2. Network & host ports
    ui.section("Network & Ports")
    route = detect_default_route()
    host_ips = rank_host_ips(route, last_host_ip=str(state.get("host_ip", "")))
    if host_ips:
        top = host_ips[0]
        upstream, up_reason = infer_upstream_dns(top.ip, route, last_upstream=str(state.get("upstream", "")))
        dns_status, dns_detail = check_host_port("udp", top.ip, ports["dns"])
        https_status, https_detail = check_host_port("tcp", top.ip, ports["https"])

        priv = "unknown"
        if node_bin:
            try:
                priv = detect_privilege_cmd(ports["dns"], ports["https"], node_bin) or "none (direct)"
            except Exception as exc:
                priv = f"missing ({exc})"
                issues += 1

        ui.kv_block(
            [
                ("Host LAN IP", f"{top.ip} ({top.iface}, {top.cidr})", top.reason),
                ("Upstream DNS", upstream, up_reason),
                ("UDP 53 (DNS)", dns_status, dns_detail),
                ("TCP 443 (HTTPS)", https_status, https_detail),
                ("Elevation", priv, ""),
            ]
        )
    else:
        ui.warn("No active non-loopback IPv4 detected")

    # 3. PS5Upload & PS5 discovery
    ui.section("PS5 & Services")
    up = PS5UploadClient(args.engine_url)
    if up.is_ready():
        ui.ok("PS5Upload engine ready", up.base)
    else:
        ui.skip("PS5Upload engine not running", f"{up.base} (optional for exploit host)")

    ps5_ip = args.ps5_ip or ""
    if not ps5_ip and host_ips:
        with ui.spinner("Scanning LAN for PS5..."):
            cands = discover_ps5_candidates(
                host_ips[0].ip,
                host_ips[0].netmask,
                route.gateway,
                set(catalog["sony_ouis"]),
                shadowmount_port=ports["shadowmount"],
                last_ps5_ip=str(state.get("ps5_ip", "")),
            )
        if cands:
            top_ps5 = cands[0]
            if top_ps5.score >= 35:
                ps5_ip = top_ps5.ip
                ui.ok(f"PS5 candidate: {top_ps5.ip}:{top_ps5.elf_port}", top_ps5.reason)
            else:
                ui.skip("No confirmed PS5 on LAN", f"{len(cands)} generic neighbor(s) found")
        else:
            ui.skip("No PS5 detected on LAN", "console may be powered off")

    if ps5_ip:
        nex_port = probe_nexhen_service(ps5_ip, ports["nexhen_services"])
        sm_ok = ShadowMountClient(ps5_ip, ports["shadowmount"]).is_ready()
        ui.kv_block(
            [
                ("nexHEN", f"active (:{nex_port})" if nex_port else "not detected", ps5_ip),
                ("ShadowMountPlus", f"active (:{ports['shadowmount']})" if sm_ok else "not detected", ps5_ip),
            ]
        )

    # 4. Cached payloads
    ui.section("Cached Payloads")
    for name in catalog["payloads"]:
        cached = resolve_cached_payload(name, catalog)
        if not cached:
            ui.skip(f"{name} not cached", "will download automatically when needed")
            continue
        ok, detail = verify_elf64_x86_64(cached)
        digest = sha256_file(cached)
        if ok:
            ui.ok(f"{name} ({cached.name})", f"{detail} · sha256 {digest[:16]}…")
        else:
            ui.err(f"{name} ({cached.name})", detail)
            issues += 1

    ui.blank()
    if issues:
        ui.err(f"Doctor finished with {issues} issue(s)")
    else:
        ui.ok("All checks passed")
    return 1 if issues else 0
