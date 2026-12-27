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


def run_doctor(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    ports = catalog["ports"]
    state = load_state()
    issues = 0

    print(f"Environment: {os_kind()} ({platform.machine()}), Python {platform.python_version()}")

    # 1. Node & submodule host assets
    try:
        node_bin, node_ver = find_node()
        print(f"  [OK]   Node.js:      {node_bin} ({node_ver})")
    except Exception as exc:
        print(f"  [FAIL] Node.js:      {exc}")
        issues += 1
        node_bin = ""

    for label, p in (("host.js", HOST_JS), ("TLS cert", HOST_CERT)):
        if p.is_file():
            print(f"  [OK]   {label:12s}  {p}")
        else:
            print(f"  [FAIL] {label:12s}  missing ({p})")
            issues += 1

    # 2. Network & ports
    route = detect_default_route()
    host_ips = rank_host_ips(route, last_host_ip=str(state.get("host_ip", "")))
    if host_ips:
        top = host_ips[0]
        print(f"  [OK]   Host LAN IP:  {top.ip} ({top.iface}, {top.cidr}) [{top.reason}]")
        upstream, up_reason = infer_upstream_dns(top.ip, route, last_upstream=str(state.get("upstream", "")))
        print(f"  [OK]   Upstream DNS: {upstream} [{up_reason}]")
        for proto, port in (("udp", ports["dns"]), ("tcp", ports["https"])):
            status, detail = check_host_port(proto, top.ip, port)
            tag = "WARN" if status == "in_use" else "OK"
            print(f"  [{tag:4s}] Host {proto.upper()} {port:<4d}  {status} ({detail})")
        if node_bin:
            try:
                priv = detect_privilege_cmd(ports["dns"], ports["https"], node_bin)
                print(f"  [OK]   Elevation:    {priv or 'none (direct)'}")
            except Exception as exc:
                print(f"  [FAIL] Elevation:    {exc}")
                issues += 1
    else:
        print("  [WARN] Host LAN IP:  no active non-loopback IPv4 detected")

    # 3. PS5Upload local engine
    up = PS5UploadClient(args.engine_url)
    if up.is_ready():
        print(f"  [OK]   PS5Upload:    engine ready at {up.base}")
    else:
        print(f"  [INFO] PS5Upload:    not running at {up.base} (optional for exploit host)")

    # 4. PS5 discovery & active services
    ps5_ip = args.ps5_ip or ""
    if not ps5_ip and host_ips:
        cands = discover_ps5_candidates(
            host_ips[0].ip, host_ips[0].netmask, route.gateway, set(catalog["sony_ouis"]),
            shadowmount_port=ports["shadowmount"], last_ps5_ip=str(state.get("ps5_ip", "")),
        )
        if cands:
            print("PS5 LAN candidates:")
            for c in cands[:4]:
                print(f"  - {c.ip:15s}  score={c.score:<3d}  port={c.elf_port}  ({c.reason})")
            if cands[0].score >= 35:
                ps5_ip = cands[0].ip
        else:
            print("PS5 LAN candidates: none detected (console may be powered off)")

    if ps5_ip:
        nex_port = probe_nexhen_service(ps5_ip, ports["nexhen_services"])
        sm_ok = ShadowMountClient(ps5_ip, ports["shadowmount"]).is_ready()
        print(f"PS5 services ({ps5_ip}):")
        print(f"  nexHEN:          {'active on port ' + str(nex_port) if nex_port else 'not detected'}")
        print(f"  ShadowMountPlus: {'active on port ' + str(ports['shadowmount']) if sm_ok else 'not detected'}")

    # 5. Cached payload ELFs
    print("Cached payloads:")
    for name, spec in catalog["payloads"].items():
        cached = resolve_cached_payload(name, catalog)
        if not cached:
            print(f"  [MISS] {name:12s}  not cached (will auto-download on run)")
            continue
        ok, detail = verify_elf64_x86_64(cached)
        digest = sha256_file(cached)
        tag = "OK" if ok else "FAIL"
        if not ok:
            issues += 1
        print(f"  [{tag:4s}] {name:12s}  {cached.name:22s}  {detail}  sha256={digest[:16]}...")

    return 1 if issues else 0
