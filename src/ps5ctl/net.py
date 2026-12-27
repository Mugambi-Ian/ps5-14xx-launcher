"""Cross-platform network inference, port conflict checks, and PS5 LAN discovery."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request


_VIRTUAL_IFACE_RE = re.compile(
    r"^(docker|veth|br-|virbr|vmnet|vboxnet|utun|tun|tap|wg|tailscale|zt|ham|awdl|llw|bridge|lo|anpi|ap\d|vEthernet|WSL)",
    re.IGNORECASE,
)
_PHYSICAL_IFACE_RE = re.compile(
    r"^(en\d+|eth\d+|eno\d+|enp\d+|wlan\d+|wlp\d+|wi-?fi|ethernet)",
    re.IGNORECASE,
)


@dataclass
class HostInterface:
    ip: str
    iface: str
    netmask: str
    cidr: str
    score: int = 0
    reason: str = ""


@dataclass
class DefaultRoute:
    gateway: str = ""
    iface: str = ""
    src_ip: str = ""


@dataclass
class PS5Candidate:
    ip: str
    score: int
    elf_port: int
    elf_port_reason: str
    reason: str
    mac: str = ""
    open_ports: set[int] = field(default_factory=set)


def os_kind() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "linux":
        return "linux"
    if sys_name == "windows":
        return "windows"
    if "bsd" in sys_name:
        return "bsd"
    return sys_name or "unix"


def is_valid_ipv4(addr: str) -> bool:
    if not addr or not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", addr):
        return False
    parts = addr.split(".")
    for part in parts:
        if len(part) > 1 and part.startswith("0"):
            return False
        if not 0 <= int(part) <= 255:
            return False
    return True


def is_valid_port(port: int) -> bool:
    return isinstance(port, int) and 1 <= port <= 65535


def normalize_mac(raw: str) -> str:
    if not raw:
        return ""
    parts = raw.strip().lower().replace("-", ":").split(":")
    if len(parts) != 6 or not all(re.fullmatch(r"[0-9a-f]{1,2}", p) for p in parts):
        return ""
    return ":".join(p.zfill(2) for p in parts)


def _run_cmd(cmd: list[str], timeout: float = 4.0) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.stdout if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _primary_udp_source_ip() -> str:
    """Fast kernel routing lookup without sending traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        ip = sock.getsockname()[0]
        return ip if is_valid_ipv4(ip) and not ip.startswith("127.") else ""
    except OSError:
        return ""
    finally:
        sock.close()


def detect_default_route() -> DefaultRoute:
    kind = os_kind()
    gw, iface, src = "", "", ""

    if kind in {"macos", "bsd"} and shutil.which("route"):
        out = _run_cmd(["route", "-n", "get", "default"])
        m_gw = re.search(r"^\s*gateway:\s*(\S+)", out, re.MULTILINE)
        m_if = re.search(r"^\s*interface:\s*(\S+)", out, re.MULTILINE)
        if m_gw:
            gw = m_gw.group(1)
        if m_if:
            iface = m_if.group(1)
    elif kind == "linux":
        if shutil.which("ip"):
            out = _run_cmd(["ip", "-4", "route", "get", "1.1.1.1"]) or _run_cmd(["ip", "-4", "route", "show", "default"])
            line = out.splitlines()[0] if out.splitlines() else ""
            m_gw = re.search(r"\bvia\s+(\S+)", line)
            m_if = re.search(r"\bdev\s+(\S+)", line)
            m_src = re.search(r"\bsrc\s+(\S+)", line)
            if m_gw:
                gw = m_gw.group(1)
            if m_if:
                iface = m_if.group(1)
            if m_src:
                src = m_src.group(1)
        if not gw and Path("/proc/net/route").is_file():
            try:
                for line in Path("/proc/net/route").read_text(encoding="utf-8").splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 3 and cols[1] == "00000000" and re.fullmatch(r"[0-9a-fA-F]{8}", cols[2]):
                        iface = iface or cols[0]
                        hx = cols[2]
                        gw = ".".join(str(int(hx[i : i + 2], 16)) for i in (6, 4, 2, 0))
                        break
            except OSError:
                pass
    elif kind == "windows":
        if shutil.which("powershell"):
            ps = (
                '$r = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue '
                '| Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; '
                'if ($r) { $a = Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 '
                '-ErrorAction SilentlyContinue | Select-Object -First 1; '
                'Write-Output ("{0}`t{1}`t{2}" -f $r.NextHop, $r.InterfaceAlias, $(if ($a) { $a.IPAddress } else { "" })) }'
            )
            out = _run_cmd(["powershell", "-NoProfile", "-Command", ps]).strip()
            if "\t" in out:
                parts = out.splitlines()[0].split("\t")
                gw = parts[0].strip()
                iface = parts[1].strip() if len(parts) > 1 else ""
                src = parts[2].strip() if len(parts) > 2 else ""

    if not is_valid_ipv4(src):
        src = _primary_udp_source_ip()
    return DefaultRoute(
        gateway=gw if is_valid_ipv4(gw) else "",
        iface=iface,
        src_ip=src if is_valid_ipv4(src) else "",
    )


def _hex_mask_to_dotted(raw: str) -> str:
    if raw.startswith("0x") and len(raw) == 10:
        val = int(raw, 16)
        return str(ipaddress.IPv4Address(val))
    if is_valid_ipv4(raw):
        return raw
    return "255.255.255.0"


def list_host_interfaces() -> list[HostInterface]:
    """Enumerate active non-loopback IPv4 interfaces cross-platform."""
    kind = os_kind()
    found: list[HostInterface] = []
    seen: set[str] = set()

    def add(ip: str, iface: str, mask: str) -> None:
        if not is_valid_ipv4(ip) or ip.startswith("127.") or ip.startswith("169.254.") or ip in seen:
            return
        seen.add(ip)
        try:
            net = ipaddress.IPv4Interface(f"{ip}/{mask}")
            cidr = str(net)
            netmask = str(net.netmask)
        except ValueError:
            cidr = f"{ip}/24"
            netmask = "255.255.255.0"
        found.append(HostInterface(ip=ip, iface=iface, netmask=netmask, cidr=cidr))

    if kind == "linux" and shutil.which("ip"):
        out = _run_cmd(["ip", "-4", "-o", "addr", "show", "up"])
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if m:
                iface, ip, prefix = m.group(1), m.group(2), m.group(3)
                mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
                add(ip, iface, mask)
    elif kind in {"macos", "bsd"} and shutil.which("ifconfig"):
        out = _run_cmd(["ifconfig"])
        cur_iface, active = "", False
        for line in out.splitlines():
            m_hdr = re.match(r"^([A-Za-z0-9_.:-]+):\s+flags=\d+<([^>]*)>", line)
            if m_hdr:
                cur_iface = m_hdr.group(1)
                flags = m_hdr.group(2).split(",")
                active = "UP" in flags and "LOOPBACK" not in flags
                continue
            if active:
                m_inet = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:\s+netmask\s+(\S+))?", line)
                if m_inet:
                    mask = _hex_mask_to_dotted(m_inet.group(2) or "255.255.255.0")
                    add(m_inet.group(1), cur_iface, mask)
    elif kind == "windows" and shutil.which("powershell"):
        ps = (
            'Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | '
            'Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | '
            'ForEach-Object { Write-Output ("{0}`t{1}`t{2}" -f $_.IPAddress, $_.InterfaceAlias, $_.PrefixLength) }'
        )
        for line in _run_cmd(["powershell", "-NoProfile", "-Command", ps]).splitlines():
            parts = line.strip().split("\t")
            if len(parts) == 3 and parts[2].isdigit():
                mask = str(ipaddress.IPv4Network(f"0.0.0.0/{parts[2]}").netmask)
                add(parts[0], parts[1], mask)

    # Fallback via primary UDP route socket if OS command was restricted or absent
    if not found:
        src = _primary_udp_source_ip()
        if src:
            add(src, "default", "255.255.255.0")

    return found


def same_subnet(ip_a: str, ip_b: str, netmask: str) -> bool:
    try:
        net_a = ipaddress.IPv4Interface(f"{ip_a}/{netmask}").network
        return ipaddress.IPv4Address(ip_b) in net_a
    except ValueError:
        return False


def rank_host_ips(route: DefaultRoute, last_host_ip: str = "") -> list[HostInterface]:
    """Score and rank active host LAN IPv4 addresses."""
    candidates = list_host_interfaces()
    for c in candidates:
        score = 0
        reasons: list[str] = []
        addr = ipaddress.IPv4Address(c.ip)
        if route.src_ip and c.ip == route.src_ip:
            score += 120
            reasons.append("default-route source IP")
        if route.iface and c.iface == route.iface:
            score += 100
            reasons.append(f"default-route interface ({c.iface})")
        if route.gateway and same_subnet(c.ip, route.gateway, c.netmask):
            score += 50
            reasons.append(f"matches gateway {route.gateway}")
        if addr.is_private and not (ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255")):
            score += 20
            reasons.append("private LAN")
        if _VIRTUAL_IFACE_RE.match(c.iface) or (
            ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255")
        ):
            score -= 80
            reasons.append("virtual/VPN interface")
        elif _PHYSICAL_IFACE_RE.match(c.iface):
            score += 10
        if last_host_ip and c.ip == last_host_ip:
            score += 5
            reasons.append("last session")
        c.score = score
        c.reason = ", ".join(reasons) if reasons else "active IPv4"

    candidates.sort(key=lambda x: (-x.score, x.iface, x.ip))
    return candidates


def list_system_dns_servers() -> list[str]:
    kind = os_kind()
    found: list[str] = []
    if kind == "macos" and shutil.which("scutil"):
        out = _run_cmd(["scutil", "--dns"])
        for m in re.finditer(r"nameserver\[[01]\]\s*:\s*(\d+\.\d+\.\d+\.\d+)", out):
            found.append(m.group(1))
    elif kind in {"linux", "bsd"} and shutil.which("resolvectl"):
        out = _run_cmd(["resolvectl", "dns"])
        for m in re.finditer(r"\b(\d+\.\d+\.\d+\.\d+)\b", out):
            found.append(m.group(1))
    elif kind == "windows" and shutil.which("powershell"):
        out = _run_cmd(
            ["powershell", "-NoProfile", "-Command", "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses"]
        )
        for line in out.splitlines():
            found.append(line.strip())

    resolv = Path("/etc/resolv.conf")
    if resolv.is_file():
        try:
            for line in resolv.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    found.append(parts[1])
        except OSError:
            pass

    deduped: list[str] = []
    for ip in found:
        if is_valid_ipv4(ip) and ip not in deduped:
            deduped.append(ip)
    return deduped


def infer_upstream_dns(host_ip: str, route: DefaultRoute, last_upstream: str = "") -> tuple[str, str]:
    if route.gateway and route.gateway != host_ip:
        suffix = f" on {route.iface}" if route.iface else ""
        return route.gateway, f"default gateway{suffix}"
    for ip in list_system_dns_servers():
        if ip != host_ip and not ip.startswith(("127.", "0.", "169.254.")):
            return ip, "system DNS resolver"
    if last_upstream and is_valid_ipv4(last_upstream) and last_upstream != host_ip:
        return last_upstream, "last session"
    return "1.1.1.1", "Cloudflare public DNS fallback"


def check_host_port(proto: str, bind_ip: str, port: int) -> tuple[str, str]:
    """Return ('free'|'needs_priv'|'in_use', detail) for UDP/TCP port on bind_ip."""
    kind = os_kind()
    # 1. Inspect OS listening tables first (detects conflicts even on ports < 1024 as non-root)
    if kind == "linux" and shutil.which("ss"):
        flag = "-Huln" if proto == "udp" else "-Htln"
        for line in _run_cmd(["ss", flag]).splitlines():
            cols = line.split()
            if len(cols) >= 4 and cols[3] in {f"0.0.0.0:{port}", f"*:{port}", f"{bind_ip}:{port}", f"[::]:{port}"}:
                return "in_use", cols[3]
    elif shutil.which("lsof"):
        cmd = ["lsof", "-nP", f"-i4{'UDP' if proto == 'udp' else 'TCP'}:{port}"]
        if proto == "tcp":
            cmd.append("-sTCP:LISTEN")
        for line in _run_cmd(cmd).splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 9 and re.search(rf"(\*|0\.0\.0\.0|{re.escape(bind_ip)}):{port}$", cols[8]):
                return "in_use", f"{cols[0]} (pid {cols[1]})"
    elif kind == "windows" and shutil.which("netstat"):
        out = _run_cmd(["netstat", "-ano", "-p", proto.upper()])
        for line in out.splitlines():
            cols = line.split()
            if len(cols) >= 4 and cols[1] in {f"0.0.0.0:{port}", f"{bind_ip}:{port}"}:
                return "in_use", f"pid {cols[-1]}"

    # 2. Direct socket bind check distinguishing EADDRINUSE vs EACCES
    sock_type = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    s = socket.socket(socket.AF_INET, sock_type)
    try:
        if proto == "tcp":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind_ip, port))
        return "free", "port free"
    except PermissionError:
        return "needs_priv", "available with elevation"
    except OSError as exc:
        if exc.errno in {48, 98, 10048}:  # EADDRINUSE (macOS, Linux, Windows)
            return "in_use", "socket bound"
        if exc.errno in {13, 10013}:
            return "needs_priv", "available with elevation"
        return "free", "unchecked"
    finally:
        s.close()


def find_free_port(proto: str, bind_ip: str, candidates: list[int]) -> int:
    for port in candidates:
        status, _ = check_host_port(proto, bind_ip, port)
        if status == "free":
            return port
    return candidates[0]


def tcp_probe(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def read_arp_neighbors() -> list[tuple[str, str]]:
    kind = os_kind()
    entries: list[tuple[str, str]] = []
    if kind in {"macos", "bsd"} and shutil.which("arp"):
        for line in _run_cmd(["arp", "-an"]).splitlines():
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)", line)
            if m:
                entries.append((m.group(1), normalize_mac(m.group(2))))
    elif kind == "linux":
        if shutil.which("ip"):
            for line in _run_cmd(["ip", "-4", "neigh", "show"]).splitlines():
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+.*\blladdr\s+([0-9a-fA-F:]+)", line)
                if m and "FAILED" not in line:
                    entries.append((m.group(1), normalize_mac(m.group(2))))
        elif Path("/proc/net/arp").is_file():
            try:
                for line in Path("/proc/net/arp").read_text(encoding="utf-8").splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00":
                        entries.append((cols[0], normalize_mac(cols[3])))
            except OSError:
                pass
    elif kind == "windows" and shutil.which("arp"):
        for line in _run_cmd(["arp", "-a"]).splitlines():
            m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+)\s+", line)
            if m:
                entries.append((m.group(1), normalize_mac(m.group(2))))
    return [(ip, mac) for ip, mac in entries if is_valid_ipv4(ip) and mac != "ff:ff:ff:ff:ff:ff"]


def discover_udp987(host_ip: str, netmask: str, timeout: float = 0.9) -> dict[str, tuple[str, str]]:
    """Broadcast Sony's standard PlayStation UDP 987 discovery packet; returns {ip: (type, name)}."""
    found: dict[str, tuple[str, str]] = {}
    targets = ["255.255.255.255"]
    try:
        bcast = str(ipaddress.IPv4Interface(f"{host_ip}/{netmask}").network.broadcast_address)
        targets.insert(0, bcast)
    except ValueError:
        pass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind((host_ip, 0))
        except OSError:
            sock.bind(("", 0))
        pkt = b"SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00030010\n"
        for target in targets:
            try:
                sock.sendto(pkt, (target, 987))
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                msg, (addr, _) = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                break
            text = msg.decode("utf-8", "replace")
            m_type = re.search(r"^host-type:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
            m_name = re.search(r"^host-name:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
            found[addr] = (
                m_type.group(1).strip() if m_type else "PlayStation",
                m_name.group(1).strip() if m_name else "",
            )
    except OSError:
        return found
    finally:
        sock.close()
    return found


def _verify_shadowmount_api(ip: str, port: int) -> bool:
    req = urllib.request.Request(
        f"http://{ip}:{port}/api/v1/version",
        data=b"{}",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=0.8) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return False


def discover_ps5_candidates(
    host_ip: str,
    netmask: str,
    upstream_ip: str,
    sony_ouis: set[str],
    shadowmount_port: int = 10101,
    last_ps5_ip: str = "",
    arp_override: list[tuple[str, str]] | None = None,
    enable_probes: bool = True,
) -> list[PS5Candidate]:
    """Discover and rank PS5 candidates on the host LAN subnet."""
    try:
        network = ipaddress.IPv4Interface(f"{host_ip}/{netmask}").network
    except ValueError:
        network = ipaddress.IPv4Interface(f"{host_ip}/24").network

    def on_subnet(ip: str) -> bool:
        if not is_valid_ipv4(ip) or ip in {host_ip, upstream_ip}:
            return False
        addr = ipaddress.IPv4Address(ip)
        return addr in network and addr != network.network_address and addr != network.broadcast_address

    records: dict[str, dict] = {}

    def ensure(ip: str) -> dict | None:
        if not on_subnet(ip):
            return None
        return records.setdefault(
            ip,
            {
                "ip": ip,
                "mac": "",
                "sony": False,
                "udp_type": "",
                "udp_name": "",
                "ports": set(),
                "sm_ok": False,
                "is_last": False,
                "in_arp": False,
            },
        )

    for ip, mac in (arp_override if arp_override is not None else read_arp_neighbors()):
        rec = ensure(ip)
        if not rec:
            continue
        rec["in_arp"] = True
        if mac:
            rec["mac"] = mac
            if mac[:8] in sony_ouis:
                rec["sony"] = True

    if last_ps5_ip:
        rec = ensure(last_ps5_ip)
        if rec:
            rec["is_last"] = True

    if enable_probes:
        for ip, (u_type, u_name) in discover_udp987(host_ip, netmask).items():
            rec = ensure(ip)
            if rec:
                rec["udp_type"] = u_type
                rec["udp_name"] = u_name

        to_probe = sorted(
            records.values(),
            key=lambda r: (100 if r["udp_type"] else 0) + (50 if r["sony"] else 0) + (30 if r["is_last"] else 0),
            reverse=True,
        )[:32]

        probe_ports = [9021, 9020, shadowmount_port, 9120, 9295]

        def probe_host(rec: dict) -> None:
            for p in probe_ports:
                if tcp_probe(rec["ip"], p, timeout=0.55):
                    rec["ports"].add(p)
            if shadowmount_port in rec["ports"]:
                rec["sm_ok"] = _verify_shadowmount_api(rec["ip"], shadowmount_port)

        if to_probe:
            with ThreadPoolExecutor(max_workers=min(16, len(to_probe))) as pool:
                list(pool.map(probe_host, to_probe))

    ranked: list[PS5Candidate] = []
    for r in records.values():
        score = 0
        reasons: list[str] = []
        rec_port = 9021
        port_reason = "ElNino elfldr protocol default"

        if r["udp_type"]:
            score += 240 if "ps5" in r["udp_type"].lower() else 140
            name_suffix = f' "{r["udp_name"]}"' if r["udp_name"] else ""
            reasons.append(f"{r['udp_type']} discovery{name_suffix}")
        if 9021 in r["ports"]:
            score += 200
            reasons.append("elfldr :9021 open")
            rec_port = 9021
            port_reason = "active elfldr detected on 9021"
        elif 9020 in r["ports"]:
            score += 150
            reasons.append("ELF loader :9020 open")
            rec_port = 9020
            port_reason = "active ELF loader detected on 9020"
        if r["sm_ok"]:
            score += 200
            reasons.append(f"ShadowMountPlus :{shadowmount_port} API verified")
        if 9120 in r["ports"]:
            score += 170
            reasons.append("PS5Upload :9120 open")
        if 9295 in r["ports"]:
            score += 120
            reasons.append("PS5 Remote Play :9295 open")
        if r["sony"]:
            score += 75
            reasons.append(f"Sony MAC {r['mac']}")
        if r["is_last"]:
            score += 35
            reasons.append("last session")
        if r["in_arp"] and not reasons:
            score += 10
            reasons.append(f"LAN neighbor ({r['mac']})" if r["mac"] else "LAN neighbor")

        if score > 0:
            ranked.append(
                PS5Candidate(
                    ip=r["ip"],
                    score=score,
                    elf_port=rec_port,
                    elf_port_reason=port_reason,
                    reason=", ".join(reasons),
                    mac=r["mac"],
                    open_ports=set(r["ports"]),
                )
            )

    ranked.sort(key=lambda c: (-c.score, c.ip))
    return ranked[:8]
