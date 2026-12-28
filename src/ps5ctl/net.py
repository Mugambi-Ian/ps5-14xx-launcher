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
    r"^(docker|veth|br-|virbr|vmnet|vboxnet|utun|tun|tap|wg|tailscale|zt|ham|awdl|llw|bridge(?!1\d\d$)|lo|anpi|ap\d|vEthernet|WSL|Loopback|Npcap|Bluetooth)",
    re.IGNORECASE,
)
_VIRTUAL_DESC_RE = re.compile(
    r"(hyper-v|vmware|virtualbox|vbox|tap-windows|wintun|wireguard|tailscale|zerotier|loopback|npcap|vpn|virtual|bluetooth|teredo|isatap|6to4|wan miniport)",
    re.IGNORECASE,
)
_SHARING_IFACE_RE = re.compile(r"^bridge1\d\d$", re.IGNORECASE)
_PHYSICAL_IFACE_RE = re.compile(
    r"^(en\d+|eth\d+|eno\d+|enp\d+|ens\d+|wlan\d+|wlp\d+|wi-?fi|ethernet)",
    re.IGNORECASE,
)
_WIRED_MEDIA_RE = re.compile(
    r"\b(10Gbase|5000base|2500Base|1000base|100base|10base|baseT|baseTX|Mb/s|Gb/s|Mbps|Gbps)\b",
    re.IGNORECASE,
)
_SLOW_WIRED_MEDIA_RE = re.compile(
    r"(?<![0-9])(100|10)\s*(base[a-z0-9-]*|mb/s|mbps)\b",
    re.IGNORECASE,
)
_WIRED_NAME_RE = re.compile(
    r"(ethernet|lan|usb|thunderbolt|gigabit|gbe|2\.5g|10/100|realtek|asix|ax88|rtl815|belkin|anker|ugreen|dock|killer|marvell|broadcom|aqtion|tp-link)",
    re.IGNORECASE,
)
_WIFI_NAME_RE = re.compile(r"(wi-?fi|airport|wireless|wlan|802\.11)", re.IGNORECASE)

DEFAULT_DIRECT_HOST_IP = "10.10.10.1"
DEFAULT_DIRECT_NETMASK = "255.255.255.0"
DEFAULT_DIRECT_PS5_IP = "10.10.10.2"


@dataclass
class HostInterface:
    ip: str
    iface: str
    netmask: str
    cidr: str
    score: int = 0
    reason: str = ""
    kind: str = "unknown"  # "wired", "wifi", "sharing", "virtual", "unknown"
    link_active: bool = True
    media: str = ""
    hardware_name: str = ""
    is_link_local: bool = False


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
    iface: str = ""
    iface_kind: str = ""
    media: str = ""
    host_ip: str = ""


def os_kind() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "linux":
        return "linux"
    if sys_name == "windows" or sys_name.startswith(("mingw", "msys", "cygwin")):
        return "windows"
    if "bsd" in sys_name:
        return "bsd"
    return sys_name or "unix"


def is_slow_ethernet_media(media: str) -> bool:
    """Return True if an Ethernet link negotiated at 100 Mbps or 10 Mbps (~11 MB/s ceiling)."""
    return bool(media and _SLOW_WIRED_MEDIA_RE.search(media))


def _find_powershell() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or ""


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
        ps_bin = _find_powershell()
        if ps_bin:
            ps = (
                '$r = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue '
                '| Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; '
                'if ($r) { $a = Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 '
                '-ErrorAction SilentlyContinue | Select-Object -First 1; '
                'Write-Output ("{0}`t{1}`t{2}" -f $r.NextHop, $r.InterfaceAlias, $(if ($a) { $a.IPAddress } else { "" })) }'
            )
            out = _run_cmd([ps_bin, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=12.0).strip()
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


def _macos_hardware_ports() -> dict[str, str]:
    """Return {device: hardware_port_name} on macOS via networksetup (empty if restricted)."""
    if os_kind() != "macos" or not shutil.which("networksetup"):
        return {}
    out = _run_cmd(["networksetup", "-listallhardwareports"], timeout=4.0)
    mapping: dict[str, str] = {}
    cur_port = ""
    for line in out.splitlines():
        m_port = re.match(r"^\s*Hardware Port:\s*(.+?)\s*$", line)
        if m_port:
            cur_port = m_port.group(1)
            continue
        m_dev = re.match(r"^\s*Device:\s*(\S+)\s*$", line)
        if m_dev and cur_port:
            mapping[m_dev.group(1)] = cur_port
            cur_port = ""
    return mapping


def _macos_network_service_for_device(device: str) -> str:
    """Return the macOS Network Service name bound to `device` (e.g. 'USB 10/100/1000 LAN'), or ''."""
    if os_kind() != "macos" or not shutil.which("networksetup"):
        return ""
    out = _run_cmd(["networksetup", "-listnetworkserviceorder"], timeout=4.0)
    cur_service = ""
    for line in out.splitlines():
        m_svc = re.match(r"^\(\d+\)\s+(.+?)\s*$", line)
        if m_svc:
            cur_service = m_svc.group(1).lstrip("*").strip()
            continue
        m_dev = re.search(r"Device:\s*([A-Za-z0-9_.:-]+)\)", line)
        if m_dev and m_dev.group(1) == device and cur_service:
            return cur_service
    return ""


def _classify_interface(
    iface: str,
    *,
    hardware_name: str = "",
    media: str = "",
    ip: str = "",
    is_thunderbolt_member: bool = False,
) -> str:
    if _SHARING_IFACE_RE.match(iface):
        return "sharing"
    if _VIRTUAL_IFACE_RE.match(iface) or is_thunderbolt_member:
        return "virtual"
    if ip:
        try:
            addr = ipaddress.IPv4Address(ip)
            if ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255"):
                return "virtual"
        except ValueError:
            pass
    if hardware_name:
        if _WIFI_NAME_RE.search(hardware_name):
            return "wifi"
        if _WIRED_NAME_RE.search(hardware_name):
            return "wired"
    if media and _WIRED_MEDIA_RE.search(media):
        return "wired"
    if re.match(r"^(wlan\d+|wlp\d+|wi-?fi)", iface, re.IGNORECASE):
        return "wifi"
    if re.match(r"^(eth\d+|eno\d+|enp\d+|ens\d+|ethernet)", iface, re.IGNORECASE):
        return "wired"
    if os_kind() == "macos" and iface == "en0" and not _WIRED_MEDIA_RE.search(media):
        return "wifi"
    return "unknown"


def _classify_windows_adapter(
    name: str,
    desc: str,
    media_type: str,
    phys_media: str,
    hardware_iface: str,
    speed: str,
    ip: str = "",
) -> str:
    combined = f"{name} {desc}".strip()
    media_combined = f"{media_type} {phys_media}".lower()
    if hardware_iface.lower() == "false":
        return "virtual"
    if _VIRTUAL_IFACE_RE.match(name) or _VIRTUAL_DESC_RE.search(combined):
        return "virtual"
    if ip:
        try:
            addr = ipaddress.IPv4Address(ip)
            if ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255"):
                return "virtual"
        except ValueError:
            pass
    if "802.11" in media_combined or _WIFI_NAME_RE.search(combined):
        return "wifi"
    if "802.3" in media_combined or hardware_iface.lower() == "true":
        return "wired"
    return _classify_interface(name, hardware_name=combined, media=speed, ip=ip)


def _parse_windows_adapter_rows(raw: str) -> list[dict[str, object]]:
    """Parse tab-delimited Get-NetAdapter + Get-NetIPAddress rows emitted by PowerShell."""
    rows: list[dict[str, object]] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 8:
            continue
        name, desc, status, speed, media_type, phys_media, hw_iface, addr_list = parts[:8]
        addrs: list[tuple[str, str]] = []
        for tok in addr_list.split(","):
            tok = tok.strip()
            if "/" not in tok:
                continue
            ip_part, prefix_part = tok.split("/", 1)
            if is_valid_ipv4(ip_part) and prefix_part.isdigit():
                prefix_i = int(prefix_part)
                if 0 <= prefix_i <= 32:
                    mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix_i}").netmask)
                    addrs.append((ip_part, mask))
        rows.append(
            {
                "name": name.strip(),
                "desc": desc.strip(),
                "status": status.strip().lower(),
                "speed": speed.strip(),
                "media_type": media_type.strip(),
                "phys_media": phys_media.strip(),
                "hw_iface": hw_iface.strip(),
                "addrs": addrs,
            }
        )
    return rows


def _windows_netsh_fallback() -> list[dict[str, object]]:
    """Fast native fallback via `netsh` if PowerShell CIM modules are slow or restricted."""
    if not shutil.which("netsh"):
        return []
    out_if = _run_cmd(["netsh", "interface", "ipv4", "show", "interfaces"], timeout=5.0)
    connected: dict[str, bool] = {}
    for line in out_if.splitlines():
        m = re.match(r"^\s*\d+\s+\d+\s+\d+\s+(connected|disconnected)\s+(.+?)\s*$", line, re.IGNORECASE)
        if m:
            connected[m.group(2).strip()] = m.group(1).lower() == "connected"

    out_addr = _run_cmd(["netsh", "interface", "ipv4", "show", "addresses"], timeout=5.0)
    addr_map: dict[str, list[tuple[str, str]]] = {}
    cur_name = ""
    cur_ip = ""
    for line in out_addr.splitlines():
        m_hdr = re.match(r'^\s*Configuration for interface "([^"]+)"', line, re.IGNORECASE)
        if m_hdr:
            cur_name = m_hdr.group(1).strip()
            cur_ip = ""
            continue
        if not cur_name:
            continue
        m_ip = re.search(r"IP Address:\s*(\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
        if m_ip:
            cur_ip = m_ip.group(1)
            continue
        m_mask = re.search(r"mask\s+(\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
        if m_mask and cur_ip:
            addr_map.setdefault(cur_name, []).append((cur_ip, m_mask.group(1)))
            cur_ip = ""

    rows: list[dict[str, object]] = []
    for name in sorted(set(connected.keys()) | set(addr_map.keys())):
        if "loopback" in name.lower():
            continue
        is_up = connected.get(name, bool(addr_map.get(name)))
        rows.append(
            {
                "name": name,
                "desc": name,
                "status": "up" if is_up else "disconnected",
                "speed": "",
                "media_type": "",
                "phys_media": "",
                "hw_iface": "",
                "addrs": addr_map.get(name, []),
            }
        )
    return rows


def _extract_media_summary(raw_media: str) -> str:
    m_paren = re.search(r"\(([^)]+)\)", raw_media)
    if m_paren:
        token = m_paren.group(1).split()[0].strip()
        if token and token.lower() != "none":
            return token
    cleaned = raw_media.strip()
    if cleaned.lower() in {"none", "<unknown type>", "autoselect"}:
        return ""
    return cleaned.split()[0]


def list_host_interfaces(
    *,
    include_link_local: bool = False,
    include_unconfigured: bool = False,
) -> list[HostInterface]:
    """Enumerate active non-loopback IPv4 interfaces cross-platform (optionally link-local/unconfigured wired)."""
    kind = os_kind()
    found: list[HostInterface] = []
    seen: set[tuple[str, str]] = set()

    def add(
        ip: str,
        iface: str,
        mask: str,
        *,
        iface_kind: str = "unknown",
        link_active: bool = True,
        media: str = "",
        hardware_name: str = "",
    ) -> None:
        if ip:
            if not is_valid_ipv4(ip) or ip.startswith("127."):
                return
            is_ll = ip.startswith("169.254.")
            if is_ll and not include_link_local:
                return
            key = (iface, ip)
            if key in seen:
                return
            seen.add(key)
            try:
                net = ipaddress.IPv4Interface(f"{ip}/{mask}")
                cidr = str(net)
                netmask = str(net.netmask)
            except ValueError:
                cidr = f"{ip}/24"
                netmask = "255.255.255.0"
        else:
            if not include_unconfigured:
                return
            is_ll = False
            key = (iface, "")
            if key in seen:
                return
            seen.add(key)
            cidr = ""
            netmask = "255.255.255.0"

        found.append(
            HostInterface(
                ip=ip,
                iface=iface,
                netmask=netmask,
                cidr=cidr,
                kind=iface_kind,
                link_active=link_active,
                media=media,
                hardware_name=hardware_name,
                is_link_local=is_ll,
            )
        )

    if kind == "linux" and shutil.which("ip"):
        iface_ips: dict[str, list[tuple[str, str]]] = {}
        out = _run_cmd(["ip", "-4", "-o", "addr", "show", "up"])
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if m:
                iface, ip, prefix = m.group(1), m.group(2), m.group(3)
                mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
                iface_ips.setdefault(iface, []).append((ip, mask))

        sys_net = Path("/sys/class/net")
        all_ifaces = set(iface_ips.keys())
        if include_unconfigured and sys_net.is_dir():
            all_ifaces.update(p.name for p in sys_net.iterdir())

        for iface in sorted(all_ifaces):
            if iface == "lo":
                continue
            sys_dir = sys_net / iface
            oper = ""
            speed = ""
            is_wifi = (sys_dir / "wireless").exists() if sys_dir.is_dir() else False
            if (sys_dir / "operstate").is_file():
                try:
                    oper = (sys_dir / "operstate").read_text(encoding="utf-8").strip().lower()
                except OSError:
                    pass
            if (sys_dir / "speed").is_file():
                try:
                    sp_val = int((sys_dir / "speed").read_text(encoding="utf-8").strip())
                    if sp_val > 0:
                        speed = f"{sp_val}Mb/s"
                except (OSError, ValueError):
                    pass
            link_active = oper in {"up", "unknown", ""}
            hw_name = "Wi-Fi" if is_wifi else ("Ethernet" if (sys_dir / "device").exists() else "")
            ips = iface_ips.get(iface, [])
            if ips:
                for ip, mask in ips:
                    ik = _classify_interface(iface, hardware_name=hw_name, media=speed, ip=ip)
                    add(ip, iface, mask, iface_kind=ik, link_active=link_active, media=speed, hardware_name=hw_name)
            elif include_unconfigured:
                ik = _classify_interface(iface, hardware_name=hw_name, media=speed)
                if ik == "wired" and oper == "up":
                    add("", iface, "255.255.255.0", iface_kind=ik, link_active=True, media=speed, hardware_name=hw_name)

    elif kind in {"macos", "bsd"} and shutil.which("ifconfig"):
        hw_ports = _macos_hardware_ports()
        out = _run_cmd(["ifconfig"])
        blocks: list[dict[str, object]] = []
        cur: dict[str, object] | None = None
        bridge0_members: set[str] = set()

        for line in out.splitlines():
            m_hdr = re.match(r"^([A-Za-z0-9_.:-]+):\s+flags=\d+<([^>]*)>", line)
            if m_hdr:
                cur = {
                    "iface": m_hdr.group(1),
                    "flags": set(m_hdr.group(2).split(",")),
                    "inets": [],
                    "media": "",
                    "status": "",
                }
                blocks.append(cur)
                continue
            if cur is None:
                continue
            if cur["iface"] == "bridge0":
                m_mem = re.match(r"^\s+member:\s+(\S+)", line)
                if m_mem:
                    bridge0_members.add(m_mem.group(1))
            m_inet = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)(?:\s+netmask\s+(\S+))?", line)
            if m_inet:
                mask = _hex_mask_to_dotted(m_inet.group(2) or "255.255.255.0")
                cur["inets"].append((m_inet.group(1), mask))  # type: ignore[union-attr]
            m_media = re.match(r"^\s+media:\s+(.+)$", line)
            if m_media:
                cur["media"] = _extract_media_summary(m_media.group(1))
            m_status = re.match(r"^\s+status:\s+(\S+)", line)
            if m_status:
                cur["status"] = m_status.group(1).lower()

        for blk in blocks:
            iface = str(blk["iface"])
            flags: set[str] = blk["flags"]  # type: ignore[assignment]
            if "UP" not in flags or "LOOPBACK" in flags:
                continue
            media = str(blk["media"])
            status = str(blk["status"])
            link_active = status != "inactive"
            hw_name = hw_ports.get(iface, "Internet Sharing" if _SHARING_IFACE_RE.match(iface) else "")
            tb_member = iface in bridge0_members and not _WIRED_NAME_RE.search(hw_name)
            inets: list[tuple[str, str]] = blk["inets"]  # type: ignore[assignment]
            if inets:
                for ip, mask in inets:
                    ik = _classify_interface(
                        iface,
                        hardware_name=hw_name,
                        media=media,
                        ip=ip,
                        is_thunderbolt_member=tb_member,
                    )
                    add(
                        ip,
                        iface,
                        mask,
                        iface_kind=ik,
                        link_active=link_active,
                        media=media,
                        hardware_name=hw_name,
                    )
            elif include_unconfigured:
                ik = _classify_interface(
                    iface,
                    hardware_name=hw_name,
                    media=media,
                    is_thunderbolt_member=tb_member,
                )
                if ik == "wired" and status == "active":
                    add(
                        "",
                        iface,
                        "255.255.255.0",
                        iface_kind=ik,
                        link_active=True,
                        media=media,
                        hardware_name=hw_name,
                    )

    elif kind == "windows":
        rows: list[dict[str, object]] = []
        ps_bin = _find_powershell()
        if ps_bin:
            ps = (
                '$ips = @{}; '
                'Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | '
                'Where-Object { $_.IPAddress -notlike "127.*" } | '
                'ForEach-Object { '
                '$idx = [int]$_.InterfaceIndex; '
                'if (-not $ips.ContainsKey($idx)) { $ips[$idx] = @() }; '
                '$ips[$idx] += ("{0}/{1}" -f $_.IPAddress, $_.PrefixLength) }; '
                'Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { '
                '$idx = [int]$_.ifIndex; '
                '$addrList = if ($ips.ContainsKey($idx)) { $ips[$idx] -join "," } else { "" }; '
                'Write-Output ("{0}`t{1}`t{2}`t{3}`t{4}`t{5}`t{6}`t{7}" -f '
                '$_.Name, $_.InterfaceDescription, $_.Status, $_.LinkSpeed, '
                '$_.MediaType, $_.PhysicalMediaType, $_.HardwareInterface, $addrList) }'
            )
            raw = _run_cmd([ps_bin, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=15.0)
            rows = _parse_windows_adapter_rows(raw)
        if not rows:
            rows = _windows_netsh_fallback()

        for row in rows:
            iface = str(row["name"])
            desc = str(row["desc"])
            status = str(row["status"])
            speed = str(row["speed"])
            media_type = str(row["media_type"])
            phys_media = str(row["phys_media"])
            hw_iface = str(row["hw_iface"])
            addrs: list[tuple[str, str]] = row["addrs"]  # type: ignore[assignment]
            link_active = status == "up"

            if addrs:
                for ip, mask in addrs:
                    ik = _classify_windows_adapter(iface, desc, media_type, phys_media, hw_iface, speed, ip=ip)
                    add(
                        ip,
                        iface,
                        mask,
                        iface_kind=ik,
                        link_active=link_active,
                        media=speed,
                        hardware_name=desc,
                    )
            elif include_unconfigured and link_active:
                ik = _classify_windows_adapter(iface, desc, media_type, phys_media, hw_iface, speed)
                if ik == "wired":
                    add(
                        "",
                        iface,
                        "255.255.255.0",
                        iface_kind=ik,
                        link_active=True,
                        media=speed,
                        hardware_name=desc,
                    )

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


def infer_direct_peer_ip(host_ip: str, netmask: str = DEFAULT_DIRECT_NETMASK) -> str:
    """Suggest the conventional direct-link PS5 peer IP (e.g. 10.10.10.1 -> 10.10.10.2)."""
    try:
        iface = ipaddress.IPv4Interface(f"{host_ip}/{netmask}")
        net = iface.network
        host_int = int(iface.ip)
        for candidate_int in (host_int + 1, host_int - 1):
            cand = ipaddress.IPv4Address(candidate_int)
            if cand in net and cand != net.network_address and cand != net.broadcast_address and cand != iface.ip:
                return str(cand)
    except ValueError:
        pass
    return DEFAULT_DIRECT_PS5_IP


def format_interface_tag(iface: HostInterface) -> str:
    """Short human-readable link descriptor such as 'wired · 1000baseT' or 'Wi-Fi'."""
    parts: list[str] = []
    if iface.kind == "wired":
        parts.append(iface.hardware_name or "wired Ethernet")
    elif iface.kind == "sharing":
        parts.append("Internet Sharing")
    elif iface.kind == "wifi":
        parts.append("Wi-Fi")
    elif iface.hardware_name:
        parts.append(iface.hardware_name)
    if iface.media and iface.media.lower() not in {"autoselect", "none"}:
        parts.append(iface.media)
    return " · ".join(parts) if parts else iface.iface


def rank_host_ips(
    route: DefaultRoute,
    last_host_ip: str = "",
    *,
    prefer_direct: bool = False,
    preferred_iface: str = "",
    include_link_local: bool = False,
    include_unconfigured: bool = False,
) -> list[HostInterface]:
    """Score and rank active host LAN IPv4 addresses (optionally prioritizing direct wired Ethernet)."""
    if include_link_local or include_unconfigured:
        candidates = list_host_interfaces(
            include_link_local=include_link_local,
            include_unconfigured=include_unconfigured,
        )
    else:
        candidates = list_host_interfaces()

    for c in candidates:
        score = 0
        reasons: list[str] = []
        addr = ipaddress.IPv4Address(c.ip) if c.ip else None
        is_cgnat = bool(
            addr and ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address("100.127.255.255")
        )
        is_virtual = c.kind == "virtual" or (c.kind == "unknown" and _VIRTUAL_IFACE_RE.match(c.iface)) or is_cgnat

        if preferred_iface and c.iface.lower() == preferred_iface.lower():
            score += 400
            reasons.append(f"selected interface ({c.iface})")

        if prefer_direct:
            if c.kind == "wired":
                score += 260
                reasons.append(f"direct {format_interface_tag(c)}")
                if c.link_active:
                    score += 40
                if route.iface and c.iface != route.iface:
                    score += 60
                    reasons.append("dedicated LAN link")
            elif c.kind == "sharing":
                score += 210
                reasons.append("macOS Internet Sharing")
            elif c.kind == "wifi":
                score -= 40
                reasons.append("Wi-Fi (not direct Ethernet)")

            if addr and addr.is_private and not is_cgnat and not c.is_link_local:
                score += 45
                reasons.append("static LAN IP")
            elif c.is_link_local:
                score += 15
                reasons.append("link-local (needs static IP)")
            elif not c.ip:
                score += 10
                reasons.append("unconfigured Ethernet link")
        else:
            if route.src_ip and c.ip == route.src_ip:
                score += 120
                reasons.append("default-route source IP")
            if route.iface and c.iface == route.iface:
                score += 100
                reasons.append(f"default-route interface ({c.iface})")
            if route.gateway and c.ip and same_subnet(c.ip, route.gateway, c.netmask):
                score += 50
                reasons.append(f"matches gateway {route.gateway}")
            if c.kind == "wired":
                score += 25
                reasons.append(format_interface_tag(c))
            elif c.kind == "sharing":
                score += 15
                reasons.append("Internet Sharing")
            if addr and addr.is_private and not is_cgnat and not c.is_link_local:
                score += 20
                reasons.append("private LAN")
            if _PHYSICAL_IFACE_RE.match(c.iface) and not is_virtual:
                score += 10

        if is_virtual:
            score -= 120
            reasons.append("virtual/VPN interface")
        if last_host_ip and c.ip and c.ip == last_host_ip:
            score += 5
            reasons.append("last session")

        c.score = score
        c.reason = ", ".join(reasons[:2]) if reasons else "active IPv4"

    candidates.sort(key=lambda x: (-x.score, x.iface, x.ip))
    return candidates


def list_direct_interfaces(route: DefaultRoute, last_host_ip: str = "", preferred_iface: str = "") -> list[HostInterface]:
    """Return active wired Ethernet / Internet Sharing interfaces suitable for direct PS5 LAN."""
    ranked = rank_host_ips(
        route,
        last_host_ip=last_host_ip,
        prefer_direct=True,
        preferred_iface=preferred_iface,
        include_link_local=True,
        include_unconfigured=True,
    )
    direct = [
        c
        for c in ranked
        if (preferred_iface and c.iface.lower() == preferred_iface.lower())
        or (c.kind in {"wired", "sharing"} and c.link_active)
    ]
    return direct


def configure_direct_interface(
    iface: str,
    host_ip: str = DEFAULT_DIRECT_HOST_IP,
    netmask: str = DEFAULT_DIRECT_NETMASK,
) -> tuple[str, str]:
    """Configure a point-to-point static IPv4 on `iface` without changing the default route.

    Returns (method_description, macos_service_name).
    """
    if not iface:
        raise ValueError("Cannot configure direct LAN without an interface name (pass --iface).")
    if not is_valid_ipv4(host_ip) or not is_valid_ipv4(netmask):
        raise ValueError(f"Invalid direct LAN IP/netmask: {host_ip}/{netmask}")

    kind = os_kind()
    prefix = ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
    need_sudo = hasattr(os, "geteuid") and os.geteuid() != 0
    elev = ["sudo"] if (need_sudo and shutil.which("sudo")) else (["doas"] if (need_sudo and shutil.which("doas")) else [])

    if kind == "macos":
        service = _macos_network_service_for_device(iface)
        if service and shutil.which("networksetup"):
            # Omitting the router argument keeps Wi-Fi as the Mac's default internet route.
            cmd = [*elev, "networksetup", "-setmanual", service, host_ip, netmask]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode == 0:
                for _ in range(15):
                    for cur in list_host_interfaces(include_link_local=True):
                        if cur.iface == iface and cur.ip == host_ip:
                            return f"networksetup ({service})", service
                    time.sleep(0.2)
                return f"networksetup ({service})", service
        if shutil.which("ifconfig"):
            cmd = [*elev, "ifconfig", iface, "inet", host_ip, "netmask", netmask, "up"]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                raise RuntimeError(f"Failed to configure {iface} with {host_ip}/{prefix}: {err}")
            return f"ifconfig {iface}", service
        raise RuntimeError("Neither networksetup nor ifconfig was found to configure the direct LAN adapter.")

    if kind == "linux":
        if shutil.which("ip"):
            res1 = subprocess.run(
                [*elev, "ip", "addr", "replace", f"{host_ip}/{prefix}", "dev", iface],
                capture_output=True,
                text=True,
                check=False,
            )
            res2 = subprocess.run(
                [*elev, "ip", "link", "set", iface, "up"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res1.returncode != 0 or res2.returncode != 0:
                err = ((res1.stderr or res1.stdout) + " " + (res2.stderr or res2.stdout)).strip()
                raise RuntimeError(f"Failed to configure {iface} with {host_ip}/{prefix}: {err}")
            return f"ip addr ({iface})", ""
        raise RuntimeError("`ip` command not found to configure the direct LAN adapter.")

    if kind == "windows":
        if shutil.which("netsh"):
            # Omitting gateway keeps Wi-Fi as the PC's default internet route.
            cmd = [
                "netsh",
                "interface",
                "ipv4",
                "set",
                "address",
                f"name={iface}",
                "source=static",
                f"address={host_ip}",
                f"mask={netmask}",
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode == 0:
                for _ in range(15):
                    for cur in list_host_interfaces(include_link_local=True):
                        if cur.iface.lower() == iface.lower() and cur.ip == host_ip:
                            return f"netsh ({iface})", iface
                    time.sleep(0.25)
                return f"netsh ({iface})", iface
            err = (res.stderr or res.stdout or "").strip()
            raise RuntimeError(
                f"Failed to configure {iface} with {host_ip}/{prefix} ({err or 'requires Administrator'}).\n"
                f'Re-run from an Administrator terminal, or run:\n'
                f'  netsh interface ipv4 set address name="{iface}" source=static address={host_ip} mask={netmask}'
            )
        raise RuntimeError(
            f"`netsh` was not found. Manually set {iface} to {host_ip} / {netmask} (no gateway) and re-run."
        )

    raise RuntimeError(
        f"Automatic direct LAN IP configuration is not supported on {kind}. "
        f"Manually set {iface} to {host_ip} / {netmask} (no gateway) and re-run."
    )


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
    elif kind == "windows":
        ps_bin = _find_powershell()
        if ps_bin:
            out = _run_cmd(
                [ps_bin, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses"],
                timeout=10.0,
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
    extra_ips: list[str] | None = None,
    iface: str = "",
    iface_kind: str = "",
    media: str = "",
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
                "is_hint": False,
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

    for hint_ip in extra_ips or []:
        rec = ensure(hint_ip)
        if rec:
            rec["is_hint"] = True

    if enable_probes:
        for ip, (u_type, u_name) in discover_udp987(host_ip, netmask).items():
            rec = ensure(ip)
            if rec:
                rec["udp_type"] = u_type
                rec["udp_name"] = u_name

        to_probe = sorted(
            records.values(),
            key=lambda r: (
                (100 if r["udp_type"] else 0)
                + (50 if r["sony"] else 0)
                + (35 if r["is_hint"] else 0)
                + (30 if r["is_last"] else 0)
            ),
            reverse=True,
        )[:32]

        probe_ports = [9021, 9020, shadowmount_port, 9120, 9295, 2121]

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
        port_reason = "elfldr default"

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
        if 2121 in r["ports"]:
            score += 90
            reasons.append("PS5 FTP :2121 open")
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
                    reason=", ".join(reasons[:3]),
                    mac=r["mac"],
                    open_ports=set(r["ports"]),
                    iface=iface,
                    iface_kind=iface_kind,
                    media=media,
                    host_ip=host_ip,
                )
            )

    ranked.sort(key=lambda c: (-c.score, c.ip))
    return ranked[:8]


def discover_ps5_across_interfaces(
    interfaces: list[HostInterface],
    upstream_ip: str,
    sony_ouis: set[str],
    shadowmount_port: int = 10101,
    last_ps5_ip: str = "",
    *,
    prefer_wired: bool = True,
    enable_probes: bool = True,
) -> list[PS5Candidate]:
    """Scan all active physical/direct interfaces and prefer wired direct Ethernet over Wi-Fi."""
    merged: dict[str, PS5Candidate] = {}
    arp_snapshot = read_arp_neighbors()

    for hi in interfaces:
        if not hi.ip or hi.kind == "virtual":
            continue
        extra: list[str] = []
        if hi.kind in {"wired", "sharing"} and not hi.is_link_local:
            peer = infer_direct_peer_ip(hi.ip, hi.netmask)
            if peer:
                extra.append(peer)

        cands = discover_ps5_candidates(
            hi.ip,
            hi.netmask,
            upstream_ip,
            sony_ouis,
            shadowmount_port=shadowmount_port,
            last_ps5_ip=last_ps5_ip,
            arp_override=arp_snapshot,
            enable_probes=enable_probes,
            extra_ips=extra,
            iface=hi.iface,
            iface_kind=hi.kind,
            media=hi.media,
        )
        for cand in cands:
            # Boost confirmed PS5 candidates reached over a direct wired Ethernet or sharing link.
            if prefer_wired and cand.score >= 75:
                if hi.kind == "wired":
                    cand.score += 160
                    link_desc = f"direct {hi.iface}" + (f" · {hi.media}" if hi.media else "")
                    cand.reason = f"{link_desc} · {cand.reason}"
                elif hi.kind == "sharing":
                    cand.score += 120
                    cand.reason = f"sharing {hi.iface} · {cand.reason}"
            prev = merged.get(cand.ip)
            if prev is None or cand.score > prev.score:
                merged[cand.ip] = cand

    out = sorted(merged.values(), key=lambda c: (-c.score, c.ip))
    return out[:8]
