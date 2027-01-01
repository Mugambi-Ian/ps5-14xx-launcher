"""Unified CLI entrypoint for ps5ctl."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .commands.autoloader import run_autoloader
from .commands.doctor import run_doctor
from .commands.dump import run_dump
from .commands.homebrew import run_homebrew
from .commands.host import run_host
from .commands.install import run_install
from .commands.payload import run_payload
from .ui import ui


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ps5ctl",
        description="Cross-platform PS5 14.xx exploit host, payload launcher, and homebrew stager.",
    )
    parser.add_argument("--version", action="version", version=f"ps5ctl {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # ps5ctl host
    p_host = sub.add_parser(
        "host",
        help="Start DNS/HTTPS exploit host and auto-load nanoDNS -> Kstuff -> nexHEN -> ShadowMountPlus -> ElNino Autoloader",
    )
    p_host.add_argument("--ip", default=os.environ.get("PS5_HOST_IP"), help="Host LAN IPv4 (default: inferred, or 10.10.10.1 with --direct)")
    p_host.add_argument("--iface", default=os.environ.get("PS5_HOST_IFACE"), help="Explicit host network interface (e.g. en7 for USB Ethernet)")
    p_host.add_argument("--direct", action="store_true", help="Direct wired Ethernet mode (Mac/PC <-> PS5 via LAN adapter, keeps Wi-Fi internet)")
    p_host.add_argument("--offline", action="store_true", help="Do not forward non-Sony DNS queries upstream (instant offline direct LAN)")
    p_host.add_argument("--upstream", default=os.environ.get("PS5_UPSTREAM_DNS"), help="Upstream DNS IPv4 or 'none' (default: inferred)")
    p_host.add_argument("--ps5-ip", default=os.environ.get("PS5_ADDR"), help="PS5 LAN IPv4 (default: inferred)")
    p_host.add_argument("--dns-port", type=int, default=None, help="Host DNS UDP port (default: 53)")
    p_host.add_argument("--https-port", type=int, default=None, help="Host HTTPS TCP port (default: 443)")
    p_host.add_argument("--elf-port", type=int, default=None, help="PS5 elfldr TCP port (default: inferred 9021/9020)")
    p_host.add_argument("--ftp-port", type=int, default=2121, help="PS5 FTP port for autoload.txt staging (default: 2121)")
    p_host.add_argument("--shadowmount-port", type=int, default=10101, help="ShadowMountPlus API port (default: 10101)")
    p_host.add_argument("--engine-url", default=os.environ.get("PS5UPLOAD_ENGINE_URL", "http://127.0.0.1:19113"))
    p_host.add_argument("--nanodns", default=None, help="Explicit nanoDNS ELF path")
    p_host.add_argument("--kstuff", default=None, help="Explicit Kstuff 14.xx ELF path")
    p_host.add_argument("--nexhen", default=None, help="Explicit nexHEN ELF path")
    p_host.add_argument("--shadowmount", default=None, help="Explicit ShadowMountPlus ELF path")
    p_host.add_argument("--autoloader", default=None, help="Explicit eymenhuda ElNino Autoloader ELF path")
    p_host.add_argument(
        "-p",
        "--payloads",
        action="append",
        default=None,
        metavar="PAYLOADS",
        help="Ordered payloads to load (comma-separated or repeatable): nanodns, kstuff, nexhen, shadowmount, autoloader, all, none, or local .elf path",
    )
    p_host.add_argument("--update-payloads", action="store_true", help="Re-download latest upstream payloads")
    p_host.add_argument("--strict-checksums", action="store_true", help="Abort on non-pinned local payload checksums")
    p_host.add_argument("--host-only", action="store_true", help="Start only the DNS/HTTPS exploit host")
    p_host.add_argument("--no-ps5upload", action="store_true", help="Skip optional PS5Upload companion launch")
    p_host.add_argument("--skip-nanodns", action="store_true", help="Skip nanoDNS stage")
    p_host.add_argument("--skip-kstuff", action="store_true", help="Skip Kstuff stage")
    p_host.add_argument("--skip-nexhen", action="store_true", help="Skip nexHEN stage")
    p_host.add_argument("--skip-shadowmount", action="store_true", help="Skip ShadowMountPlus + scan stage")
    p_host.add_argument("--skip-autoloader", action="store_true", help="Skip ElNino Autoloader & /data/ps5_autoloader/ stage")
    p_host.add_argument("--reinstall-autoloader", action="store_true", help="Re-send ElNino Autoloader ELF even if already installed")
    p_host.add_argument("--force-kstuff", action="store_true", help="Send Kstuff even if post-Kstuff services are already active (may KP)")
    p_host.add_argument("--kstuff-delay", type=int, default=7, help="Seconds for Kstuff patches to settle (default: 7)")
    p_host.add_argument("-i", "--interactive", action="store_true", help="Pause for Enter confirmation before each stage")
    p_host.add_argument("--dry-run", action="store_true", help="Print inferred recommendations and exit")
    p_host.set_defaults(func=run_host)

    # ps5ctl autoloader
    p_auto = sub.add_parser(
        "autoloader",
        help="Install eymenhuda ElNino Autoloader on PS5 home screen and sync /data/ps5_autoloader/autoload.txt",
    )
    p_auto.add_argument("--ps5-ip", default=None, help="PS5 LAN IPv4 (default: inferred/saved)")
    p_auto.add_argument("--elf-port", type=int, default=None, help="PS5 elfldr TCP port (default: 9021)")
    p_auto.add_argument("--ftp-port", type=int, default=2121, help="PS5 FTP port (default: 2121)")
    p_auto.add_argument("--autoloader", default=None, help="Explicit eymenhuda ElNino Autoloader ELF path")
    p_auto.add_argument("--nanodns", default=None, help="Explicit nanoDNS ELF path")
    p_auto.add_argument("--kstuff", default=None, help="Explicit Kstuff 14.xx ELF path")
    p_auto.add_argument("--nexhen", default=None, help="Explicit nexHEN ELF path")
    p_auto.add_argument("--shadowmount", default=None, help="Explicit ShadowMountPlus ELF path")
    p_auto.add_argument(
        "-p",
        "--payloads",
        action="append",
        default=None,
        metavar="PAYLOADS",
        help="Ordered payloads for /data/ps5_autoloader/autoload.txt (comma-separated or repeatable): nanodns, kstuff, nexhen, shadowmount, all, or local .elf path",
    )
    p_auto.add_argument("--nanodns-only", action="store_true", help="Only include nanodns.elf in /data/ps5_autoloader/autoload.txt")
    p_auto.add_argument("--skip-nanodns", action="store_true", help="Exclude nanoDNS from autoload.txt")
    p_auto.add_argument("--skip-kstuff", action="store_true", help="Exclude Kstuff from autoload.txt")
    p_auto.add_argument("--skip-nexhen", action="store_true", help="Exclude nexHEN from autoload.txt")
    p_auto.add_argument("--skip-shadowmount", action="store_true", help="Exclude ShadowMountPlus from autoload.txt")
    p_auto.add_argument("--kstuff-delay", type=int, default=7, help="Delay in seconds after Kstuff in autoload.txt (default: 7)")
    p_auto.add_argument("--update-payloads", action="store_true", help="Re-download latest upstream payloads and autoloader")
    p_auto.add_argument("--strict-checksums", action="store_true", help="Abort on non-pinned local payload checksums")
    p_auto.add_argument("--reinstall", action="store_true", help="Re-send ElNino Autoloader ELF even if already installed")
    p_auto.add_argument("--force-sync", action="store_true", help="Re-upload all selected ELFs even if remote file size matches")
    p_auto.add_argument("--sync-only", action="store_true", help="Only sync /data/ps5_autoloader/ ELFs and autoload.txt over FTP")
    p_auto.add_argument("--dry-run", action="store_true", help="Preview target and generated autoload.txt without sending")
    p_auto.set_defaults(func=run_autoloader)

    # ps5ctl payload
    p_pay = sub.add_parser("payload", help="List, verify, or send PS5 ELF payloads to elfldr")
    pay_sub = p_pay.add_subparsers(dest="payload_action", required=True)

    p_pay_list = pay_sub.add_parser("list", help="List cataloged payloads and local cache status")
    p_pay_list.set_defaults(func=run_payload)

    p_pay_verify = pay_sub.add_parser("verify", help="Verify cached payload ELF64 headers and SHA-256 digests")
    p_pay_verify.set_defaults(func=run_payload)

    p_pay_update = pay_sub.add_parser(
        "update",
        help="Audit and safely update cached payloads (and optionally sync /data/ps5_autoloader/ without live Kstuff re-injection)",
    )
    p_pay_update.add_argument(
        "targets",
        nargs="*",
        help="Payload name(s) to audit/update (default: all; comma- or space-separated)",
    )
    p_pay_update.add_argument("--check", action="store_true", help="Audit upstream releases against local cache without downloading")
    p_pay_update.add_argument("--sync-autoloader", action="store_true", help="After updating cache, force-sync /data/ps5_autoloader/ over FTP")
    p_pay_update.add_argument("--ps5-ip", default=os.environ.get("PS5_ADDR"), help="PS5 LAN IPv4 for --sync-autoloader")
    p_pay_update.add_argument("--ftp-port", type=int, default=2121, help="PS5 FTP port for --sync-autoloader (default: 2121)")
    p_pay_update.add_argument("--kstuff-delay", type=int, default=7, help="Delay in seconds after Kstuff in autoload.txt (default: 7)")
    p_pay_update.set_defaults(func=run_payload)

    p_pay_send = pay_sub.add_parser("send", help="Send one or more cataloged payloads (nanodns|kstuff|nexhen|shadowmount|autoloader) or local .elf files")
    p_pay_send.add_argument(
        "targets",
        nargs="+",
        help="Payload name(s) (nanodns, kstuff, nexhen, shadowmount, autoloader, all; comma- or space-separated) or local .elf file path(s)",
    )
    p_pay_send.add_argument("--ps5-ip", default=os.environ.get("PS5_ADDR"), help="PS5 LAN IPv4 (default: inferred/saved)")
    p_pay_send.add_argument("--elf-port", type=int, default=None, help="PS5 elfldr TCP port (default: 9021)")
    p_pay_send.add_argument("--shadowmount-port", type=int, default=10101, help="ShadowMountPlus port for active-session guard (default: 10101)")
    p_pay_send.add_argument("--kstuff-delay", type=int, default=7, help="Seconds to wait after Kstuff when sending multiple payloads (default: 7)")
    p_pay_send.add_argument("--delay", type=float, default=None, help="Override delay in seconds between multiple payloads")
    p_pay_send.add_argument("--force", action="store_true", help="Send even if payload/session is already active on PS5 (may KP)")
    p_pay_send.add_argument("--update", action="store_true", help="Force re-download before sending")
    p_pay_send.add_argument("--strict-checksums", action="store_true", help="Fail on non-pinned local payload checksums")
    p_pay_send.add_argument("--dry-run", action="store_true", help="Validate payload(s) and target without sending")
    p_pay_send.set_defaults(func=run_payload)

    # ps5ctl homebrew
    p_hb = sub.add_parser("homebrew", help="Download and deploy PS5 homebrew releases via PS5Upload + ShadowMountPlus")
    hb_sub = p_hb.add_subparsers(dest="homebrew_action", required=True)

    p_hb_list = hb_sub.add_parser("list", help="List configured homebrew projects from config/catalog.json")
    p_hb_list.set_defaults(func=run_homebrew)

    p_hb_sync = hb_sub.add_parser("sync", help="Download releases in parallel and deploy PKGs / PPSA folders")
    p_hb_sync.add_argument("--ps5-ip", default=None, help="PS5 LAN IPv4 (default: inferred/saved)")
    p_hb_sync.add_argument("--elf-port", type=int, default=9021, help="PS5 elfldr port (default: 9021)")
    p_hb_sync.add_argument("--shadowmount-port", type=int, default=10101, help="ShadowMountPlus port (default: 10101)")
    p_hb_sync.add_argument("--engine-url", default=os.environ.get("PS5UPLOAD_ENGINE_URL", "http://127.0.0.1:19113"))
    p_hb_sync.add_argument("--workers", type=int, default=int(os.environ.get("PS5_DOWNLOAD_WORKERS", "8")))
    p_hb_sync.add_argument("--download-only", action="store_true", help="Stage downloads without deploying to PS5")
    p_hb_sync.set_defaults(func=run_homebrew)

    # ps5ctl dump
    p_dump = sub.add_parser("dump", help="Upload a local file or directory to a PS5 destination path")
    p_dump.add_argument("source", help="Local file or directory to upload")
    p_dump.add_argument("dest", help="Absolute destination path on PS5 (e.g. /data/homebrew/PPSA12345 or /data/nexHEN/pkgs/)")
    p_dump.add_argument("--ps5-ip", default=None, help="PS5 LAN IPv4 (default: inferred/saved)")
    p_dump.add_argument("--ftp-port", type=int, default=2121, help="PS5 FTP port (default: 2121)")
    p_dump.add_argument("--shadowmount-port", type=int, default=10101, help="ShadowMountPlus port (default: 10101)")
    p_dump.add_argument("--engine-url", default=os.environ.get("PS5UPLOAD_ENGINE_URL", "http://127.0.0.1:19113"))
    p_dump.add_argument("--via", choices=("auto", "ps5upload", "ftp"), default="auto", help="Transfer backend (default: auto)")
    p_dump.add_argument("--workers", type=int, default=6, help="Parallel zero-copy FTP workers for directories (default: 6, max: 16)")
    p_dump.add_argument("--skip-existing", action="store_true", help="Skip files already on PS5 with matching size (fast resume)")
    p_dump.add_argument("--scan", action="store_true", help="Trigger ShadowMountPlus library scan after upload")
    p_dump.add_argument("--no-scan", action="store_true", help="Do not auto-scan even when uploading a title folder to /data/homebrew/")
    p_dump.add_argument("--dry-run", action="store_true", help="Preview resolved source, destination, and PS5 target without uploading")
    p_dump.set_defaults(func=run_dump)

    # ps5ctl install
    p_inst = sub.add_parser("install", help="Install a local .pkg, .zip, PS5 title folder, or .elf payload")
    p_inst.add_argument("path", help="Path to local .pkg, .zip, PPSA* title folder, or .elf file")
    p_inst.add_argument("--ps5-ip", default=None, help="PS5 LAN IPv4 (default: inferred/saved)")
    p_inst.add_argument("--elf-port", type=int, default=9021, help="PS5 elfldr port for .elf files (default: 9021)")
    p_inst.add_argument("--ftp-port", type=int, default=2121, help="PS5 FTP port for fallback uploads (default: 2121)")
    p_inst.add_argument("--shadowmount-port", type=int, default=10101, help="ShadowMountPlus port (default: 10101)")
    p_inst.add_argument("--engine-url", default=os.environ.get("PS5UPLOAD_ENGINE_URL", "http://127.0.0.1:19113"))
    p_inst.add_argument("--via", choices=("auto", "ps5upload", "ftp"), default="auto", help="Transfer backend (default: auto)")
    p_inst.add_argument("--workers", type=int, default=6, help="Parallel zero-copy FTP workers for directories (default: 6, max: 16)")
    p_inst.add_argument("--skip-existing", action="store_true", help="Skip files already on PS5 with matching size (fast resume)")
    p_inst.add_argument("--no-scan", action="store_true", help="Skip ShadowMountPlus scan after folder/zip upload")
    p_inst.add_argument("--dry-run", action="store_true", help="Preview install plan without sending to PS5")
    p_inst.set_defaults(func=run_install)

    # ps5ctl doctor
    p_doc = sub.add_parser("doctor", help="Check Node.js, host IP/ports, PS5 LAN discovery, and cached payloads")
    p_doc.add_argument("--ps5-ip", default=os.environ.get("PS5_ADDR"), help="Explicit PS5 IPv4 to probe")
    p_doc.add_argument("--engine-url", default=os.environ.get("PS5UPLOAD_ENGINE_URL", "http://127.0.0.1:19113"))
    p_doc.set_defaults(func=run_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        ui.blank()
        ui.skip("Interrupted")
        return 130
    except ValueError as exc:
        ui.err(str(exc))
        return 2
    except Exception as exc:
        ui.err(str(exc))
        return 1
