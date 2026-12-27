"""Unified CLI entrypoint for ps5ctl."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .commands.doctor import run_doctor
from .commands.host import run_host
from .commands.homebrew import run_homebrew
from .commands.payload import run_payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ps5ctl",
        description="Cross-platform PS5 14.xx exploit host, payload launcher, and homebrew stager.",
    )
    parser.add_argument("--version", action="version", version=f"ps5ctl {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # ps5ctl host
    p_host = sub.add_parser("host", help="Start DNS/HTTPS exploit host and auto-load Kstuff -> nexHEN -> ShadowMountPlus")
    p_host.add_argument("--ip", default=os.environ.get("PS5_HOST_IP"), help="Host LAN IPv4 (default: inferred)")
    p_host.add_argument("--upstream", default=os.environ.get("PS5_UPSTREAM_DNS"), help="Upstream DNS IPv4 (default: inferred)")
    p_host.add_argument("--ps5-ip", default=os.environ.get("PS5_ADDR"), help="PS5 LAN IPv4 (default: inferred)")
    p_host.add_argument("--dns-port", type=int, default=None, help="Host DNS UDP port (default: 53)")
    p_host.add_argument("--https-port", type=int, default=None, help="Host HTTPS TCP port (default: 443)")
    p_host.add_argument("--elf-port", type=int, default=None, help="PS5 elfldr TCP port (default: inferred 9021/9020)")
    p_host.add_argument("--shadowmount-port", type=int, default=10101, help="ShadowMountPlus API port (default: 10101)")
    p_host.add_argument("--engine-url", default=os.environ.get("PS5UPLOAD_ENGINE_URL", "http://127.0.0.1:19113"))
    p_host.add_argument("--kstuff", default=None, help="Explicit Kstuff 14.xx ELF path")
    p_host.add_argument("--nexhen", default=None, help="Explicit nexHEN ELF path")
    p_host.add_argument("--shadowmount", default=None, help="Explicit ShadowMountPlus ELF path")
    p_host.add_argument("--update-payloads", action="store_true", help="Re-download latest upstream payloads")
    p_host.add_argument("--strict-checksums", action="store_true", help="Abort on non-pinned local payload checksums")
    p_host.add_argument("--host-only", action="store_true", help="Start only the DNS/HTTPS exploit host")
    p_host.add_argument("--no-ps5upload", action="store_true", help="Skip optional PS5Upload companion launch")
    p_host.add_argument("--skip-kstuff", action="store_true", help="Skip Kstuff stage")
    p_host.add_argument("--skip-nexhen", action="store_true", help="Skip nexHEN stage")
    p_host.add_argument("--skip-shadowmount", action="store_true", help="Skip ShadowMountPlus + scan stage")
    p_host.add_argument("--kstuff-delay", type=int, default=7, help="Seconds for Kstuff patches to settle (default: 7)")
    p_host.add_argument("-i", "--interactive", action="store_true", help="Pause for Enter confirmation before each stage")
    p_host.add_argument("--dry-run", action="store_true", help="Print inferred recommendations and exit")
    p_host.set_defaults(func=run_host)

    # ps5ctl payload
    p_pay = sub.add_parser("payload", help="List, verify, or send PS5 ELF payloads to elfldr")
    pay_sub = p_pay.add_subparsers(dest="payload_action", required=True)

    p_pay_list = pay_sub.add_parser("list", help="List cataloged payloads and local cache status")
    p_pay_list.set_defaults(func=run_payload)

    p_pay_verify = pay_sub.add_parser("verify", help="Verify cached payload ELF64 headers and SHA-256 digests")
    p_pay_verify.set_defaults(func=run_payload)

    p_pay_send = pay_sub.add_parser("send", help="Send a cataloged payload (kstuff|nexhen|shadowmount) or local .elf")
    p_pay_send.add_argument("target", help="Payload name (kstuff, nexhen, shadowmount) or path to an .elf file")
    p_pay_send.add_argument("--ps5-ip", default=os.environ.get("PS5_ADDR"), help="PS5 LAN IPv4 (default: inferred/saved)")
    p_pay_send.add_argument("--elf-port", type=int, default=None, help="PS5 elfldr TCP port (default: 9021)")
    p_pay_send.add_argument("--update", action="store_true", help="Force re-download before sending")
    p_pay_send.add_argument("--strict-checksums", action="store_true", help="Fail on non-pinned local payload checksums")
    p_pay_send.add_argument("--dry-run", action="store_true", help="Validate payload and target without sending")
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
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
