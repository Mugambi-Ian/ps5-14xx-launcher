"""Stdlib unit tests for ps5ctl."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ps5ctl.cli import build_parser
from ps5ctl.commands.autoloader import _resolve_payload_plan, build_autoload_txt, build_nanodns_ini
from ps5ctl.commands.dump import resolve_remote_dest
from ps5ctl.commands.homebrew import matches_kind
from ps5ctl.commands.host import _select_host_payloads
from ps5ctl.commands.install import detect_install_kind
from ps5ctl.downloads import resolve_cached_payload, sha256_file
from ps5ctl.elfldr import send_elf, verify_elf64_x86_64
from ps5ctl.payload_spec import (
    DEFAULT_AUTOLOAD_PAYLOADS,
    DEFAULT_HOST_PAYLOADS,
    find_payload_order_warnings,
    format_payload_sequence,
    parse_payload_selection,
)
from ps5ctl.net import (
    DefaultRoute,
    HostInterface,
    _classify_windows_adapter,
    _parse_windows_adapter_rows,
    discover_ps5_across_interfaces,
    discover_ps5_candidates,
    infer_direct_peer_ip,
    is_slow_ethernet_media,
    is_valid_ipv4,
    is_valid_port,
    list_direct_interfaces,
    list_host_interfaces,
    normalize_mac,
    rank_host_ips,
)
from ps5ctl.paths import FILTERED_HOST_JS, HOST_CERT, HOST_JS, HOST_ROOT, load_catalog
from ps5ctl.services import HostSupervisor, detect_privilege_cmd, find_node
from ps5ctl.transfer import TransferMeter, _sort_files_lpt, format_bytes, format_duration, normalize_ps5_path
from ps5ctl.ui import Console, sanitize, truncate, visible_len


class TestCatalogAndPaths(unittest.TestCase):
    def test_catalog_contents(self) -> None:
        cat = load_catalog()
        repos = {item["repo"] for item in cat["homebrew"]}
        self.assertNotIn("Press5elect/OGBox", repos)
        self.assertNotIn("Press5elect/PSSwanStation", repos)
        self.assertIn("elripalda/Porpoise", repos)
        self.assertIn("Sp9nky/unofficial-stremio-ps5-port", repos)
        self.assertIn("EchoStretch/kstuff-ng", repos)
        self.assertEqual(len(cat["homebrew"]), 15)
        self.assertEqual(
            set(cat["payloads"].keys()),
            {"nanodns", "kstuff", "nexhen", "shadowmount", "autoloader"},
        )

    def test_submodule_paths_exist(self) -> None:
        self.assertTrue(HOST_ROOT.is_dir())
        self.assertTrue(HOST_JS.is_file())
        self.assertTrue(FILTERED_HOST_JS.is_file())
        self.assertTrue(HOST_CERT.is_file())


class TestNetValidationAndInference(unittest.TestCase):
    def test_ipv4_and_port_validation(self) -> None:
        self.assertTrue(is_valid_ipv4("192.168.8.35"))
        self.assertTrue(is_valid_ipv4("0.0.0.0"))
        self.assertFalse(is_valid_ipv4("999.1.1.1"))
        self.assertFalse(is_valid_ipv4("192.168.01.1"))
        self.assertFalse(is_valid_ipv4("not-an-ip"))
        self.assertTrue(is_valid_port(53))
        self.assertTrue(is_valid_port(9021))
        self.assertFalse(is_valid_port(0))
        self.assertFalse(is_valid_port(70000))

    def test_mac_normalization(self) -> None:
        self.assertEqual(normalize_mac("28:d:fc:1:2:3"), "28:0d:fc:01:02:03")
        self.assertEqual(normalize_mac("28-0D-FC-AA-BB-CC"), "28:0d:fc:aa:bb:cc")
        self.assertEqual(normalize_mac("invalid"), "")

    def test_ps5_candidate_ranking_and_subnet_filter(self) -> None:
        cat = load_catalog()
        sony_ouis = set(cat["sony_ouis"])
        arp = [
            ("192.168.8.1", "aa:bb:cc:dd:ee:01"),   # gateway -> excluded
            ("192.168.8.42", "12:34:56:78:9a:bc"),  # generic neighbor
            ("192.168.8.36", "28:0d:fc:11:22:33"),  # Sony OUI PS5
            ("10.0.0.99", "00:04:1f:aa:bb:cc"),     # off-subnet -> excluded
        ]
        cands = discover_ps5_candidates(
            host_ip="192.168.8.35",
            netmask="255.255.255.0",
            upstream_ip="192.168.8.1",
            sony_ouis=sony_ouis,
            arp_override=arp,
            enable_probes=False,
        )
        self.assertEqual([c.ip for c in cands], ["192.168.8.36", "192.168.8.42"])
        self.assertEqual(cands[0].elf_port, 9021)
        self.assertIn("Sony MAC", cands[0].reason)

    def test_host_ip_ranking_prefers_physical_default_route(self) -> None:
        from unittest.mock import patch

        fake_ifaces = [
            HostInterface("172.17.0.1", "docker0", "255.255.0.0", "172.17.0.1/16"),
            HostInterface("100.64.1.2", "utun3", "255.192.0.0", "100.64.1.2/10"),
            HostInterface("192.168.8.35", "en0", "255.255.255.0", "192.168.8.35/24"),
        ]
        route = DefaultRoute(gateway="192.168.8.1", iface="en0", src_ip="192.168.8.35")
        with patch("ps5ctl.net.list_host_interfaces", return_value=fake_ifaces):
            ranked = rank_host_ips(route)
        self.assertEqual(ranked[0].ip, "192.168.8.35")
        self.assertGreater(ranked[0].score, ranked[1].score)

    def test_direct_lan_ranking_prefers_wired_adapter_over_wifi(self) -> None:
        from unittest.mock import patch

        fake_ifaces = [
            HostInterface("192.168.8.35", "en0", "255.255.255.0", "192.168.8.35/24", kind="wifi", hardware_name="Wi-Fi"),
            HostInterface(
                "10.10.10.1",
                "en7",
                "255.255.255.0",
                "10.10.10.1/24",
                kind="wired",
                link_active=True,
                media="1000baseT",
                hardware_name="USB 10/100/1000 LAN",
            ),
            HostInterface("192.168.2.1", "bridge100", "255.255.255.0", "192.168.2.1/24", kind="sharing"),
        ]
        route = DefaultRoute(gateway="192.168.8.1", iface="en0", src_ip="192.168.8.35")
        with patch("ps5ctl.net.list_host_interfaces", return_value=fake_ifaces):
            direct = list_direct_interfaces(route)
        self.assertEqual([d.iface for d in direct], ["en7", "bridge100"])
        self.assertEqual(infer_direct_peer_ip("10.10.10.1", "255.255.255.0"), "10.10.10.2")
        self.assertEqual(infer_direct_peer_ip("192.168.137.1", "255.255.255.0"), "192.168.137.2")

    def test_multi_interface_discovery_prefers_direct_wired_ps5(self) -> None:
        from unittest.mock import patch

        cat = load_catalog()
        sony_ouis = set(cat["sony_ouis"])
        ifaces = [
            HostInterface("192.168.8.35", "en0", "255.255.255.0", "192.168.8.35/24", kind="wifi"),
            HostInterface("10.10.10.1", "en7", "255.255.255.0", "10.10.10.1/24", kind="wired", media="1000baseT"),
        ]
        arp = [
            ("192.168.8.36", "28:0d:fc:11:22:33"),  # PS5 on Wi-Fi
            ("10.10.10.2", "28:0d:fc:44:55:66"),    # PS5 on direct Gigabit Ethernet
        ]
        with patch("ps5ctl.net.read_arp_neighbors", return_value=arp):
            cands = discover_ps5_across_interfaces(
                ifaces,
                upstream_ip="192.168.8.1",
                sony_ouis=sony_ouis,
                prefer_wired=True,
                enable_probes=False,
            )
        self.assertEqual(cands[0].ip, "10.10.10.2")
        self.assertEqual(cands[0].iface, "en7")
        self.assertIn("direct en7", cands[0].reason)

    def test_lpt_file_sorting_puts_largest_files_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_small = Path(tmp) / "a_small.bin"
            p_big = Path(tmp) / "z_big.bin"
            p_mid = Path(tmp) / "m_mid.bin"
            p_small.write_bytes(b"x" * 10)
            p_mid.write_bytes(b"x" * 500)
            p_big.write_bytes(b"x" * 5000)
            ordered = _sort_files_lpt([p_small, p_mid, p_big])
            self.assertEqual([p.name for p, _ in ordered], ["z_big.bin", "m_mid.bin", "a_small.bin"])

    def test_windows_unconfigured_ethernet_and_speed_detection(self) -> None:
        from unittest.mock import patch

        sample_ps = "\n".join(
            [
                "Wi-Fi\tIntel(R) Wi-Fi 6E AX211 160MHz\tUp\t866.7 Mbps\tNative 802.11\tNative 802.11\tTrue\t192.168.8.40/24",
                "Ethernet 2\tIntel(R) I225-V #2\tUp\t1 Gbps\t802.3\t802.3\tTrue\t",
                "vEthernet (WSL)\tHyper-V Virtual Ethernet Adapter\tUp\t10 Gbps\t802.3\tUnspecified\tFalse\t172.24.16.1/20",
                "Ethernet\tRealtek PCIe GbE Family Controller\tDisconnected\t0 bps\t802.3\t802.3\tTrue\t",
            ]
        )
        rows = _parse_windows_adapter_rows(sample_ps)
        self.assertEqual(len(rows), 4)
        self.assertEqual(
            _classify_windows_adapter("Ethernet 2", "Intel(R) I225-V #2", "802.3", "802.3", "True", "1 Gbps"),
            "wired",
        )
        self.assertEqual(
            _classify_windows_adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", "802.3", "Unspecified", "False", "10 Gbps"),
            "virtual",
        )
        with (
            patch("ps5ctl.net.os_kind", return_value="windows"),
            patch("ps5ctl.net._find_powershell", return_value="powershell"),
            patch("ps5ctl.net._run_cmd", return_value=sample_ps),
        ):
            ifaces = list_host_interfaces(include_link_local=True, include_unconfigured=True)
            direct = list_direct_interfaces(DefaultRoute(gateway="192.168.8.1", iface="Wi-Fi", src_ip="192.168.8.40"))
        self.assertEqual([i.iface for i in direct], ["Ethernet 2"])
        self.assertEqual(direct[0].ip, "")
        self.assertEqual(direct[0].media, "1 Gbps")
        self.assertTrue(any(i.iface == "Wi-Fi" and i.kind == "wifi" for i in ifaces))

        self.assertTrue(is_slow_ethernet_media("100 Mbps"))
        self.assertTrue(is_slow_ethernet_media("100baseTX"))
        self.assertTrue(is_slow_ethernet_media("10 Mbps"))
        self.assertFalse(is_slow_ethernet_media("1 Gbps"))
        self.assertFalse(is_slow_ethernet_media("1000baseT"))
        self.assertFalse(is_slow_ethernet_media("2.5 Gbps"))
        self.assertFalse(is_slow_ethernet_media("10 Gbps"))


class TestHomebrewAndElfValidation(unittest.TestCase):
    def test_homebrew_asset_filters(self) -> None:
        self.assertFalse(matches_kind("Nightshade-1.500.000-source.tar.gz", "ps5"))
        self.assertFalse(matches_kind("PS5X360-source-1.0.2-changes.zip", "ps5"))
        self.assertTrue(matches_kind("Nightshade-v1.500.000.zip", "ps5"))
        self.assertTrue(matches_kind("kstuff-14xx.elf", "kstuff14xx"))
        self.assertTrue(matches_kind("kstuff-14xx.elf.sha256", "kstuff14xx"))
        self.assertFalse(matches_kind("kstuff.elf", "kstuff14xx"))

    def test_elf64_validation(self) -> None:
        cat = load_catalog()
        nd = resolve_cached_payload("nanodns", cat)
        if nd is not None:
            ok, _ = verify_elf64_x86_64(nd)
            self.assertTrue(ok)
        al = resolve_cached_payload("autoloader", cat)
        if al is not None:
            ok, _ = verify_elf64_x86_64(al)
            self.assertTrue(ok)
        sm = resolve_cached_payload("shadowmount", cat)
        if sm is not None:
            ok, _ = verify_elf64_x86_64(sm)
            self.assertTrue(ok)
            self.assertEqual(sha256_file(sm), cat["payloads"]["shadowmount"]["pinned_sha256"])

        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"not an elf binary" * 10)
            bad_path = Path(tf.name)
        try:
            ok, _ = verify_elf64_x86_64(bad_path)
            self.assertFalse(ok)
        finally:
            bad_path.unlink(missing_ok=True)


class TestServicesAndSupervisor(unittest.TestCase):
    def test_unprivileged_ports_skip_elevation(self) -> None:
        node_bin, _ = find_node()
        self.assertEqual(detect_privilege_cmd(5353, 8443, node_bin), "")

    def test_supervisor_clean_startup_and_stop(self) -> None:
        node_bin, _ = find_node()
        with tempfile.TemporaryDirectory() as tmp:
            dummy_js = Path(tmp) / "dummy_host.js"
            dummy_cert = Path(tmp) / "dummy.pem"
            dummy_cert.write_text("cert", encoding="utf-8")
            dummy_js.write_text(
                'console.log("[t] https 127.0.0.1:8443 root=/tmp");\n'
                'console.log("[t] dns 127.0.0.1:5353 upstream=1.1.1.1");\n'
                "setInterval(() => {}, 10000);\n",
                encoding="utf-8",
            )
            sup = HostSupervisor(
                node_bin=node_bin,
                ip="127.0.0.1",
                upstream="1.1.1.1",
                dns_port=5353,
                https_port=8443,
                priv_cmd="",
                host_js=dummy_js,
                host_root=Path(tmp),
                host_cert=dummy_cert,
            )
            with sup:
                self.assertTrue(sup.is_alive())
            self.assertFalse(sup.is_alive())
            if sup.log_file:
                sup.log_file.unlink(missing_ok=True)

            # Also verify the detached launcher path used under sudo/doas (via `env` as a no-op wrapper).
            sup_detached = HostSupervisor(
                node_bin=node_bin,
                ip="127.0.0.1",
                upstream="1.1.1.1",
                dns_port=5353,
                https_port=8443,
                priv_cmd="env",
                host_js=dummy_js,
                host_root=Path(tmp),
                host_cert=dummy_cert,
            )
            with sup_detached:
                self.assertTrue(sup_detached.is_alive())
                self.assertTrue(sup_detached._detached)
            self.assertFalse(sup_detached.is_alive())
            if sup_detached.log_file:
                sup_detached.log_file.unlink(missing_ok=True)


class TestTerminalUI(unittest.TestCase):
    def test_sanitize_strips_ansi_and_control_chars(self) -> None:
        raw = "\x1b[31mhello\x1b[0m\r\x07\x00world\x1b]0;title\x07"
        self.assertEqual(sanitize(raw), "hello world")

    def test_truncate_clamps_long_lines(self) -> None:
        out = truncate("a" * 50, 10)
        self.assertLessEqual(len(out), 10)

    def test_console_never_exceeds_narrow_terminal_width(self) -> None:
        import io
        from unittest.mock import patch

        for cols in (44, 60, 80):
            buf = io.StringIO()
            c = Console()
            c.use_color = False
            c.can_animate = False
            with patch("sys.stdout", buf), patch("shutil.get_terminal_size", return_value=type("S", (), {"columns": cols, "lines": 24})()):
                c.header("ps5ctl host", "macos · Node v24.22.2")
                c.kv_block(
                    [
                        ("Host IP", "192.168.8.35 (en0)", "default-route interface (en0), matches gateway 192.168.8.1"),
                        ("PS5 Target", "192.168.8.36:9021", "Sony MAC d4:f7:d5:25:75:fc · elfldr default"),
                    ]
                )
                c.ok("Sent Kstuff 14.xx", "Set PS5 Primary DNS to 192.168.8.35 (Secondary 0.0.0.0) and open Settings -> User's Guide")
                c.log_line("07:12:04", "GET /document/en/ps5/src/firmware/calibration/14.10.js 200 src/firmware/calibration/14.10.js")
                c.table(["NAME", "REPO", "STATUS"], [["shadowmount", "drakmor/ShadowMountPlus", "valid · ae28a25402ff…"]])
            for line in buf.getvalue().splitlines():
                self.assertLessEqual(visible_len(line), cols - 1, f"Overflow at {cols} cols: {line!r}")


class TestDumpAndInstall(unittest.TestCase):
    def test_ps5_path_normalization_and_validation(self) -> None:
        self.assertEqual(normalize_ps5_path("/data/homebrew/PPSA12345/"), "/data/homebrew/PPSA12345")
        with self.assertRaises(ValueError):
            normalize_ps5_path("relative/path")
        with self.assertRaises(ValueError):
            normalize_ps5_path("/data/../etc/passwd")

    def test_resolve_remote_dest_smart_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "game.pkg"
            p.write_bytes(b"\x7fCNT" + b"\x00" * 60)
            self.assertEqual(resolve_remote_dest(p, "/data/nexHEN/pkgs/"), "/data/nexHEN/pkgs/game.pkg")
            self.assertEqual(resolve_remote_dest(p, "/data/nexHEN/pkgs/custom.pkg"), "/data/nexHEN/pkgs/custom.pkg")

            tdir = Path(tmp) / "PPSA99999"
            (tdir / "sce_sys").mkdir(parents=True)
            (tdir / "eboot.bin").write_bytes(b"x")
            (tdir / "sce_sys" / "param.json").write_text('{"titleId":"PPSA99999"}', encoding="utf-8")
            self.assertEqual(resolve_remote_dest(tdir, "/data/homebrew"), "/data/homebrew/PPSA99999")
            self.assertEqual(detect_install_kind(tdir), "title_dir")
            self.assertEqual(detect_install_kind(p), "pkg")

    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.0 KB")

    def test_transfer_meter_speed_and_eta(self) -> None:
        self.assertEqual(format_duration(45), "45s")
        self.assertEqual(format_duration(135), "2m 15s")
        self.assertEqual(format_duration(3900), "1h 05m")

        m = TransferMeter(total_bytes=10 * 1024 * 1024, total_files=10)
        t0 = m.start_time
        rate, eta = m.update(5 * 1024 * 1024, 5, now=t0 + 2.0)
        self.assertAlmostEqual(rate, 2.5 * 1024 * 1024, delta=1024)
        self.assertIsNotNone(eta)
        self.assertAlmostEqual(eta, 2.0, delta=0.1)
        status = m.format_status("PPSA99764", rate, eta, show_files=True)
        self.assertIn("50%", status)
        self.assertIn("MB/s", status)
        self.assertIn("ETA 2s", status)


class TestElNinoAutoloader(unittest.TestCase):
    def test_build_autoload_txt_full_stack_and_nanodns_only(self) -> None:
        full = build_autoload_txt(
            [
                ("nanodns.elf", 1000),
                ("kstuff-14xx.elf", 7000),
                ("nexHEN-PS5.elf", 5000),
                ("shadowmountplus.elf", 5000),  # trailing delay must be omitted
            ]
        )
        lines = [l for l in full.splitlines() if l and not l.startswith("#")]
        self.assertEqual(
            lines,
            [
                "nanodns.elf",
                "!1000",
                "kstuff-14xx.elf",
                "!7000",
                "nexHEN-PS5.elf",
                "!5000",
                "shadowmountplus.elf",
            ],
        )

        only = build_autoload_txt([("nanodns.elf", 1000)])
        self.assertEqual([l for l in only.splitlines() if l and not l.startswith("#")], ["nanodns.elf"])

    def test_build_nanodns_ini_has_gateway_first_and_blocks_sony(self) -> None:
        ini = build_nanodns_ini()
        self.assertIn("bind=127.0.0.1", ini)
        self.assertIn("server=gateway\nserver=1.1.1.1", ini)
        self.assertIn("*.playstation.net=0.0.0.0", ini)
        self.assertNotIn("gst.prod.dl.playstation.net", ini)

    def test_cli_parses_host_and_autoloader_flags(self) -> None:
        parser = build_parser()
        host_args = parser.parse_args(
            ["host", "--direct", "--iface", "en7", "--offline", "--skip-autoloader", "--reinstall-autoloader", "--ftp-port", "2121"]
        )
        self.assertTrue(host_args.direct)
        self.assertEqual(host_args.iface, "en7")
        self.assertTrue(host_args.offline)
        self.assertTrue(host_args.skip_autoloader)
        self.assertTrue(host_args.reinstall_autoloader)
        self.assertEqual(host_args.ftp_port, 2121)

        dump_args = parser.parse_args(["dump", "/tmp/a", "/data/homebrew", "--skip-existing"])
        self.assertTrue(dump_args.skip_existing)
        self.assertEqual(dump_args.workers, 6)

        inst_args = parser.parse_args(["install", "/tmp/game.pkg", "--skip-existing", "--workers", "8"])
        self.assertTrue(inst_args.skip_existing)
        self.assertEqual(inst_args.workers, 8)

        auto_args = parser.parse_args(["autoloader", "--nanodns-only", "--reinstall", "--dry-run"])
        self.assertTrue(auto_args.nanodns_only)
        self.assertTrue(auto_args.reinstall)
        self.assertTrue(auto_args.dry_run)

    def test_payload_selection_parsing_and_cli(self) -> None:
        cat = load_catalog()
        parser = build_parser()

        # Comma-separated, repeatable, aliases, order preservation, deduplication
        specs = parse_payload_selection(
            ["kstuff,shadowmountplus", "kstuff", "elnino"],
            cat,
            default_names=DEFAULT_HOST_PAYLOADS,
        )
        self.assertEqual([s.value for s in specs], ["kstuff", "shadowmount", "autoloader"])
        self.assertEqual(format_payload_sequence(specs), "kstuff -> shadowmount -> autoloader")

        # 'none' yields empty list when allowed, errors when disallowed or combined
        self.assertEqual(
            parse_payload_selection(["none"], cat, default_names=DEFAULT_HOST_PAYLOADS, allow_none=True),
            [],
        )
        with self.assertRaises(ValueError):
            parse_payload_selection(["none"], cat, default_names=DEFAULT_AUTOLOAD_PAYLOADS, allow_none=False)
        with self.assertRaises(ValueError):
            parse_payload_selection(["none,kstuff"], cat, default_names=DEFAULT_HOST_PAYLOADS)

        # 'all' + skip filter
        all_no_sm = parse_payload_selection(
            ["all"],
            cat,
            default_names=DEFAULT_HOST_PAYLOADS,
            skip_names={"shadowmount"},
        )
        self.assertEqual([s.value for s in all_no_sm], ["nanodns", "kstuff", "nexhen", "autoloader"])

        # Disallowed payload (autoloader inside autoload.txt)
        with self.assertRaises(ValueError):
            parse_payload_selection(
                ["kstuff,autoloader"],
                cat,
                default_names=DEFAULT_AUTOLOAD_PAYLOADS,
                disallow_names={"autoloader"},
                allow_none=False,
            )

        # Unknown payload raises ValueError
        with self.assertRaises(ValueError):
            parse_payload_selection(["not_a_payload"], cat, default_names=DEFAULT_HOST_PAYLOADS)

        # Custom local .elf file path alongside catalog names
        with tempfile.TemporaryDirectory() as tmp:
            custom_elf = Path(tmp) / "custom_test.elf"
            custom_elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\x02\x00\x3e\x00" + b"\x00" * 44)
            host_args = parser.parse_args(["host", "-p", f"kstuff,{custom_elf}", "--dry-run"])
            host_specs = _select_host_payloads(host_args, cat)
            self.assertEqual([(s.kind, s.label) for s in host_specs], [("catalog", "kstuff"), ("file", "custom_test.elf")])

            # --host-only conflicts with --payloads
            conflict_args = parser.parse_args(["host", "--host-only", "--payloads", "kstuff"])
            with self.assertRaises(ValueError):
                _select_host_payloads(conflict_args, cat)

            # autoloader --payloads and conflict with --nanodns-only
            auto_conflict = parser.parse_args(["autoloader", "--nanodns-only", "--payloads", "kstuff"])
            with self.assertRaises(ValueError):
                _resolve_payload_plan(auto_conflict, cat)

            # payload send supports multiple space- and comma-separated targets
            send_args = parser.parse_args(["payload", "send", "nanodns,kstuff", str(custom_elf), "--delay", "2.5", "--dry-run"])
            self.assertEqual(send_args.targets, ["nanodns,kstuff", str(custom_elf)])
            self.assertEqual(send_args.delay, 2.5)
            self.assertFalse(send_args.force)

            # payload update CLI parsing
            upd_args = parser.parse_args(["payload", "update", "kstuff", "autoloader", "--check"])
            self.assertEqual(upd_args.targets, ["kstuff", "autoloader"])
            self.assertTrue(upd_args.check)
            self.assertFalse(upd_args.sync_autoloader)

        # Risky payload order warnings (nexhen/shadowmount before kstuff)
        bad_order = parse_payload_selection(["shadowmount,kstuff"], cat, default_names=DEFAULT_HOST_PAYLOADS)
        warnings = find_payload_order_warnings(bad_order)
        self.assertEqual(len(warnings), 1)
        self.assertIn("shadowmount before kstuff", warnings[0])

        good_order = parse_payload_selection(["nanodns,kstuff,nexhen,shadowmount"], cat, default_names=DEFAULT_HOST_PAYLOADS)
        self.assertEqual(find_payload_order_warnings(good_order), [])

    def test_host_server_dns_filters_nanodns_rules(self) -> None:
        import socket
        import struct
        import threading

        def encode_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
            header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
            qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
            return header + qname + struct.pack(">HH", qtype, 1)

        def free_port(sock_type: int) -> int:
            with socket.socket(socket.AF_INET, sock_type) as s:
                s.bind(("127.0.0.1", 0))
                return int(s.getsockname()[1])

        # Spin up a tiny fake upstream DNS server that answers 9.9.9.9 and records received queries.
        upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream_sock.bind(("127.0.0.1", 0))
        upstream_sock.settimeout(0.2)
        upstream_port = int(upstream_sock.getsockname()[1])
        forwarded_packets: list[bytes] = []
        stop_upstream = threading.Event()

        def _serve_upstream() -> None:
            while not stop_upstream.is_set():
                try:
                    pkt, addr = upstream_sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                forwarded_packets.append(pkt)
                txid = pkt[:2]
                q = pkt[12:]
                hdr = txid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
                ans = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([9, 9, 9, 9])
                upstream_sock.sendto(hdr + q + ans, addr)

        t = threading.Thread(target=_serve_upstream, daemon=True)
        t.start()

        dns_port = free_port(socket.SOCK_DGRAM)
        https_port = free_port(socket.SOCK_STREAM)
        node_bin, _ = find_node()
        sup = HostSupervisor(
            node_bin=node_bin,
            ip="127.0.0.1",
            upstream="127.0.0.1",
            upstream_port=upstream_port,
            dns_port=dns_port,
            https_port=https_port,
            priv_cmd="",
            host_js=FILTERED_HOST_JS,
            host_root=HOST_ROOT,
            host_cert=HOST_CERT,
            dns_rules=load_catalog()["dns_filter"],
        )

        def ask(domain: str, qtype: int = 1) -> tuple[int, bytes]:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                c.settimeout(3.0)
                try:
                    c.sendto(encode_query(domain, qtype=qtype), ("127.0.0.1", dns_port))
                except PermissionError:
                    self.skipTest("UDP loopback sockets blocked by sandbox")
                resp, _ = c.recvfrom(4096)
            rcode = struct.unpack(">H", resp[2:4])[0] & 0x0F
            return rcode, resp

        try:
            with sup:
                # 1. Exploit manual host redirects to host IP (127.0.0.1), never forwarded.
                rcode, resp = ask("manuals.playstation.net")
                self.assertEqual(rcode, 0)
                self.assertEqual(resp[-4:], bytes([127, 0, 0, 1]))

                # 2. All nanoDNS overrides + Sony domains must be blocked (NXDOMAIN=3) and never forwarded.
                for blocked in (
                    "duk01.ps5.update.playstation.net",
                    "playstation.com",
                    "dl.psndl.net",
                    "psndl.net",
                    "auth.api.sonyentertainmentnetwork.com",
                    "update.scea.com",
                    "telemetry.scee.com",
                ):
                    rcode, _ = ask(blocked)
                    self.assertEqual(rcode, 3, f"Expected NXDOMAIN for {blocked}")
                self.assertEqual(len(forwarded_packets), 0)

                # 3. nanoDNS safe exceptions and regular domains are forwarded to upstream (9.9.9.9).
                for allowed in ("post.net.playstation.net", "ena.net.playstation.net", "github.com"):
                    rcode, resp = ask(allowed)
                    self.assertEqual(rcode, 0, f"Expected NOERROR for {allowed}")
                    self.assertEqual(resp[-4:], bytes([9, 9, 9, 9]))
                self.assertEqual(len(forwarded_packets), 3)
        finally:
            stop_upstream.set()
            upstream_sock.close()
            t.join(timeout=1.0)
            if sup.log_file:
                sup.log_file.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
