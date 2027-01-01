# PS5 14.xx Launcher (`ps5ctl`)

Cross-platform CLI for PS5 `14.00 – 14.42` exploit hosting, automated payload loading (`nanoDNS` → `Kstuff` → `nexHEN` → `ShadowMountPlus` → `ElNino Autoloader`), file/PKG deployment, and homebrew syncing.

## Setup

```bash
git clone --recurse-submodules https://github.com/Mugambi-Ian/ps5-14xx-launcher.git
cd ps5-14xx-launcher
./ps5ctl doctor
```

Requires **Python 3.9+** (stdlib only) and **Node.js >= 18.3** (for `ps5-14xx-host/tools/host.js`). Runs on macOS, Linux, BSD, WSL, and Windows (`python3 ps5ctl ...`).

## Commands

```bash
ps5ctl host                       # Start DNS/HTTPS host + auto-load nanoDNS -> Kstuff -> nexHEN -> ShadowMountPlus -> ElNino Autoloader
ps5ctl host -p kstuff             # Start exploit host and load only specified payload(s) (e.g. -p nanodns,kstuff or -p kstuff -p ./custom.elf)
ps5ctl host --direct              # Direct Ethernet (Mac/PC <-> PS5 via USB-LAN adapter; auto-configures 10.10.10.1/24, keeps Wi-Fi internet)
ps5ctl host --direct --offline    # Direct Ethernet with no upstream DNS forwarding (fully offline host)
ps5ctl host --interactive         # Manual Enter confirmation before each stage
ps5ctl host --dry-run             # Preview inferred Host IP, ports, and PS5 target
ps5ctl autoloader                 # Install eymenhuda ElNino Autoloader on PS5 home screen & sync /data/ps5_autoloader/autoload.txt
ps5ctl autoloader -p nanodns,kstuff --sync-only  # Sync only specified payloads into /data/ps5_autoloader/autoload.txt
ps5ctl payload list               # Show cached payloads and SHA-256 status
ps5ctl payload update --check     # Audit upstream GitHub releases vs local payload cache
ps5ctl payload update             # Safely update cached payloads (add --sync-autoloader to stage over FTP)
ps5ctl payload send nanodns kstuff  # Send one or more cataloged payloads (comma- or space-separated) or local .elf files
ps5ctl dump <src> <ps5-dest>      # Fast upload (PS5Upload AVA1 or parallel zero-copy FTP; --skip-existing to resume)
ps5ctl install <path>             # Install a .pkg, .zip, PPSA* title folder, or .elf
ps5ctl homebrew list              # Show configured homebrew projects
ps5ctl homebrew sync --workers 8  # Download & deploy homebrew via PS5Upload + ShadowMountPlus
ps5ctl doctor                     # Check Node, LAN/direct adapters & link speed, PS5 discovery, and cached ELFs
```

### Direct Ethernet Mode (`MacBook <-> PS5`)

Plug a **Gigabit USB-C/USB 3.0 Ethernet adapter** + **Cat5e/Cat6** cable directly between your MacBook and PS5, then run:

```bash
ps5ctl host --direct
```

`ps5ctl` detects the wired adapter, configures a dedicated `10.10.10.1/24` link without touching your Wi-Fi internet route, and prints the matching PS5 Manual Wired LAN settings (`IP: 10.10.10.2`, `Mask: 255.255.255.0`, `Gateway/DNS: 10.10.10.1`). Subsequent `ps5ctl dump`, `install`, `payload`, and `homebrew` commands automatically prefer the wired direct link over Wi-Fi.

## Layout

- `ps5ctl` — CLI entrypoint
- `config/catalog.json` — payloads, pinned SHA-256 checksums, shared `nanoDNS` / host DNS filter rules, homebrew list, Sony MAC OUIs, default ports
- `src/ps5ctl/` — shared library (`net`, `elfldr`, `downloads`, `transfer`, `services`, `host_server.js`, `ui`, `commands/`)
- `tests/` — stdlib unit tests (`python3 -m unittest discover -s tests -v`)
- `ps5-14xx-host/` — upstream [`Edigax/ps5-14xx-host`](https://github.com/Edigax/ps5-14xx-host) submodule
