# PS5 14.xx Launcher (`ps5ctl`)

Cross-platform CLI for PS5 `14.00 – 14.42` exploit hosting, automated payload loading (`Kstuff` → `nexHEN` → `ShadowMountPlus`), and homebrew deployment.

## Setup

```bash
git clone --recurse-submodules <repo-url>
cd ps5-14xx-launcher
./ps5ctl doctor
```

Requires **Python 3.9+** (stdlib only, no pip packages) and **Node.js >= 18.3** (for `ps5-14xx-host/tools/host.js`). Runs on macOS, Linux, BSD, WSL, and Windows (`python3 ps5ctl ...`).

## Commands

```bash
./ps5ctl host                     # Start DNS/HTTPS host + auto-load Kstuff -> nexHEN -> ShadowMountPlus -> Scan
./ps5ctl host --interactive       # Manual Enter confirmation before each stage
./ps5ctl host --dry-run           # Preview inferred IPs and ports without starting
./ps5ctl payload list             # Show cached payloads and checksums
./ps5ctl payload send nexhen      # Send kstuff, nexhen, shadowmount, or any local .elf
./ps5ctl dump <src> <ps5-dest>    # Upload a local file or folder to the PS5 (PS5Upload or FTP)
./ps5ctl install <path>           # Install a .pkg, .zip, PPSA* folder, or .elf onto the PS5
./ps5ctl homebrew list            # Show configured homebrew projects
./ps5ctl homebrew sync --workers 8 # Download & deploy homebrew via PS5Upload + ShadowMountPlus
./ps5ctl doctor                   # Check Node, LAN IP/ports, PS5 discovery, and cached ELFs
```

## Layout

- `ps5ctl` — CLI entrypoint
- `config/catalog.json` — payloads, pinned SHA-256 checksums, homebrew list, Sony MAC OUIs, default ports
- `src/ps5ctl/` — shared library (`net`, `elfldr`, `downloads`, `services`, `commands/`)
- `tests/` — stdlib unit tests (`python3 -m unittest discover -s tests -v`)
- `ps5-14xx-host/` — upstream [`Edigax/ps5-14xx-host`](https://github.com/Edigax/ps5-14xx-host) submodule (unmodified)
