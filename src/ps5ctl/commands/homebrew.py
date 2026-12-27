"""`ps5ctl homebrew`: Parallel GitHub release staging and PS5Upload/ShadowMountPlus deployment."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import platform
import shutil
import time
from typing import Any
from zipfile import BadZipFile, ZipFile

from ..downloads import download_atomic, get_json, sha256_file
from ..elfldr import send_elf
from ..net import detect_default_route, discover_ps5_candidates, rank_host_ips
from ..paths import DOWNLOADS_DIR, HOST_ROOT, load_catalog, load_state
from ..services import PS5UploadClient, ShadowMountClient
from ..ui import ui


PS5_ASSET_SUFFIXES = (
    ".pkg", ".elf", ".self", ".bin", ".zip", ".7z", ".tar", ".gz",
    ".xz", ".rar", ".iso", ".img",
)
SOURCE_ARCHIVE_MARKERS = ("-source", "_source", "source-code", "source_code")


def host_app_asset_matches(filename: str) -> bool:
    name = filename.lower()
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    is_arm = any(tok in machine for tok in ("arm64", "aarch64"))
    if sys_name == "darwin":
        return ("mac-arm64" if is_arm else "mac-x64") in name and name.endswith(".dmg")
    if sys_name == "windows":
        return ("win-arm64" if is_arm else "win-x64") in name and (name.endswith("-setup.exe") or name.endswith(".zip"))
    if sys_name == "linux":
        return ("linux-arm64" if is_arm else "linux-x64") in name and (name.endswith(".appimage") or name.endswith(".deb"))
    return False


def matches_kind(filename: str, kind: str) -> bool:
    low = filename.lower()
    if kind == "host_app":
        return host_app_asset_matches(filename)
    if kind == "kstuff14xx":
        return low in {"kstuff-14xx.elf", "kstuff-14xx.elf.sha256"}
    if any(marker in low for marker in SOURCE_ARCHIVE_MARKERS):
        return False
    return low.endswith(PS5_ASSET_SUFFIXES)


def _assets_for(label: str, repo: str, kind: str) -> list[dict[str, Any]]:
    release = get_json(f"https://api.github.com/repos/{repo}/releases/latest")
    wanted = [a for a in release.get("assets", []) if matches_kind(a["name"], kind)]
    if not wanted:
        ui.skip(f"{label}", "no matching release asset for this platform")
    return wanted


def _cached_assets(label: str, repo: str, kind: str) -> list[dict[str, Any]]:
    folder = DOWNLOADS_DIR / repo.replace("/", "__")
    if not folder.is_dir():
        return []
    return [
        {"name": p.name, "size": p.stat().st_size, "browser_download_url": ""}
        for p in folder.iterdir()
        if p.is_file() and not p.name.endswith(".part") and matches_kind(p.name, kind)
    ]


def _download_one(label: str, repo: str, asset: dict[str, Any]) -> tuple[Path, bool]:
    folder = DOWNLOADS_DIR / repo.replace("/", "__")
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / asset["name"]
    digest = str(asset.get("digest") or "")
    expected_sha = digest.split(":", 1)[1].strip().lower() if digest.startswith("sha256:") else None

    if target.is_file() and target.stat().st_size == asset.get("size"):
        if expected_sha and sha256_file(target) != expected_sha:
            target.unlink(missing_ok=True)
        else:
            return target, False

    download_atomic(
        asset.get("browser_download_url", ""),
        target,
        expected_size=asset.get("size"),
        expected_sha256=expected_sha,
        resume=True,
    )
    return target, True


def _title_prefixes(zip_path: Path) -> list[tuple[str, str]]:
    found = []
    with ZipFile(zip_path) as archive:
        names = set(archive.namelist())
        for name in sorted(names):
            if not name.endswith("/eboot.bin"):
                continue
            prefix = name[: -len("/eboot.bin")]
            if f"{prefix}/sce_sys/param.json" not in names:
                continue
            title_id = prefix.rsplit("/", 1)[-1]
            if title_id.upper().startswith("PPSA"):
                found.append((title_id, prefix))
    return found


def _extract_title_folder(zip_path: Path, prefix: str, title_id: str, label: str) -> Path:
    destination = DOWNLOADS_DIR / "extracted" / title_id
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True, exist_ok=True)
    prefix = prefix.rstrip("/") + "/"
    dest_resolved = str(destination.resolve())
    with ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if not info.filename.startswith(prefix):
                continue
            rel = info.filename[len(prefix):]
            if not rel:
                continue
            target = (destination / rel).resolve()
            if os.path.commonpath((dest_resolved, str(target))) != dest_resolved:
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out, length=1024 * 1024)
    if not (destination / "eboot.bin").is_file() or not (destination / "sce_sys" / "param.json").is_file():
        raise RuntimeError(f"{label} archive did not extract a complete PS5 title folder")
    return destination


def _resolve_ps5_ip(cli_ip: str | None, catalog: dict[str, Any]) -> tuple[str, str]:
    if cli_ip:
        return cli_ip, "CLI"
    if os.environ.get("PS5_ADDR"):
        return os.environ["PS5_ADDR"].strip(), "PS5_ADDR env"
    state = load_state()
    route = detect_default_route()
    host_ips = rank_host_ips(route)
    if host_ips:
        cands = discover_ps5_candidates(
            host_ips[0].ip,
            host_ips[0].netmask,
            route.gateway,
            set(catalog["sony_ouis"]),
            last_ps5_ip=str(state.get("ps5_ip", "")),
        )
        if cands and cands[0].score >= 35:
            return cands[0].ip, cands[0].reason
    if state.get("ps5_ip"):
        return str(state["ps5_ip"]), "last session"
    return "192.168.8.36", "fallback default"


def run_homebrew(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    projects: list[dict[str, str]] = catalog["homebrew"]

    if args.homebrew_action == "list":
        ui.header("ps5ctl homebrew list", f"{len(projects)} configured projects")
        rows = [[p["label"], p["repo"], p["kind"]] for p in projects]
        ui.table(["LABEL", "REPOSITORY", "KIND"], rows)
        return 0

    workers = max(1, args.workers)
    ps5_addr, ps5_reason = _resolve_ps5_ip(args.ps5_ip, catalog)
    upload = PS5UploadClient(args.engine_url)

    ui.header("ps5ctl homebrew sync", f"{len(projects)} projects · {workers} workers")

    engine_ready = False
    if args.download_only:
        ui.skip("Download-only mode", f"target PS5 {ps5_addr} ({ps5_reason})")
    else:
        try:
            ver = upload.version()
            engine_ready = True
            ui.ok(f"PS5Upload engine ready ({ver.get('version', 'unknown')})", f"target PS5 {ps5_addr} ({ps5_reason})")
        except Exception as exc:
            ui.warn("PS5Upload engine unreachable — staging locally", str(exc))

    DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
    errors = 0
    assets_to_dl: list[tuple[str, str, str, dict[str, Any]]] = []

    ui.section("Resolving & Downloading Releases")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        with ui.spinner(f"Querying {len(projects)} GitHub releases...") as sp:
            rel_jobs = {
                pool.submit(_assets_for, p["label"], p["repo"], p["kind"]): p
                for p in projects
            }
            done_rel = 0
            for fut in as_completed(rel_jobs):
                p = rel_jobs[fut]
                done_rel += 1
                sp.update(f"Querying GitHub releases ({done_rel}/{len(projects)})...")
                try:
                    for asset in fut.result():
                        assets_to_dl.append((p["label"], p["repo"], p["kind"], asset))
                except Exception as exc:
                    cached = _cached_assets(p["label"], p["repo"], p["kind"])
                    if cached:
                        ui.warn(f"{p['label']} release lookup failed — using {len(cached)} cached file(s)", str(exc))
                        for asset in cached:
                            assets_to_dl.append((p["label"], p["repo"], p["kind"], asset))
                    else:
                        errors += 1
                        ui.err(f"{p['label']} lookup failed", str(exc))

        downloaded: list[tuple[str, str, str, Path]] = []
        with ui.spinner(f"Downloading {len(assets_to_dl)} release asset(s)...") as sp:
            dl_jobs = {
                pool.submit(_download_one, label, repo, asset): (label, repo, kind, asset)
                for label, repo, kind, asset in assets_to_dl
            }
            done_dl = 0
            for fut in as_completed(dl_jobs):
                label, repo, kind, asset = dl_jobs[fut]
                done_dl += 1
                sp.update(f"Downloading assets ({done_dl}/{len(assets_to_dl)})...")
                try:
                    path, was_new = fut.result()
                    downloaded.append((label, repo, kind, path))
                    if was_new:
                        ui.ok(f"Downloaded {label}", path.name)
                    else:
                        ui.skip(f"Cached {label}", path.name)
                except Exception as exc:
                    errors += 1
                    ui.err(f"Download failed: {label} ({asset['name']})", str(exc))

    app_candidates = []
    shadowmount_elf: Path | None = None
    installed_any = False

    ui.section("Deploying Packages & Title Folders")
    for label, _repo, kind, path in downloaded:
        suffix = path.suffix.lower()
        if kind == "ps5" and suffix == ".pkg":
            if engine_ready:
                try:
                    with ui.spinner(f"Installing PKG {label} ({path.name})..."):
                        upload.install_pkg(ps5_addr, path)
                    ui.ok(f"Installed {label}", path.name)
                    installed_any = True
                except Exception as exc:
                    errors += 1
                    ui.err(f"Install failed: {label}", str(exc))
            else:
                ui.skip(f"Staged PKG {label}", path.name)
        elif kind == "ps5" and suffix == ".zip":
            try:
                for title_id, prefix in _title_prefixes(path):
                    app_candidates.append(("-fast" not in path.name.lower(), label, path, title_id, prefix))
            except (OSError, ValueError, BadZipFile) as exc:
                errors += 1
                ui.err(f"Corrupt archive: {label} ({path.name})", str(exc))
        elif suffix in {".elf", ".self", ".bin"}:
            if label == "ShadowMountPlus" and suffix == ".elf":
                shadowmount_elf = path

    chosen_apps: dict[str, tuple[str, Path, str]] = {}
    for _non_fast, label, archive_path, title_id, prefix in sorted(app_candidates):
        if title_id not in chosen_apps:
            chosen_apps[title_id] = (label, archive_path, prefix)

    uploaded_any = False
    for title_id, (label, archive_path, prefix) in chosen_apps.items():
        try:
            with ui.spinner(f"Extracting {label} ({title_id})..."):
                folder = _extract_title_folder(archive_path, prefix, title_id, label)
            if engine_ready:
                with ui.spinner(f"Uploading {label} ({title_id}) -> /data/homebrew/{title_id}..."):
                    upload.upload_dir(ps5_addr, folder, f"/data/homebrew/{title_id}")
                ui.ok(f"Uploaded {label} ({title_id})", f"/data/homebrew/{title_id}")
                uploaded_any = True
            else:
                ui.skip(f"Staged {label} ({title_id})", str(folder.relative_to(HOST_ROOT)))
        except Exception as exc:
            errors += 1
            ui.err(f"Deploy failed: {label} ({title_id})", str(exc))

    if uploaded_any:
        sm = ShadowMountClient(ps5_addr, args.shadowmount_port)
        if not sm.is_ready() and shadowmount_elf and shadowmount_elf.is_file():
            try:
                with ui.spinner("Starting ShadowMountPlus payload..."):
                    send_elf(shadowmount_elf, ps5_addr, args.elf_port)
                    for _ in range(25):
                        time.sleep(1.0)
                        if sm.is_ready():
                            break
            except Exception as exc:
                ui.warn("Could not start ShadowMountPlus", str(exc))
        if sm.is_ready():
            try:
                sm.scan()
                ui.ok("ShadowMountPlus scan started", f"http://{ps5_addr}:{args.shadowmount_port}/")
            except Exception as exc:
                ui.warn("ShadowMountPlus scan failed", str(exc))

    ui.blank()
    if errors:
        ui.warn(f"Sync finished with {errors} error(s)")
    elif uploaded_any or installed_any:
        ui.ok("Homebrew sync complete")
    else:
        ui.ok("Releases staged locally", "open PS5Upload and re-run to deploy")
    return 1 if errors else 0
