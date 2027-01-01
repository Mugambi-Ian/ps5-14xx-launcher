"""Atomic HTTPS downloads, SHA-256 verification, GitHub release helpers, and payload staging."""

from __future__ import annotations

from fnmatch import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any
import urllib.error
import urllib.request

from .elfldr import verify_elf64_x86_64
from .paths import DOWNLOADS_DIR
from .ui import ui


USER_AGENT = "ps5ctl/1.0"


def github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_sidecar_sha256(path: Path) -> str:
    sidecar = path.with_name(path.name + ".sha256")
    if not sidecar.is_file():
        return ""
    try:
        token = sidecar.read_text(encoding="utf-8").strip().split()[0].lower()
        return token if re.fullmatch(r"[0-9a-f]{64}", token) else ""
    except (OSError, IndexError):
        return ""


def write_sidecar_sha256(path: Path, digest: str) -> None:
    sidecar = path.with_name(path.name + ".sha256")
    sidecar.write_text(f"{digest}  {path.name}\n", encoding="utf-8")


def get_json(url: str, headers: dict[str, str] | None = None, retries: int = 2, timeout: int = 30) -> dict[str, Any]:
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=headers or github_headers())
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.load(resp)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            last_exc = exc
            if isinstance(exc, urllib.error.HTTPError) and exc.code in {401, 403, 404}:
                raise
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    assert last_exc is not None
    raise last_exc


def download_atomic(
    url: str,
    dest: Path,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    resume: bool = False,
    retries: int = 2,
    timeout: int = 120,
) -> Path:
    """Download over HTTPS into a .part file, verify size/SHA-256, and move atomically."""
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS download URL: {url!r}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(f"{dest.name}.part") if resume else dest.with_name(f"{dest.name}.part.{os.getpid()}")
    last_exc: Exception | None = None

    for attempt in range(retries + 1):
        try:
            resume_at = partial.stat().st_size if (resume and partial.exists()) else 0
            if expected_size is not None and resume_at >= expected_size:
                partial.unlink(missing_ok=True)
                resume_at = 0
            headers = {"User-Agent": USER_AGENT}
            if resume_at:
                headers["Range"] = f"bytes={resume_at}-"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final_url = resp.geturl()
                if not final_url.startswith("https://"):
                    raise IOError(f"Refusing non-HTTPS redirect to {final_url!r}")
                append = resume and resume_at > 0 and resp.status == 206
                mode = "ab" if append else "wb"
                with partial.open(mode) as out:
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
            if not partial.is_file() or partial.stat().st_size == 0:
                raise IOError(f"Empty download from {url}")
            if expected_size is not None and partial.stat().st_size != expected_size:
                raise IOError(
                    f"Incomplete download for {dest.name}: {partial.stat().st_size}/{expected_size} bytes"
                )
            if expected_sha256:
                actual = sha256_file(partial)
                if actual != expected_sha256.lower():
                    partial.unlink(missing_ok=True)
                    raise IOError(f"SHA-256 mismatch for {dest.name} (expected {expected_sha256}, got {actual})")
            partial.replace(dest)
            return dest
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            last_exc = exc
            if not resume:
                partial.unlink(missing_ok=True)
            if isinstance(exc, urllib.error.HTTPError) and exc.code in {401, 403, 404}:
                raise
            if attempt < retries:
                time.sleep(2 * (attempt + 1))

    assert last_exc is not None
    raise last_exc


def fetch_remote_sha256(url: str) -> str:
    if not url.startswith("https://"):
        return ""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=20) as resp:
            token = resp.read(256).decode("utf-8", "replace").strip().split()[0].lower()
            return token if re.fullmatch(r"[0-9a-f]{64}", token) else ""
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, IndexError):
        return ""


def resolve_cached_payload(name: str, catalog: dict[str, Any]) -> Path | None:
    spec = catalog["payloads"][name]
    primary = DOWNLOADS_DIR / spec["cache_path"]
    if primary.is_file():
        return primary
    for rel in spec.get("legacy_paths", []):
        legacy = DOWNLOADS_DIR / rel
        if legacy.is_file():
            return legacy
    return None


def _resolve_latest_github_asset(repo: str, pattern: str) -> tuple[str, str, str]:
    """Return (tag_name, asset_url, sha256_or_empty) for the latest stable GitHub release matching pattern."""
    rel = get_json(f"https://api.github.com/repos/{repo}/releases/latest")
    tag = str(rel.get("tag_name") or "")
    assets = rel.get("assets", [])
    matched = None
    sha_asset = None
    for a in assets:
        aname = str(a.get("name") or "")
        if aname.endswith(".sha256") and fnmatch(aname[: -len(".sha256")], pattern):
            sha_asset = a
        elif fnmatch(aname, pattern):
            matched = a
    if not matched:
        raise IOError(f"No release asset matching {pattern!r} found in {repo} ({tag or 'latest'}).")
    digest = str(matched.get("digest") or "")
    expected_sha = digest.split(":", 1)[1].lower() if digest.lower().startswith("sha256:") else ""
    if not expected_sha and sha_asset and sha_asset.get("browser_download_url"):
        expected_sha = fetch_remote_sha256(str(sha_asset["browser_download_url"]))
    return tag, str(matched["browser_download_url"]), expected_sha


def check_upstream_payload_status(name: str, catalog: dict[str, Any]) -> dict[str, Any]:
    """Compare local cached payload against latest stable GitHub release (read-only)."""
    spec = catalog["payloads"][name]
    repo = spec["repo"]
    cached = resolve_cached_payload(name, catalog)
    local_sha = sha256_file(cached) if cached else ""
    local_name = cached.name if cached else ""

    rel = get_json(f"https://api.github.com/repos/{repo}/releases/latest")
    latest_tag = str(rel.get("tag_name") or "")
    published_at = str(rel.get("published_at") or "")
    pattern = spec.get("asset_pattern") or Path(spec["cache_path"]).name
    asset_name = ""
    remote_sha = ""
    for a in rel.get("assets", []):
        aname = str(a.get("name") or "")
        if aname.endswith(".sha256"):
            continue
        if fnmatch(aname, pattern) or aname == Path(spec["cache_path"]).name:
            asset_name = aname
            digest = str(a.get("digest") or "")
            if digest.lower().startswith("sha256:"):
                remote_sha = digest.split(":", 1)[1].lower()
            break
    if not remote_sha and spec.get("pinned_sha256") and latest_tag == spec.get("pinned_tag"):
        remote_sha = str(spec["pinned_sha256"]).lower()

    if not cached:
        state = "not_cached"
    elif remote_sha and local_sha == remote_sha:
        state = "up_to_date"
    elif remote_sha and local_sha != remote_sha:
        state = "update_available"
    else:
        state = "unknown"

    return {
        "name": name,
        "label": spec["label"],
        "repo": repo,
        "pinned_tag": spec.get("pinned_tag", ""),
        "latest_tag": latest_tag,
        "published_at": published_at[:10],
        "asset_name": asset_name,
        "local_name": local_name,
        "local_sha": local_sha,
        "remote_sha": remote_sha,
        "state": state,
    }


def ensure_payload(
    name: str,
    catalog: dict[str, Any],
    update: bool = False,
    strict: bool = False,
    custom_path: Path | None = None,
) -> Path:
    """Resolve, download (atomically if needed), and validate a cataloged PS5 payload ELF."""
    spec = catalog["payloads"][name]
    label = spec["label"]

    if custom_path is not None:
        if not custom_path.is_file():
            raise FileNotFoundError(f"Specified {label} file not found: {custom_path}")
        ok, detail = verify_elf64_x86_64(custom_path)
        if not ok:
            raise ValueError(f"{label} failed validation: {detail}")
        return custom_path

    primary = DOWNLOADS_DIR / spec["cache_path"]
    existing = None if update else resolve_cached_payload(name, catalog)

    if name == "kstuff":
        pinned_sha = str(spec.get("pinned_sha256") or "").lower()
        target = existing or primary
        if update:
            with ui.spinner(f"Downloading latest {label} ({spec['repo']})..."):
                try:
                    if spec.get("asset_pattern"):
                        tag, dl_url, expected = _resolve_latest_github_asset(spec["repo"], spec["asset_pattern"])
                        download_atomic(dl_url, primary, expected_sha256=expected or None)
                        digest = expected or sha256_file(primary)
                        write_sidecar_sha256(primary, digest)
                        target = primary
                        ui.ok(f"Updated {label} ({tag})", f"{primary.name} · sha256 {digest[:16]}…")
                    else:
                        expected = fetch_remote_sha256(spec.get("sha256_url", "")) or pinned_sha
                        download_atomic(spec["url"], primary, expected_sha256=expected or None)
                        digest = expected or sha256_file(primary)
                        write_sidecar_sha256(primary, digest)
                        target = primary
                        ui.ok(f"Updated {label}", f"{primary.name} · sha256 {digest[:16]}…")
                except Exception as exc:
                    fallback_url = spec.get("fallback_url")
                    if not fallback_url:
                        raise
                    ui.warn("Primary Kstuff download failed — trying fallback", str(exc))
                    download_atomic(fallback_url, primary)
                    write_sidecar_sha256(primary, sha256_file(primary))
                    target = primary
        elif existing is None or (pinned_sha and not primary.is_file()):
            with ui.spinner(f"Downloading {label} ({spec.get('pinned_tag') or spec['repo']})..."):
                try:
                    expected = pinned_sha or fetch_remote_sha256(spec.get("sha256_url", ""))
                    download_atomic(spec["url"], primary, expected_sha256=expected or None)
                    digest = expected or sha256_file(primary)
                    write_sidecar_sha256(primary, digest)
                    target = primary
                except Exception as exc:
                    fallback_url = spec.get("fallback_url")
                    if existing is not None and existing.is_file():
                        ui.warn(f"Could not fetch {label} {spec.get('pinned_tag', '')} — using legacy cache", str(exc))
                        target = existing
                    elif fallback_url:
                        ui.warn("Primary Kstuff download failed — trying fallback", str(exc))
                        download_atomic(fallback_url, primary)
                        target = primary
                    else:
                        raise
            ui.ok(f"Ready: {label}", target.name)
        elif strict and pinned_sha:
            actual = sha256_file(target)
            sidecar = read_sidecar_sha256(target)
            if actual != pinned_sha and (not sidecar or actual != sidecar):
                raise IOError(f"Refusing unverified {label} under --strict-checksums.")

    elif name == "shadowmount":
        target = existing or primary
        pinned_sha = spec["pinned_sha256"].lower()
        if update:
            with ui.spinner(f"Downloading latest {label}..."):
                download_atomic(spec["latest_url"], primary)
                digest = sha256_file(primary)
                write_sidecar_sha256(primary, digest)
                target = primary
            ui.ok(f"Downloaded {primary.name}", f"sha256 {digest[:16]}…")
        elif existing is None:
            with ui.spinner(f"Downloading pinned {label} ({spec['pinned_tag']})..."):
                download_atomic(spec["pinned_url"], primary, expected_sha256=pinned_sha)
                target = primary
            ui.ok(f"Verified {label} {spec['pinned_tag']}")
        else:
            actual = sha256_file(target)
            sidecar = read_sidecar_sha256(target)
            if actual != pinned_sha and (not sidecar or actual != sidecar):
                ui.warn(
                    f"Local {label} checksum differs from pinned {spec['pinned_tag']}",
                    f"expected {pinned_sha[:16]}… · actual {actual[:16]}…",
                )
                if strict:
                    raise IOError(f"Refusing unverified {label} under --strict-checksums.")
                choice = ui.prompt(
                    f"[r]e-download pinned {spec['pinned_tag']}, [u]se local ELF, or [a]bort? [r/u/a] "
                ).lower()
                if choice == "r":
                    with ui.spinner(f"Downloading pinned {label} ({spec['pinned_tag']})..."):
                        download_atomic(spec["pinned_url"], primary, expected_sha256=pinned_sha)
                    target = primary
                elif choice != "u":
                    raise IOError(f"Aborted due to {label} checksum mismatch.")
    elif "url" in spec:
        target = existing or primary
        if update or existing is None:
            with ui.spinner(f"Downloading latest {label}..."):
                download_atomic(spec["url"], primary)
                digest = sha256_file(primary)
                write_sidecar_sha256(primary, digest)
                target = primary
            ui.ok(f"Cached {primary.name}", f"sha256 {digest[:16]}…")
        else:
            sidecar = read_sidecar_sha256(target)
            if sidecar:
                actual = sha256_file(target)
                if actual != sidecar:
                    msg = f"Cached {label} checksum changed (expected {sidecar[:12]}…, got {actual[:12]}…)"
                    if strict:
                        raise IOError(msg)
                    ui.warn(msg)
    else:
        raise KeyError(f"Unknown payload name: {name}")

    ok, detail = verify_elf64_x86_64(target)
    if not ok:
        raise ValueError(f"{label} failed ELF64 x86-64 validation ({target}): {detail}")
    return target
