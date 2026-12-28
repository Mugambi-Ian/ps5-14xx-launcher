"""Repository paths, catalog loading, and persisted session state."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
HOST_ROOT = REPO_ROOT / "ps5-14xx-host"
HOST_JS = HOST_ROOT / "tools" / "host.js"
FILTERED_HOST_JS = Path(__file__).resolve().parent / "host_server.js"
HOST_CERT = HOST_ROOT / "certs" / "localhost.pem"
DOWNLOADS_DIR = HOST_ROOT / "downloads" / "ps5-homebrew"
CATALOG_PATH = REPO_ROOT / "config" / "catalog.json"

_CONFIG_BASE = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
STATE_PATH = _CONFIG_BASE / "ps5-14xx-host" / "state.json"


def load_catalog() -> dict[str, Any]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def load_state() -> dict[str, Any]:
    if not STATE_PATH.is_file():
        return {}
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(updates: dict[str, Any]) -> None:
    current = load_state()
    current.update({k: v for k, v in updates.items() if v is not None and v != ""})
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE_PATH.with_name(f"{STATE_PATH.name}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        tmp.replace(STATE_PATH)
    except OSError:
        pass
