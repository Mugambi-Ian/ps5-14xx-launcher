"""Shared payload selection parsing and resolution for host, autoloader, and payload commands."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .downloads import ensure_payload
from .elfldr import verify_elf64_x86_64


DEFAULT_HOST_PAYLOADS: tuple[str, ...] = (
    "nanodns",
    "kstuff",
    "nexhen",
    "shadowmount",
    "autoloader",
)

DEFAULT_AUTOLOAD_PAYLOADS: tuple[str, ...] = (
    "nanodns",
    "kstuff",
    "nexhen",
    "shadowmount",
)

PAYLOAD_ALIASES: dict[str, str] = {
    "nanodns": "nanodns",
    "nano-dns": "nanodns",
    "kstuff": "kstuff",
    "kstuff-ng": "kstuff",
    "kstuff-14xx": "kstuff",
    "nexhen": "nexhen",
    "shadowmount": "shadowmount",
    "shadowmountplus": "shadowmount",
    "smp": "shadowmount",
    "sm+": "shadowmount",
    "autoloader": "autoloader",
    "elnino": "autoloader",
    "elnino-autoloader": "autoloader",
}

NANODNS_DELAY_MS = 1000
NEXHEN_DELAY_MS = 5000
CUSTOM_ELF_DELAY_MS = 1500


@dataclass(frozen=True)
class PayloadSpec:
    """A parsed payload token: either a catalog key or a local .elf path."""

    kind: str  # "catalog" or "file"
    value: str  # canonical catalog name or raw path string

    @property
    def label(self) -> str:
        return self.value if self.kind == "catalog" else Path(self.value).name


@dataclass(frozen=True)
class ResolvedPayload:
    """A validated payload ready to send or stage."""

    name: str  # catalog key (e.g. "kstuff") or "custom"
    label: str  # human-readable display name
    path: Path
    delay_ms: int


def _split_tokens(raw_values: list[str] | None) -> list[str]:
    tokens: list[str] = []
    if not raw_values:
        return tokens
    for item in raw_values:
        for part in str(item).split(","):
            tok = part.strip()
            if tok:
                tokens.append(tok)
    return tokens


def normalize_payload_token(token: str, catalog: dict[str, Any]) -> PayloadSpec:
    """Resolve a single token to either a catalog payload name or a local .elf path."""
    raw = token.strip()
    if not raw:
        raise ValueError("Empty payload name.")

    lowered = raw.lower()
    canonical = PAYLOAD_ALIASES.get(lowered, lowered)
    if canonical in catalog["payloads"]:
        return PayloadSpec(kind="catalog", value=canonical)

    path = Path(raw).expanduser()
    if path.is_file():
        return PayloadSpec(kind="file", value=str(path))

    # Give a clear error distinguishing missing file paths from unknown payload names.
    if "/" in raw or "\\" in raw or lowered.endswith(".elf"):
        raise ValueError(f"Payload file not found: {raw}")

    valid = ", ".join(catalog["payloads"].keys())
    raise ValueError(
        f"Unknown payload {raw!r}. Choose from: {valid}, 'all', 'none', or pass a local .elf file path."
    )


def parse_payload_selection(
    raw_values: list[str] | None,
    catalog: dict[str, Any],
    *,
    default_names: tuple[str, ...],
    skip_names: set[str] | None = None,
    disallow_names: set[str] | None = None,
    allow_none: bool = True,
) -> list[PayloadSpec]:
    """Parse `-p/--payloads` values (repeatable / comma-separated) with defaults, aliases, and skips."""
    skip = {s.lower() for s in (skip_names or set())}
    disallowed = {s.lower() for s in (disallow_names or set())}
    tokens = _split_tokens(raw_values)

    if not tokens:
        specs = [PayloadSpec(kind="catalog", value=name) for name in default_names if name not in skip]
        return specs

    expanded: list[PayloadSpec] = []
    seen_keys: set[str] = set()

    for tok in tokens:
        low = tok.lower()
        if low == "none":
            if len(tokens) > 1:
                raise ValueError("'none' cannot be combined with other payloads.")
            if not allow_none:
                raise ValueError("At least one payload must be specified.")
            return []
        if low == "all":
            for name in default_names:
                if name in skip or name in seen_keys:
                    continue
                seen_keys.add(name)
                expanded.append(PayloadSpec(kind="catalog", value=name))
            continue

        spec = normalize_payload_token(tok, catalog)
        if spec.kind == "catalog":
            if spec.value in disallowed:
                raise ValueError(f"Payload {spec.value!r} cannot be used with this command.")
            if spec.value in skip:
                continue
            dedup_key = f"catalog:{spec.value}"
        else:
            dedup_key = f"file:{Path(spec.value).resolve()}"

        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        expanded.append(spec)

    if not expanded and not allow_none:
        raise ValueError("No payloads selected after applying filters.")
    return expanded


def default_delay_ms_for(name: str, kstuff_delay: int = 7) -> int:
    if name == "nanodns":
        return NANODNS_DELAY_MS
    if name == "kstuff":
        return max(0, int(kstuff_delay)) * 1000
    if name == "nexhen":
        return NEXHEN_DELAY_MS
    if name == "shadowmount":
        return CUSTOM_ELF_DELAY_MS
    return CUSTOM_ELF_DELAY_MS


def resolve_payload_specs(
    specs: list[PayloadSpec],
    catalog: dict[str, Any],
    *,
    kstuff_delay: int = 7,
    update_payloads: bool = False,
    strict_checksums: bool = False,
    custom_overrides: dict[str, Path | None] | None = None,
) -> list[ResolvedPayload]:
    """Download/locate and ELF64-validate every selected payload in order."""
    overrides = custom_overrides or {}
    resolved: list[ResolvedPayload] = []
    for spec in specs:
        if spec.kind == "catalog":
            name = spec.value
            path = ensure_payload(
                name,
                catalog,
                update=update_payloads,
                strict=strict_checksums,
                custom_path=overrides.get(name),
            )
            label = str(catalog["payloads"][name]["label"])
            delay_ms = default_delay_ms_for(name, kstuff_delay=kstuff_delay)
            resolved.append(ResolvedPayload(name=name, label=label, path=path, delay_ms=delay_ms))
        else:
            elf_path = Path(spec.value)
            ok, detail = verify_elf64_x86_64(elf_path)
            if not ok:
                raise ValueError(f"{elf_path}: {detail}")
            resolved.append(
                ResolvedPayload(
                    name="custom",
                    label=elf_path.name,
                    path=elf_path,
                    delay_ms=CUSTOM_ELF_DELAY_MS,
                )
            )
    return resolved


def format_payload_sequence(specs: list[PayloadSpec]) -> str:
    return " -> ".join(s.label for s in specs) if specs else "(none)"


def find_payload_order_warnings(specs: list[PayloadSpec]) -> list[str]:
    """Return kernel-panic / stability warnings for risky payload ordering."""
    warnings: list[str] = []
    positions = {
        s.value: idx
        for idx, s in enumerate(specs)
        if s.kind == "catalog"
    }
    if "kstuff" in positions:
        k_idx = positions["kstuff"]
        for risky in ("nexhen", "shadowmount"):
            if risky in positions and positions[risky] < k_idx:
                warnings.append(
                    f"Loading {risky} before kstuff can hang/panic SceShellCore hooks; put kstuff before {risky}."
                )
    return warnings
