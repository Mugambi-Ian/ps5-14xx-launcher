"""ELF64 x86-64 validation and PS5 elfldr TCP protocol transport."""

from __future__ import annotations

from pathlib import Path
import socket
import struct
import time


def verify_elf64_x86_64(path: Path) -> tuple[bool, str]:
    """Validate that path is a 64-bit little-endian x86-64 ELF executable."""
    try:
        stat = path.stat()
    except OSError as exc:
        return False, f"cannot read file: {exc}"
    if not path.is_file() or stat.st_size < 64:
        return False, "file is missing or smaller than an ELF64 header (64 bytes)"
    try:
        with path.open("rb") as f:
            hdr = f.read(20)
    except OSError as exc:
        return False, f"read error: {exc}"
    if len(hdr) < 20:
        return False, "truncated ELF header"
    magic = hdr[:4]
    elf_class = hdr[4]
    endian = hdr[5]
    machine = struct.unpack_from("<H", hdr, 18)[0]
    if magic != b"\x7fELF" or elf_class != 2 or endian != 1 or machine != 0x3E:
        return (
            False,
            f"invalid PS5 ELF header (magic={magic.hex()} class={elf_class} endian={endian} machine=0x{machine:x})",
        )
    return True, f"valid ELF64 x86-64 ({stat.st_size} bytes)"


def send_elf(
    path: Path,
    host: str,
    port: int,
    connect_timeout: float = 15.0,
    write_timeout: float = 45.0,
    eof_wait: float = 6.0,
    retries: int = 2,
    retry_delay: float = 3.0,
) -> tuple[int, str, bool]:
    """Stream an ELF payload to PS5 elfldr, send TCP FIN (SHUT_WR), and read response.

    Retries transient timeouts/resets (for example while elfldr is finishing an earlier
    Payload Manager HTTP fetch right after a cold-boot exploit).

    Returns (bytes_sent, response_text, closed_by_peer).
    """
    ok, detail = verify_elf64_x86_64(path)
    if not ok:
        raise ValueError(f"{path.name}: {detail}")

    data = path.read_bytes()
    last_exc: Exception | None = None

    for attempt in range(max(0, retries) + 1):
        received = bytearray()
        closed_by_peer = False
        try:
            with socket.create_connection((host, port), timeout=connect_timeout) as sock:
                sock.settimeout(write_timeout)
                sock.sendall(data)
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(eof_wait)
                while True:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        closed_by_peer = True
                        break
                    received.extend(chunk)
            return len(data), received.decode("utf-8", "replace").strip(), closed_by_peer
        except (TimeoutError, socket.timeout, ConnectionResetError, BrokenPipeError) as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(retry_delay * (attempt + 1))

    assert last_exc is not None
    raise last_exc
