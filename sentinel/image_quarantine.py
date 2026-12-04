"""Draft local quarantine gate; not registered as a Hermes tool or hook."""
from __future__ import annotations

import os
import socket
import struct
import tempfile
import time
from collections.abc import Callable, Iterable
from enum import Enum
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
_CHUNK_SIZE = 64 * 1024


class ScanVerdict(Enum):
    CLEAN = "clean"
    DETECTED = "detected"
    UNAVAILABLE = "unavailable"


class QuarantineError(ValueError):
    """Safe to surface without URL, payload, or scanner response."""


def scan_local(data: bytes, address: Path, timeout: float = 8.0) -> ScanVerdict:
    """Accept only a complete verdict from a configured local clamd Unix socket."""
    if not data or len(data) > MAX_BYTES or not address.is_absolute():
        return ScanVerdict.UNAVAILABLE
    if not 0 < timeout <= 30:
        return ScanVerdict.UNAVAILABLE
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            def refresh_timeout() -> None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                conn.settimeout(remaining)

            refresh_timeout()
            conn.connect(os.fspath(address))
            refresh_timeout()
            conn.sendall(b"zINSTREAM\0")
            view = memoryview(data)
            for offset in range(0, len(view), _CHUNK_SIZE):
                part = view[offset:offset + _CHUNK_SIZE]
                refresh_timeout()
                conn.sendall(struct.pack("!I", len(part)))
                refresh_timeout()
                conn.sendall(part)
            refresh_timeout()
            conn.sendall(b"\0" * 4)
            response = bytearray()
            while len(response) < 1024:
                refresh_timeout()
                part = conn.recv(1024 - len(response))
                if not part:
                    break
                response.extend(part)
                if b"\0" in response:
                    break
    except (OSError, ValueError):
        return ScanVerdict.UNAVAILABLE
    if response == b"stream: OK\0":
        return ScanVerdict.CLEAN
    if response.startswith(b"stream: ") and response.endswith(b" FOUND\0") and response.count(0) == 1:
        return ScanVerdict.DETECTED
    return ScanVerdict.UNAVAILABLE


def quarantine_image(
    chunks: Iterable[bytes],
    *,
    scan: Callable[[bytes], ScanVerdict],
) -> bytes:
    """Stage bounded raw bytes privately; release only the exact scanned snapshot.

    Callers must enforce fetch destination/time bounds and run the normal,
    resource-bounded image decoder on the returned bytes, never on the source.
    This gate deletes staged data on all paths and exposes no staging path.
    """
    with tempfile.TemporaryDirectory(prefix="sentinel-image-") as staging:
        with (Path(staging) / "payload").open("xb") as pending:
            total = 0
            for part in chunks:
                if not isinstance(part, bytes):
                    raise QuarantineError("Invalid image download")
                total += len(part)
                if total > MAX_BYTES:
                    raise QuarantineError("Image download exceeds quarantine size limit")
                pending.write(part)
        if not total:
            raise QuarantineError("Empty image download")
        with (Path(staging) / "payload").open("rb") as pending:
            snapshot = pending.read(MAX_BYTES + 1)
        if len(snapshot) != total:
            raise QuarantineError("Invalid quarantine snapshot")
        try:
            verdict = scan(snapshot)
        except Exception:
            raise QuarantineError("Image scanner unavailable") from None
        if verdict is ScanVerdict.DETECTED:
            raise QuarantineError("Image scanner detected a threat")
        if verdict is not ScanVerdict.CLEAN:
            raise QuarantineError("Image scanner did not return a clean verdict")
        return snapshot
