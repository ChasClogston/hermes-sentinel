"""Run one benign PNG through the actual gate on a disposable Linux runner."""
from __future__ import annotations

import os
import resource
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path

from sentinel.image_quarantine import ScanVerdict, quarantine_image, scan_local


def png_fixture() -> bytes:
    def chunk(kind, data):
        return (struct.pack("!I", len(data)) + kind + data
                + struct.pack("!I", zlib.crc32(kind + data)))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack("!IIBBBBB", 8, 8, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress((b"\x00" + b"\x26\x5e\x62" * 8) * 8))
        + chunk(b"IEND", b"")
    )


def main() -> None:
    executable, database, certs = map(Path, sys.argv[1:])
    if os.geteuid() == 0:
        raise SystemExit("Scanner consumer must run unprivileged")
    payload = png_fixture()
    with tempfile.TemporaryDirectory() as untrusted:
        if scan_local(payload, executable, Path(untrusted), certs) is not ScanVerdict.UNAVAILABLE:
            raise SystemExit("Unexpected verdict for unpublished definitions")
    started = time.monotonic()
    released = quarantine_image(
        [payload[:8], payload[8:]],
        scan=lambda data: scan_local(data, executable, database, certs),
    )
    if released != payload:
        raise SystemExit("Released bytes differ from fixture")
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(f"Protected real ClamAV verdict: CLEAN; {time.monotonic() - started:.3f}s; {peak} KiB peak RSS")


if __name__ == "__main__":
    main()
