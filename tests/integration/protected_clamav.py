"""Run one benign PNG through the actual gate on a disposable Linux runner."""
from __future__ import annotations

import os
import resource
import stat
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path

from sentinel.image_quarantine import (
    ScanVerdict, _protected, _published_definitions, _trusted_scanner,
    quarantine_image, scan_local,
)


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
    contracts = {
        'scanner': _protected(executable, stat.S_ISREG),
        'definitions': _published_definitions(database),
        'certificate directory': _protected(certs, stat.S_ISDIR),
        'certificate': _protected(certs / 'clamav.crt', stat.S_ISREG),
        'complete layout': _trusted_scanner(executable, database, certs),
    }
    for name, accepted in contracts.items():
        print(f'{name}: {"accepted" if accepted else "rejected"}', flush=True)
    if not all(contracts.values()):
        raise SystemExit('Managed scanner layout rejected before scanning')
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
