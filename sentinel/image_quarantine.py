"""Draft local quarantine gate; not registered as a Hermes tool or hook."""
from __future__ import annotations

import math
import re
import stat
import subprocess
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from threading import Condition

MAX_BYTES = 8 * 1024 * 1024
_MAX_SIGNATURE_AGE_DAYS = 2


class ScanVerdict(Enum):
    CLEAN = "clean"
    DETECTED = "detected"
    UNAVAILABLE = "unavailable"


class QuarantineError(ValueError):
    """Safe to surface without URL, payload, or scanner response."""


class ScanQueue:
    """One active quarantine operation and a small, time-limited FIFO.

    A future runtime must place this before buffering and share a single queue
    across its callers. This is not a host-wide or cross-process limit.
    """

    def __init__(self, max_waiting: int = 2, wait_seconds: float = 15.0) -> None:
        if (type(max_waiting) is not int or not 0 <= max_waiting <= 2
                or not math.isfinite(wait_seconds) or not 0 <= wait_seconds <= 15):
            raise ValueError("Invalid quarantine queue limits")
        self._max_waiting = max_waiting
        self._wait_seconds = wait_seconds
        self._condition = Condition()
        self._active = False
        self._waiting: deque[object] = deque()

    @contextmanager
    def admit(self) -> Iterator[None]:
        with self._condition:
            if self._active or self._waiting:
                if len(self._waiting) >= self._max_waiting:
                    raise QuarantineError("Image quarantine queue is full")
                ticket = object()
                self._waiting.append(ticket)
                deadline = time.monotonic() + self._wait_seconds
                claimed = False
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise QuarantineError("Image quarantine queue wait expired")
                        if not self._active and self._waiting[0] is ticket:
                            self._waiting.popleft()
                            claimed = True
                            break
                        self._condition.wait(timeout=remaining)
                finally:
                    if not claimed:
                        self._waiting.remove(ticket)
                        self._condition.notify_all()
            self._active = True
        try:
            yield
        finally:
            with self._condition:
                self._active = False
                self._condition.notify_all()


_SCAN_QUEUE = ScanQueue()


def _protected(path: Path, kind: Callable[[int], bool]) -> bool:
    """Accept canonical, root-controlled paths on the isolated scanner host."""
    if not path.is_absolute() or ".." in path.parts:
        return False
    try:
        for component, check in [(path, kind), *((p, stat.S_ISDIR) for p in path.parents)]:
            info = component.lstat()
            if not check(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
    except OSError:
        return False
    return True


def _cvd_sidecar(database_file: Path) -> str:
    # The official CVD header stores the database version in its third field.
    # This binds the allowlisted sidecar name only; ClamAV verifies the content.
    with database_file.open("rb") as stream:
        header = stream.read(512)
    fields = header.split(b":", 3)
    if len(header) != 512 or len(fields) != 4 or fields[0] != b"ClamAV-VDB":
        raise ValueError("Invalid ClamAV database header")
    if not re.fullmatch(rb"[1-9][0-9]{0,9}", fields[2]):
        raise ValueError("Invalid ClamAV database version")
    return f"{database_file.stem}-{fields[2].decode('ascii')}.cvd.sign"


def _published_definitions(database: Path) -> bool:
    if not _protected(database, stat.S_ISDIR):
        return False
    try:
        files = {path.name: path for path in database.iterdir()}
        expected = set()
        for family in ("main", "daily", "bytecode"):
            options = [files[name] for ext in ("cvd", "cld") if (name := f"{family}.{ext}") in files]
            if not options and family == "bytecode":
                continue
            if len(options) != 1 or not _protected(options[0], stat.S_ISREG):
                return False
            definition = options[0]
            expected.add(definition.name)
            if definition.suffix == ".cvd":
                sidecar = _cvd_sidecar(definition)
                if sidecar not in files or not _protected(files[sidecar], stat.S_ISREG):
                    return False
                expected.add(sidecar)
        return set(files) == expected
    except (OSError, ValueError):
        return False


def _trusted_scanner(executable: Path, database: Path, certs: Path) -> bool:
    if executable.name != "clamscan" or not _protected(executable, stat.S_ISREG):
        return False
    if not _protected(certs, stat.S_ISDIR):
        return False
    try:
        # The pinned vendor package ships just this CVD trust anchor.
        if {p.name for p in certs.iterdir()} != {"clamav.crt"}:
            return False
    except OSError:
        return False
    return _protected(certs / "clamav.crt", stat.S_ISREG) and _published_definitions(database)


def scan_local(
    data: bytes, executable: Path, database: Path, certs: Path, timeout: float = 20.0,
) -> ScanVerdict:
    """Run a protected standalone scanner with published definitions and CA."""
    if not data or len(data) > MAX_BYTES or not 0 < timeout <= 30:
        return ScanVerdict.UNAVAILABLE
    if not _trusted_scanner(executable, database, certs):
        return ScanVerdict.UNAVAILABLE
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-scan-") as scratch:
            result = subprocess.run(
                [
                    str(executable), f"--database={database}", f"--cvdcertsdir={certs}",
                    f"--tempdir={scratch}",
                    f"--fail-if-cvd-older-than={_MAX_SIGNATURE_AGE_DAYS}",
                    "--alert-exceeds-max=yes", "--scan-image=yes",
                    "--max-filesize=8M", "--max-scansize=32M",
                    "--stdout", "--no-summary", "-",
                ],
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
                env={"LC_ALL": "C", "TMPDIR": scratch},
                cwd=scratch,
            )
    except (OSError, ValueError, subprocess.SubprocessError):
        return ScanVerdict.UNAVAILABLE
    lines = result.stdout.splitlines()
    if result.returncode == 1 and any(
        line.startswith(b"stdin: ") and line.endswith(b" FOUND") for line in lines
    ):
        return ScanVerdict.DETECTED
    # Require a positive, unambiguous verdict. A zero exit status alone is
    # insufficient, and warnings/errors must not be mistaken for release.
    if result.returncode == 0 and lines == [b"stdin: OK"] and not result.stderr:
        return ScanVerdict.CLEAN
    return ScanVerdict.UNAVAILABLE


def quarantine_image(
    chunks: Iterable[bytes],
    *,
    scan: Callable[[bytes], ScanVerdict],
    queue: ScanQueue = _SCAN_QUEUE,
) -> bytes:
    """Release only a bounded, immutable snapshot with an explicit clean scan."""
    with queue.admit():
        return _quarantine_one(chunks, scan)


def _quarantine_one(chunks: Iterable[bytes], scan: Callable[[bytes], ScanVerdict]) -> bytes:
    buffer = bytearray()
    try:
        for part in chunks:
            if not isinstance(part, bytes):
                raise QuarantineError("Invalid image download")
            if len(buffer) + len(part) > MAX_BYTES:
                raise QuarantineError("Image download exceeds quarantine size limit")
            buffer.extend(part)
    except QuarantineError:
        raise
    except Exception:
        raise QuarantineError("Image download did not complete") from None
    if not buffer:
        raise QuarantineError("Empty image download")
    snapshot = bytes(buffer)
    del buffer
    try:
        verdict = scan(snapshot)
    except Exception:
        raise QuarantineError("Image scanner unavailable") from None
    if verdict is ScanVerdict.DETECTED:
        raise QuarantineError("Image scanner detected a threat")
    if verdict is not ScanVerdict.CLEAN:
        raise QuarantineError("Image scanner did not return a clean verdict")
    return snapshot
