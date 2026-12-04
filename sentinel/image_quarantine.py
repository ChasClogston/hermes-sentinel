"""Draft local quarantine gate; not registered as a Hermes tool or hook."""
from __future__ import annotations

import stat
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from enum import Enum
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
_MAX_SIGNATURE_AGE_DAYS = 2


class ScanVerdict(Enum):
    CLEAN = "clean"
    DETECTED = "detected"
    UNAVAILABLE = "unavailable"


class QuarantineError(ValueError):
    """Safe to surface without URL, payload, or scanner response."""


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


def _trusted_scanner(executable: Path, database: Path) -> bool:
    # Require a verified executable and published definitions; staging/update
    # directories writable by the agent are not eligible.
    if executable.name != "clamscan" or not _protected(executable, stat.S_ISREG):
        return False
    if not _protected(database, stat.S_ISDIR):
        return False
    try:
        files = list(database.iterdir())
        allowed = {f"{stem}.{ext}" for stem in ("main", "daily", "bytecode") for ext in ("cvd", "cld")}
        stems = {path.stem for path in files}
        return (
            len(stems) == len(files)
            and {"main", "daily"} <= stems
            and all(path.name in allowed and _protected(path, stat.S_ISREG) for path in files)
        )
    except OSError:
        return False


def scan_local(data: bytes, executable: Path, database: Path, timeout: float = 20.0) -> ScanVerdict:
    """Run the trusted standalone scanner, not an unverified local daemon."""
    if not data or len(data) > MAX_BYTES or not 0 < timeout <= 30:
        return ScanVerdict.UNAVAILABLE
    if not _trusted_scanner(executable, database):
        return ScanVerdict.UNAVAILABLE
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-scan-") as scratch:
            result = subprocess.run(
                [
                    str(executable), f"--database={database}", f"--tempdir={scratch}",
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
) -> bytes:
    """Release only a bounded, immutable snapshot with an explicit clean scan."""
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
