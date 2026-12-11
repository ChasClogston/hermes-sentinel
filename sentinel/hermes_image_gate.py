"""Shared remote image and video gate for the isolated Hermes proof."""
from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from threading import BoundedSemaphore

from .image_quarantine import DownloadKind, QuarantineError, ScanVerdict, quarantine_download, scan_local

_ADMISSION = BoundedSemaphore(1)
_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinel-vision-scan")
_REQUEST_TIMEOUT = 45.0


def _scan(payload: bytes) -> ScanVerdict:
    return scan_local(
        payload,
        Path(os.environ.get("SENTINEL_CLAMSCAN", "")),
        Path(os.environ.get("SENTINEL_CLAMAV_DATABASE", "")),
        Path(os.environ.get("SENTINEL_CLAMAV_CERTS", "")),
    )


async def verified_remote_image(download: Callable[[], Awaitable[bytes]]) -> bytes:
    return await verified_remote_media(download, kind=DownloadKind.IMAGE)


async def verified_remote_media(
    download: Callable[[], Awaitable[bytes]], *, kind: DownloadKind,
) -> bytes:
    """Hold admission from before HTTP I/O until the scanner actually exits."""
    if not _ADMISSION.acquire(blocking=False):
        raise QuarantineError(f"{kind.value.capitalize()} quarantine is busy")
    worker: Future[bytes] | None = None
    try:
        async with asyncio.timeout(_REQUEST_TIMEOUT):
            payload = await download()
            worker = _EXECUTOR.submit(quarantine_download, (payload,), kind=kind, scan=_scan)
            pending = asyncio.wrap_future(worker)
            # An abandoned caller must not publish a late verdict. Observe any
            # late exception while letting the bounded scanner exit normally.
            pending.add_done_callback(lambda result: result.exception() if not result.cancelled() else None)
            return await asyncio.shield(pending)
    except TimeoutError:
        raise QuarantineError(f"{kind.value.capitalize()} quarantine deadline expired") from None
    finally:
        if worker is None:
            _ADMISSION.release()
        else:
            worker.add_done_callback(lambda _: _ADMISSION.release())
