"""Shared remote image and video gate for the isolated Hermes proof."""
from __future__ import annotations

import asyncio
import os
from collections import deque
from collections.abc import Awaitable, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from threading import BoundedSemaphore, Lock

from .image_quarantine import DownloadKind, QuarantineError, ScanVerdict, quarantine_download, scan_local

_ADMISSION = BoundedSemaphore(1)
_WAITING: deque[object] = deque()
_WAIT_LOCK = Lock()
_WAIT_SECONDS = 15.0
_MAX_WAITERS = 1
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


async def _admit() -> None:
    with _WAIT_LOCK:
        if not _WAITING and _ADMISSION.acquire(blocking=False):
            return
        if len(_WAITING) >= _MAX_WAITERS:
            raise QuarantineError("Quarantine queue is full")
        ticket = object()
        _WAITING.append(ticket)
    try:
        async with asyncio.timeout(_WAIT_SECONDS):
            while True:
                with _WAIT_LOCK:
                    if _WAITING[0] is ticket and _ADMISSION.acquire(blocking=False):
                        return
                await asyncio.sleep(0.02)
    except TimeoutError:
        raise QuarantineError("Quarantine queue wait expired") from None
    finally:
        with _WAIT_LOCK:
            _WAITING.remove(ticket)


async def verified_remote_media(
    download: Callable[[], Awaitable[bytes]], *, kind: DownloadKind,
) -> bytes:
    """Hold admission from before HTTP I/O until the scanner actually exits."""
    worker: Future[bytes] | None = None
    admitted = False
    try:
        async with asyncio.timeout(_REQUEST_TIMEOUT):
            await _admit()
            admitted = True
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
        if admitted and worker is None:
            _ADMISSION.release()
        elif worker is not None:
            worker.add_done_callback(lambda _: _ADMISSION.release())
