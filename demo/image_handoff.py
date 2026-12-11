"""Synthetic async download handoff, not a Hermes plugin or downloader."""
from __future__ import annotations

import asyncio
import math
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event
from typing import TypeVar

from sentinel.image_quarantine import (
    MAX_BYTES,
    DownloadKind,
    QuarantineError,
    ScanQueue,
    ScanVerdict,
    quarantine_download,
)

_Result = TypeVar("_Result")
_REQUEST_CAPACITY = 3  # One active scan and two waiters.


class ImageHandoffRehearsal:
    """Exercise the boundary using injected, bounded synthetic I/O only."""

    def __init__(self, request_timeout: float = 45.0) -> None:
        if not math.isfinite(request_timeout) or not 0 < request_timeout <= 60:
            raise ValueError("Invalid handoff deadline")
        self._timeout = request_timeout
        self._loop = asyncio.get_running_loop()
        self._executor = ThreadPoolExecutor(max_workers=_REQUEST_CAPACITY)
        self._queue = ScanQueue()
        self._pending: dict[asyncio.Future[bytes], Event] = {}
        self._closed = False

    def _worker_done(self, future: asyncio.Future[bytes]) -> None:
        # Release capacity only when the underlying worker actually finishes,
        # not when a caller drops its await. Observe errors from abandoned work.
        self._pending.pop(future, None)
        if not future.cancelled():
            future.exception()

    async def run(
        self, download: Callable[[], Iterable[bytes]],
        scan: Callable[[bytes], ScanVerdict],
        consume: Callable[[bytes], _Result],
        *,
        kind: DownloadKind = DownloadKind.IMAGE,
        max_bytes: int = MAX_BYTES,
    ) -> _Result:
        if asyncio.get_running_loop() is not self._loop or self._closed:
            raise QuarantineError("Image handoff unavailable")
        if len(self._pending) >= _REQUEST_CAPACITY:
            raise QuarantineError("Image handoff capacity is full")

        abandon = Event()
        deadline = self._loop.time() + self._timeout

        def check() -> None:
            if abandon.is_set():
                raise QuarantineError("Image handoff abandoned")

        def chunks():
            check()
            stream = iter(download())
            try:
                while True:
                    check()
                    try:
                        part = next(stream)
                    except StopIteration:
                        return
                    check()
                    yield part
            finally:
                close = getattr(stream, "close", None)
                if close is not None:
                    close()

        def guarded_scan(payload: bytes) -> ScanVerdict:
            check()
            verdict = scan(payload)
            check()
            return verdict

        def stage() -> bytes:
            with closing(chunks()) as source:
                return quarantine_download(
                    source, kind=kind, scan=guarded_scan, max_bytes=max_bytes, queue=self._queue,
                )

        worker = self._loop.run_in_executor(self._executor, stage)
        self._pending[worker] = abandon
        worker.add_done_callback(self._worker_done)
        try:
            async with asyncio.timeout_at(deadline):
                approved = await asyncio.shield(worker)
            if self._loop.time() >= deadline:
                raise TimeoutError
        except asyncio.CancelledError:
            abandon.set()
            raise
        except TimeoutError:
            abandon.set()
            raise QuarantineError("Image handoff deadline expired") from None
        finally:
            # An already-finished future can return without giving its done
            # callback a turn. Free that slot before another immediate call.
            if worker.done():
                self._pending.pop(worker, None)
        # A finished worker may already have left _pending when close()
        # marks requests abandoned. Shutdown still forbids delivery.
        if self._closed:
            raise QuarantineError("Image handoff unavailable")
        if abandon.is_set():
            raise QuarantineError("Image handoff abandoned")
        # The simulated cache/decoder sees bytes only here, on the awaiting
        # caller. A canceled worker cannot publish a result independently.
        return consume(approved)

    async def close(self) -> None:
        if asyncio.get_running_loop() is not self._loop:
            raise RuntimeError("Close the rehearsal on its original event loop")
        self._closed = True
        for pending in self._pending.values():
            pending.set()
        try:
            await asyncio.gather(
                *(asyncio.shield(future) for future in self._pending),
                return_exceptions=True,
            )
        finally:
            self._executor.shutdown(wait=False)
