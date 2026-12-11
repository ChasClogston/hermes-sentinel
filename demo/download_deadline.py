"""Synthetic deadline rehearsal; no network, Hermes, or live file consumers."""

import asyncio
import math
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.image_quarantine import QuarantineError

_MAX_BYTES = 8 * 1024 * 1024


class RetryableFixtureError(Exception):
    """The synthetic transport modeled a recoverable interruption."""


class _DownloadRefusal(QuarantineError):
    """A rehearsal-generated error with an already safe message."""


class DownloadDeadlineRehearsal:
    """One isolated slot, shared by download staging and the synthetic handoff."""

    def __init__(self, handoff, staging_root: Path):
        self._handoff = handoff
        self._staging_root = staging_root
        self._active = False

    async def run(self, open_attempt, scan, consume, *, download_seconds: float):
        """open_attempt(deadline) yields an async stream in an async context."""
        if not math.isfinite(download_seconds) or download_seconds <= 0:
            raise ValueError("Invalid download deadline")
        if self._active:
            raise QuarantineError("Rehearsal slot is occupied")
        self._active = True
        try:
            payload = await self._download(open_attempt, download_seconds)
            return await self._handoff.run(lambda: [payload], scan, consume)
        finally:
            self._active = False

    async def _download(self, open_attempt, seconds):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + seconds
        budget = asyncio.timeout_at(deadline)
        payload = None
        try:
            async with budget:
                for _ in range(2):
                    if loop.time() >= deadline:
                        raise TimeoutError
                    # Use a separate, private staging directory per attempt.
                    # The context cleans up on timeout and task cancellation too.
                    with TemporaryDirectory(dir=self._staging_root) as folder:
                        partial = Path(folder) / "partial"
                        try:
                            with partial.open("xb") as handle:
                                total = 0
                                async with open_attempt(deadline) as chunks:
                                    async for chunk in chunks:
                                        total += len(chunk)
                                        if total > _MAX_BYTES:
                                            raise _DownloadRefusal("Image exceeds rehearsal byte cap")
                                        handle.write(chunk)
                            if loop.time() >= deadline:
                                raise TimeoutError
                            payload = partial.read_bytes()
                        except RetryableFixtureError:
                            continue
                    break
                else:
                    raise _DownloadRefusal("Image download did not complete")
            if budget.expired() or loop.time() >= deadline:
                raise TimeoutError
        except TimeoutError:
            message = "Image download deadline expired"
        except _DownloadRefusal:
            raise
        except Exception:
            # Do not expose exception text or chain details from a source.
            # CancelledError is not an Exception and still propagates.
            message = "Image download did not complete"
        else:
            assert payload is not None
            return payload
        raise QuarantineError(message)
