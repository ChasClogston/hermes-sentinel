import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from demo.download_deadline import DownloadDeadlineRehearsal, RetryableFixtureError
from demo.image_handoff import ImageHandoffRehearsal
from sentinel.image_quarantine import QuarantineError, ScanVerdict


class DownloadDeadlineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def rehearsal(self):
        handoff = ImageHandoffRehearsal()
        self.addAsyncCleanup(handoff.close)
        return DownloadDeadlineRehearsal(handoff, self.root)

    async def test_retry_uses_original_deadline_and_only_passes_complete_bytes(self):
        rehearsal = self.rehearsal()
        deadlines, inspected, delivered = [], [], []

        @asynccontextmanager
        async def open_attempt(deadline):
            deadlines.append(deadline)

            async def body():
                if len(deadlines) == 1:
                    yield b"discard this partial"
                    raise RetryableFixtureError()
                self.assertEqual(len(list(self.root.glob("*/partial"))), 1)
                yield b"complete "
                yield b"synthetic image"

            yield body()

        def scan(payload):
            inspected.append(payload)
            return ScanVerdict.CLEAN

        await rehearsal.run(open_attempt, scan, delivered.append, download_seconds=2)
        self.assertEqual(len(deadlines), 2)
        self.assertEqual(deadlines[0], deadlines[1])
        self.assertEqual(inspected, [b"complete synthetic image"])
        self.assertEqual(delivered, inspected)
        self.assertEqual(list(self.root.iterdir()), [])

    async def test_deadline_stops_second_attempt_without_handoff(self):
        rehearsal = self.rehearsal()
        deadlines, closed = [], []

        @asynccontextmanager
        async def open_attempt(deadline):
            deadlines.append(deadline)
            number = len(deadlines)

            async def body():
                yield b"incomplete synthetic image"
                if number == 1:
                    raise RetryableFixtureError()
                await asyncio.Event().wait()

            try:
                yield body()
            finally:
                closed.append(number)

        with self.assertRaisesRegex(QuarantineError, "^Image download deadline expired$"):
            await asyncio.wait_for(
                rehearsal.run(open_attempt, self.fail, self.fail, download_seconds=0.3), 3
            )
        self.assertEqual(len(deadlines), 2)
        self.assertEqual(deadlines[0], deadlines[1])
        self.assertEqual(closed, [1, 2])
        self.assertEqual(list(self.root.iterdir()), [])

    async def test_cancel_cleans_staging_and_frees_slot_for_next_scan(self):
        rehearsal = self.rehearsal()
        partial_written, closed = asyncio.Event(), asyncio.Event()
        inspected, delivered = [], []

        @asynccontextmanager
        async def paused(_):
            async def body():
                yield b"incomplete synthetic image"
                partial_written.set()
                await asyncio.Event().wait()

            try:
                yield body()
            finally:
                closed.set()

        @asynccontextmanager
        async def complete(_):
            async def body():
                yield b"next synthetic image"

            yield body()

        def scan(payload):
            inspected.append(payload)
            return ScanVerdict.CLEAN

        task = asyncio.create_task(rehearsal.run(paused, scan, delivered.append, download_seconds=10))
        try:
            await asyncio.wait_for(partial_written.wait(), 2)
            self.assertEqual(len(list(self.root.glob("*/partial"))), 1)
            with self.assertRaisesRegex(QuarantineError, "slot is occupied"):
                await rehearsal.run(complete, scan, delivered.append, download_seconds=2)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        self.assertTrue(closed.is_set())
        self.assertEqual(inspected, [])
        self.assertEqual(delivered, [])
        self.assertEqual(list(self.root.iterdir()), [])

        await rehearsal.run(complete, scan, delivered.append, download_seconds=2)
        self.assertEqual(inspected, [b"next synthetic image"])
        self.assertEqual(delivered, inspected)
        self.assertEqual(list(self.root.iterdir()), [])

    async def test_unexpected_errors_do_not_publish_source_details(self):
        rehearsal = self.rehearsal()
        marker = "synthetic request detail, not for the caller"

        for error_type, message in (
            (OSError, "Image download did not complete"),
            (QuarantineError, "Image download did not complete"),
            (TimeoutError, "Image download deadline expired"),
        ):
            with self.subTest(error_type=error_type.__name__):
                attempts = []

                @asynccontextmanager
                async def broken_source(deadline):
                    attempts.append(deadline)

                    async def body():
                        yield b"incomplete synthetic image"
                        raise error_type(marker)

                    yield body()

                with self.assertRaisesRegex(QuarantineError, f"^{message}$") as raised:
                    await rehearsal.run(broken_source, self.fail, self.fail, download_seconds=2)
                self.assertIsNone(raised.exception.__context__)
                self.assertEqual(len(attempts), 1)
                self.assertEqual(list(self.root.iterdir()), [])
