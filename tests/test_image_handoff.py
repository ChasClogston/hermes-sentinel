import asyncio
import threading
import unittest
from unittest.mock import patch

from demo.image_handoff import ImageHandoffRehearsal
from sentinel.image_quarantine import MAX_BYTES, DownloadKind, QuarantineError, ScanVerdict


class ImageHandoffTests(unittest.IsolatedAsyncioTestCase):
    def harness(self, **kwargs):
        harness = ImageHandoffRehearsal(**kwargs)
        self.addAsyncCleanup(harness.close)
        return harness

    async def wait_for_pending(self, runner, size):
        async with asyncio.timeout(2):
            while len(runner._pending) != size:
                await asyncio.sleep(0.002)

    async def test_clean_bytes_only_then_cache_and_decode(self):
        runner = self.harness()
        order = []
        inspected = []

        def download():
            order.append("download")
            yield b"synthetic"
            yield b" image"

        def scan(payload):
            order.append("scan")
            self.assertEqual(payload, b"synthetic image")
            inspected.append(payload)
            return ScanVerdict.CLEAN

        def consume(payload):
            self.assertIs(payload, inspected[0])
            order.extend(("cache", "decode"))
            return "rendered"

        self.assertEqual(await runner.run(download, scan, consume), "rendered")
        self.assertEqual(order, ["download", "scan", "cache", "decode"])

    async def test_refused_scan_or_truncated_stream_never_consumed(self):
        runner = self.harness()
        cache = []
        for verdict in (ScanVerdict.DETECTED, ScanVerdict.UNAVAILABLE):
            with self.assertRaises(QuarantineError):
                await runner.run(lambda: [b"blocked"], lambda _: verdict, cache.append)

        def truncated():
            yield b"incomplete"
            raise OSError("private source identifier")

        with self.assertRaisesRegex(QuarantineError, "^Image download did not complete$"):
            await runner.run(truncated, lambda _: self.fail("scanned incomplete stream"), cache.append)
        self.assertEqual(cache, [])

    async def test_non_image_downloads_use_the_same_scan_and_release_boundary(self):
        runner = self.harness()
        for kind in (DownloadKind.VIDEO, DownloadKind.ATTACHMENT, DownloadKind.MCP_BINARY):
            with self.subTest(kind=kind):
                scanned = []

                def scan(payload):
                    scanned.append(payload)
                    return ScanVerdict.CLEAN

                delivered = await runner.run(
                    lambda: [b"ab", b"cd"], scan, lambda payload: payload, kind=kind, max_bytes=4,
                )
                self.assertEqual(delivered, b"abcd")
                self.assertIs(delivered, scanned[0])

                with self.assertRaisesRegex(QuarantineError, "exceeds quarantine size limit"):
                    await runner.run(
                        lambda: [b"ab", b"cde"], self.fail, self.fail, kind=kind, max_bytes=4,
                    )
                with self.assertRaisesRegex(QuarantineError, "scanner did not return a clean verdict"):
                    await runner.run(
                        lambda: [b"abcd"], lambda _: ScanVerdict.UNAVAILABLE, self.fail, kind=kind,
                    )

    async def test_configured_size_cannot_exceed_scanner_limit(self):
        runner = self.harness()
        with self.assertRaisesRegex(QuarantineError, "Invalid quarantine size limit"):
            await runner.run(
                self.fail, self.fail, self.fail, kind=DownloadKind.VIDEO, max_bytes=MAX_BYTES + 1,
            )

    async def test_canceled_scan_keeps_slot_until_exit_never_delivers(self):
        runner = self.harness()
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()
        output, requested = [], []

        def first_scan(_):
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(3):
                raise RuntimeError("fixture scan timed out")
            return ScanVerdict.CLEAN  # Late clean verdict must not be delivered.

        first = asyncio.create_task(runner.run(lambda: [b"first"], first_scan, output.append))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await first
            self.assertEqual(len(runner._pending), 1)

            def later():
                requested.append(True)
                return [b"second"]

            second = asyncio.create_task(runner.run(later, lambda _: ScanVerdict.CLEAN, output.append))
            await self.wait_for_pending(runner, 2)
            self.assertEqual(requested, [])
            self.assertEqual(output, [])
        finally:
            release.set()
        await asyncio.wait_for(second, 2)
        self.assertEqual(output, [b"second"])

    async def test_deadline_discards_a_late_clean_result(self):
        runner = self.harness(request_timeout=0.35)
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()
        output = []

        def scan(_):
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(3):
                raise RuntimeError("fixture scan timed out")
            return ScanVerdict.CLEAN

        pending = asyncio.create_task(runner.run(lambda: [b"late"], scan, output.append))
        try:
            await asyncio.wait_for(entered.wait(), 2)
            with self.assertRaisesRegex(QuarantineError, "deadline expired"):
                await pending
            self.assertEqual(len(runner._pending), 1)
            self.assertEqual(output, [])
        finally:
            release.set()
        await self.wait_for_pending(runner, 0)
        self.assertEqual(output, [])

    async def test_canceled_download_is_closed_and_not_scanned(self):
        runner = self.harness()
        loop = asyncio.get_running_loop()
        opened, closed = asyncio.Event(), asyncio.Event()
        unblock = threading.Event()
        inspected, consumed = [], []

        def download():
            try:
                yield b"first chunk"
                loop.call_soon_threadsafe(opened.set)
                if not unblock.wait(3):
                    raise RuntimeError("fixture download timed out")
                yield b"final chunk"
            finally:
                loop.call_soon_threadsafe(closed.set)

        def scan(payload):
            inspected.append(payload)
            return ScanVerdict.CLEAN

        task = asyncio.create_task(runner.run(download, scan, consumed.append))
        try:
            await asyncio.wait_for(opened.wait(), 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        finally:
            unblock.set()
        await asyncio.wait_for(closed.wait(), 2)
        await self.wait_for_pending(runner, 0)
        self.assertEqual(inspected, [])
        self.assertEqual(consumed, [])

    async def test_shutdown_after_worker_finishes_prevents_delivery(self):
        runner = self.harness()
        worker_done = asyncio.Event()
        original_worker_done = runner._worker_done
        original_shield = asyncio.shield
        consumed = []

        def mark_worker_done(future):
            original_worker_done(future)
            worker_done.set()

        async def await_worker_then_close(worker):
            self.assertIn(worker, runner._pending)
            approved = await original_shield(worker)
            await worker_done.wait()
            self.assertEqual(runner._pending, {})
            self.assertEqual(approved, b"already scanned")
            # Finish shutdown before releasing the clean result to run().
            await runner.close()
            return approved

        runner._worker_done = mark_worker_done
        with patch("demo.image_handoff.asyncio", wraps=asyncio) as handoff_asyncio:
            handoff_asyncio.shield.side_effect = await_worker_then_close
            with self.assertRaisesRegex(QuarantineError, "^Image handoff unavailable$"):
                await runner.run(lambda: [b"already scanned"], lambda _: ScanVerdict.CLEAN, consumed.append)
            handoff_asyncio.shield.assert_called_once()

        self.assertEqual(consumed, [])

    async def test_capacity_drops_fourth_before_worker_or_download(self):
        runner = self.harness()
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()

        def scan(_):
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(3):
                raise RuntimeError("fixture scan timed out")
            return ScanVerdict.CLEAN

        pending = [
            asyncio.create_task(runner.run(lambda: [b"queued"], scan, lambda value: value))
            for _ in range(3)
        ]
        try:
            await asyncio.wait_for(entered.wait(), 2)
            await self.wait_for_pending(runner, 3)
            with self.assertRaisesRegex(QuarantineError, "capacity is full"):
                await runner.run(lambda: self.fail("opened refused download"), scan, self.fail)
        finally:
            release.set()
            results = await asyncio.gather(*pending)
        self.assertEqual(results, [b"queued"] * 3)
