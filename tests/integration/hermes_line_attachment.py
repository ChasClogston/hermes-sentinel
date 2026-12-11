"""Exercise the patched LINE adapter with a disposable cache and response fixtures."""
import asyncio
import os
import tempfile
import threading
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from gateway.config import PlatformConfig
from plugins.platforms.line import adapter as line
from protected_clamav import png_fixture
from sentinel import hermes_image_gate as gate
from sentinel.image_quarantine import DownloadKind, MAX_BYTES, QuarantineError, ScanVerdict


class LineAttachmentTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cache = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("gateway.platforms.base.get_document_cache_dir", return_value=self.cache))
        self.adapter = line.LineAdapter(PlatformConfig(enabled=True, extra={}))
        self.adapter._client = line._LineClient("fixture-token")
        self.adapter.handle_message = AsyncMock()
        self.status, self.headers, self.length = 200, {}, None
        self.chunks = [png_fixture()]
        self.requests = []
        self.enterContext(patch.object(self.adapter._client, "_session", side_effect=self.session))

    @asynccontextmanager
    async def session(self, timeout):
        self.assertEqual(timeout, 30)
        yield SimpleNamespace(get=self.response)

    @asynccontextmanager
    async def response(self, url, **kwargs):
        self.requests.append((url, kwargs))
        self.assertTrue(url.startswith("https://api-data.line.me/"))
        self.assertFalse(kwargs["allow_redirects"])
        self.assertFalse(kwargs["auto_decompress"])
        self.assertEqual(kwargs["headers"]["Accept-Encoding"], "identity")
        yield SimpleNamespace(
            status=self.status, headers=self.headers, content_length=self.length,
            content=SimpleNamespace(iter_chunked=self.stream),
        )

    async def stream(self, size):
        self.assertEqual(size, 65536)
        for chunk in self.chunks:
            yield chunk

    async def deliver(self):
        await self.adapter._handle_message_event({
            "type": "message",
            "source": {"type": "group", "groupId": "Cfixture", "userId": "Ufixture"},
            "message": {"type": "file", "id": "fixture", "fileName": "fixture.png"},
        })

    def assert_no_attachment(self):
        self.assertEqual(list(self.cache.iterdir()), [])
        for call in self.adapter.handle_message.await_args_list:
            self.assertEqual(call.args[0].media_urls, [])
            self.assertIn("attachment unavailable", call.args[0].text)

    async def check_clean(self, scan):
        def observe(payload):
            self.assertEqual(payload, png_fixture())
            self.assert_no_attachment()
            return scan(payload)

        with patch.object(gate, "_scan", side_effect=observe) as scanned:
            await self.deliver()
        scanned.assert_called_once()
        self.adapter.handle_message.assert_awaited_once()
        event = self.adapter.handle_message.await_args.args[0]
        self.assertEqual(len(event.media_urls), 1)
        self.assertEqual(Path(event.media_urls[0]).read_bytes(), png_fixture())

    async def test_clean_scans_before_actual_cache_and_gateway(self):
        await self.check_clean(lambda _: ScanVerdict.CLEAN)

    @unittest.skipUnless(os.environ.get("SENTINEL_CLAMSCAN"), "protected ClamAV not provisioned")
    async def test_clean_through_protected_clamav(self):
        self.assertNotEqual(os.geteuid(), 0)
        await self.check_clean(gate._scan)

    async def test_refused_responses_and_scans_never_forward_attachment(self):
        for verdict in (ScanVerdict.DETECTED, ScanVerdict.UNAVAILABLE):
            with patch.object(gate, "_scan", return_value=verdict):
                await self.deliver()
        with patch.object(gate, "_scan") as scan:
            self.length = MAX_BYTES + 1
            await self.deliver()
            self.length = None
            self.chunks = [bytes(MAX_BYTES), b"x"]
            await self.deliver()
            self.headers = {"Content-Encoding": "gzip"}
            await self.deliver()
            self.status = 302
            await self.deliver()
            scan.assert_not_called()
        self.assertEqual(len(self.requests), 6)
        self.assertEqual(self.adapter.handle_message.await_count, 6)
        self.assert_no_attachment()

    async def test_abandoned_attachment_holds_shared_slot_until_scan_exits(self):
        for cancel in (False, True):
            entered = asyncio.Event()
            release = threading.Event()
            loop = asyncio.get_running_loop()

            def scan(_):
                loop.call_soon_threadsafe(entered.set)
                release.wait(5)
                return ScanVerdict.CLEAN

            with self.subTest(cancel=cancel), patch.object(gate, "_scan", side_effect=scan), patch.object(
                gate, "_REQUEST_TIMEOUT", 5 if cancel else 0.25,
            ), patch.object(gate, "_WAIT_SECONDS", 0.03):
                task = asyncio.create_task(self.deliver())
                try:
                    await asyncio.wait_for(entered.wait(), 2)
                    if cancel:
                        task.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await task
                    else:
                        await task
                    for kind in (DownloadKind.IMAGE, DownloadKind.VIDEO):
                        with self.assertRaisesRegex(QuarantineError, "queue wait expired"):
                            await gate.verified_remote_media(AsyncMock(), kind=kind)
                    self.assert_no_attachment()
                finally:
                    release.set()
                async with asyncio.timeout(2):
                    while not gate._ADMISSION.acquire(blocking=False):
                        await asyncio.sleep(0.01)
                gate._ADMISSION.release()
        self.assertEqual(self.adapter.handle_message.await_count, 1)
        self.assert_no_attachment()

    async def test_cancel_during_cache_write_discards_clean_file(self):
        started, release = asyncio.Event(), asyncio.Event()
        real_cache = line.cache_document_from_bytes_async

        async def delayed_write(*args):
            started.set()
            await release.wait()
            return await real_cache(*args)

        with patch.object(gate, "_scan", return_value=ScanVerdict.CLEAN), patch.object(
            line, "cache_document_from_bytes_async", side_effect=delayed_write,
        ), patch.object(line, "_unlink_quietly", wraps=line._unlink_quietly) as cleanup:
            task = asyncio.create_task(self.deliver())
            try:
                await asyncio.wait_for(started.wait(), 2)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
            async with asyncio.timeout(2):
                while not cleanup.called:
                    await asyncio.sleep(0.01)
        self.adapter.handle_message.assert_not_called()
        self.assert_no_attachment()


if __name__ == "__main__":
    unittest.main()
