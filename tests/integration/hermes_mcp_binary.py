"""Exercise binary rendering in the isolated, patched Hermes checkout."""
import asyncio
import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as Block
from unittest.mock import patch

from protected_clamav import png_fixture
from sentinel import hermes_image_gate as gate
from sentinel.image_quarantine import DownloadKind, MAX_BYTES, ScanVerdict
from tools import mcp_tool_content as content
from tools import mcp_tool_handlers as handlers


class MCPBinaryTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cache = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("gateway.platforms.base.get_document_cache_dir", return_value=self.cache))
        self.encoded = base64.b64encode(png_fixture()).decode()

    def resource(self, blob=None):
        return Block(blob=self.encoded if blob is None else blob, uri="fixture://test.png", mimeType="image/png")

    async def test_all_binary_routes_scan_before_cache(self):
        blocks = [Block(type="image", data=self.encoded, mimeType="image/png"),
                  Block(type="audio", data=self.encoded, mimeType="audio/wav"),
                  Block(type="resource", resource=self.resource())]
        order = []

        def scan(payload):
            self.assertEqual(payload, png_fixture())
            order.append("scan")
            return ScanVerdict.CLEAN

        def write(writer, what, label, payload, *args, **kwargs):
            self.assertEqual(payload, png_fixture())
            order.append(writer)
            return "/fixture/cache", ""

        with patch.object(gate, "_scan", side_effect=scan), patch.object(content, "_write_block_cache", side_effect=write):
            await handlers._render_call_tool_result(Block(content=blocks), "fixture")
        self.assertEqual(order, ["scan", "cache_image_from_bytes", "scan", "cache_audio_from_bytes",
                                 "scan", "cache_document_from_bytes"])

    async def test_oversize_invalid_or_refused_are_visible_without_writes(self):
        with patch.object(gate, "_scan", return_value=ScanVerdict.DETECTED) as scanner:
            for blob in ("A" * (4 * ((MAX_BYTES + 2) // 3) + 4), "%%%", self.encoded):
                result = await handlers._render_read_resource(Block(contents=[self.resource(blob)]), "fixture")
                self.assertIn("MCP binary attachment refused", result["result"])
        scanner.assert_called_once()
        self.assertEqual(list(self.cache.iterdir()), [])

    async def test_shared_queue_admits_one_waiter_and_reports_full(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def hold_download():
            entered.set()
            await release.wait()
            return png_fixture()

        async def render():
            return (await handlers._render_read_resource(Block(contents=[self.resource()]), "fixture"))["result"]

        with patch.object(gate, "_scan", return_value=ScanVerdict.CLEAN):
            active = asyncio.create_task(gate.verified_remote_media(hold_download, kind=DownloadKind.ATTACHMENT))
            await entered.wait()
            first = asyncio.create_task(render())
            try:
                async with asyncio.timeout(1):
                    while len(gate._WAITING) != 1:
                        await asyncio.sleep(0.01)
                self.assertIn("queue is full", await render())
                release.set()
                await active
                self.assertIn("MCP resource saved", await first)
            finally:
                release.set()
                await asyncio.gather(active, first, return_exceptions=True)
        self.assertEqual(len(list(self.cache.iterdir())), 1)

    async def test_expired_or_canceled_waiter_frees_the_queue(self):
        async def render():
            return (await handlers._render_read_resource(Block(contents=[self.resource()]), "fixture"))["result"]

        self.assertTrue(gate._ADMISSION.acquire(blocking=False))
        try:
            pending = asyncio.create_task(render())
            async with asyncio.timeout(1):
                while not gate._WAITING:
                    await asyncio.sleep(0.01)
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
            self.assertFalse(gate._WAITING)
            with patch.object(gate, "_WAIT_SECONDS", 0.03):
                self.assertIn("queue wait expired", await render())
            self.assertFalse(gate._WAITING)
        finally:
            gate._ADMISSION.release()
        self.assertEqual(list(self.cache.iterdir()), [])

    @unittest.skipUnless(os.environ.get("SENTINEL_CLAMSCAN"), "protected ClamAV not provisioned")
    async def test_real_scanner_releases_one_waiting_document(self):
        self.assertNotEqual(os.geteuid(), 0)
        entered = asyncio.Event()
        loop = asyncio.get_running_loop()
        protected_scan = gate._scan

        def observe_scan(payload):
            loop.call_soon_threadsafe(entered.set)
            return protected_scan(payload)

        async def download():
            return png_fixture()

        with patch.object(gate, "_scan", side_effect=observe_scan):
            first = asyncio.create_task(gate.verified_remote_media(download, kind=DownloadKind.ATTACHMENT))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                result = await handlers._render_read_resource(Block(contents=[self.resource()]), "fixture")
                self.assertEqual(await first, png_fixture())
            finally:
                await asyncio.gather(first, return_exceptions=True)
        self.assertIn("MCP resource saved", result["result"])
        self.assertEqual([p.read_bytes() for p in self.cache.iterdir()], [png_fixture()])


if __name__ == "__main__":
    unittest.main()
