"""Run the remote media proof against the patched, pinned Hermes checkout."""
import asyncio
import hashlib
import os
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import httpx

from protected_clamav import png_fixture
from sentinel import hermes_image_gate as gate
from sentinel.image_quarantine import MAX_BYTES, QuarantineError, ScanVerdict
from tools import vision_tools

URL = "https://example.com/fixture.png"
LIVE_PNG = (
    "https://raw.githubusercontent.com/NousResearch/hermes-agent/"
    "2bd378ed1b8d6bf2192cb26e0a55ff3091e6bd19/website/static/img/favicon-16x16.png"
)
LIVE_PNG_BLOB = "16aac2ec8b6fe95899c8aaba1b1b9cbce00917a0"
VIDEO_PATH = "website/static/img/docs/tui-session-orchestrator/session-orchestrator-demo.mp4"
VIDEO_URL = "https://example.com/fixture.mp4"
LIVE_MP4 = (
    "https://cdn.jsdelivr.net/gh/NousResearch/hermes-agent@"
    "2bd378ed1b8d6bf2192cb26e0a55ff3091e6bd19/" + VIDEO_PATH
)
LIVE_MP4_BLOB = "366c0720a43a0dc55f24d6c85a0c914638eecfd6"


class FixtureStream(httpx.AsyncByteStream):
    def __init__(self, *chunks):
        self.chunks = chunks

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk


class RemoteImageTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.cache = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.request = stack.enter_context(patch("tools.url_safety.is_safe_url", return_value=True))
        stack.enter_context(patch("tools.website_policy.check_website_access", return_value=None))
        self.website_policy = stack.enter_context(
            patch.object(vision_tools, "check_website_access", return_value=None)
        )
        self.video_preflight = stack.enter_context(
            patch.object(vision_tools, "_validate_image_url_async", return_value=True)
        )
        self.cache_dir = stack.enter_context(
            patch.object(vision_tools, "_secure_cache_dir", return_value=self.cache)
        )
        self.client = stack.enter_context(patch(
            "tools.url_safety.create_ssrf_safe_async_client",
            side_effect=lambda **kwargs: httpx.AsyncClient(
                transport=httpx.MockTransport(self.response), **kwargs,
            ),
        ))

    def response(self, request):
        self.assertEqual(request.headers["Accept-Encoding"], "identity")
        payload = (Path(vision_tools.__file__).resolve().parents[1] / VIDEO_PATH).read_bytes() if request.url.path.endswith(".mp4") else png_fixture()
        return httpx.Response(200, stream=FixtureStream(payload))

    async def prepare(self):
        return await vision_tools._prepare_image(URL, None, None, validate_decode=False)

    async def test_clean_scan_precedes_cache_and_decoder(self):
        def scan(payload):
            self.assertEqual(payload, png_fixture())
            self.assertEqual(list(self.cache.iterdir()), [])
            return ScanVerdict.CLEAN

        with patch.object(gate, "_scan", side_effect=scan) as scanner, patch.object(
            vision_tools, "_validate_raster_image_decodable",
            wraps=vision_tools._validate_raster_image_decodable,
        ) as decoder:
            prepared = await self.prepare()
        scanner.assert_called_once()
        decoder.assert_called_once()
        self.assertEqual(prepared.path.read_bytes(), png_fixture())

    async def test_detected_and_unavailable_never_materialize(self):
        for verdict in (ScanVerdict.DETECTED, ScanVerdict.UNAVAILABLE):
            with self.subTest(verdict=verdict), patch.object(gate, "_scan", return_value=verdict):
                with self.assertRaisesRegex(vision_tools._ImagePrepError, "scanner"):
                    await self.prepare()
        self.cache_dir.assert_not_called()
        self.assertEqual(list(self.cache.iterdir()), [])

    async def test_deadline_and_cancellation_discard_late_clean_result(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                entered = asyncio.Event()
                release = threading.Event()
                loop = asyncio.get_running_loop()

                def scan(_):
                    loop.call_soon_threadsafe(entered.set)
                    release.wait(5)
                    return ScanVerdict.CLEAN

                with patch.object(gate, "_scan", side_effect=scan), patch.object(
                    gate, "_REQUEST_TIMEOUT", 5 if cancel else 0.25,
                ), patch.object(gate, "_WAIT_SECONDS", 0.03):
                    task = asyncio.create_task(self.prepare())
                    try:
                        await asyncio.wait_for(entered.wait(), 2)
                        if cancel:
                            task.cancel()
                            with self.assertRaises(asyncio.CancelledError):
                                await task
                        else:
                            with self.assertRaisesRegex(vision_tools._ImagePrepError, "deadline"):
                                await task
                        with self.assertRaisesRegex(vision_tools._ImagePrepError, "queue wait expired"):
                            await self.prepare()
                    finally:
                        release.set()
                    async with asyncio.timeout(2):
                        while not gate._ADMISSION.acquire(blocking=False):
                            await asyncio.sleep(0.01)
                    gate._ADMISSION.release()
        self.cache_dir.assert_not_called()
        self.assertEqual(list(self.cache.iterdir()), [])

    async def test_denied_network_policy_never_fetches(self):
        self.request.return_value = False
        with self.assertRaisesRegex(vision_tools._ImagePrepError, "unsafe or private"):
            await self.prepare()
        self.client.assert_not_called()

    async def test_video_clean_releases_exact_bytes(self):
        owned = []
        original = (Path(vision_tools.__file__).resolve().parents[1] / VIDEO_PATH).read_bytes()

        def scan(payload):
            self.assertEqual(payload, original)
            self.assertEqual(list(self.cache.iterdir()), [])
            self.assertEqual(owned, [])
            return ScanVerdict.CLEAN

        with patch.object(gate, "_scan", side_effect=scan) as scanner:
            prepared = await vision_tools._materialize_video(VIDEO_URL, None, owned)
        scanner.assert_called_once()
        self.assertEqual(owned, [prepared])
        self.assertEqual(prepared.read_bytes(), original)

    async def test_video_website_policy_blocks_before_fetch(self):
        self.website_policy.return_value = {"message": "Blocked by website policy"}
        owned = []
        with patch.object(gate, "_scan") as scanner:
            with self.assertRaisesRegex(PermissionError, "website policy"):
                await vision_tools._materialize_video(VIDEO_URL, None, owned)
        self.website_policy.assert_called_once_with(VIDEO_URL)
        self.client.assert_not_called()
        scanner.assert_not_called()
        self.cache_dir.assert_not_called()
        self.assertEqual(owned, [])

    async def test_video_size_encoding_policy_and_scan_fail_closed(self):
        owned = []
        for headers, chunks, message in (
            ({"content-length": str(MAX_BYTES + 1)}, (), "too large"),
            ({}, (bytes(MAX_BYTES), b"x"), "size limit"),
            ({"content-encoding": "gzip"}, (b"ignored",), "encoding"),
        ):
            with self.subTest(message=message), patch.object(
                self, "response", return_value=httpx.Response(200, headers=headers, stream=FixtureStream(*chunks)),
            ) as response, patch.object(gate, "_scan") as scanner:
                with self.assertRaisesRegex(ValueError, message):
                    await vision_tools._materialize_video(VIDEO_URL, None, owned)
                response.assert_called_once()
                scanner.assert_not_called()
        self.client.reset_mock()
        self.video_preflight.return_value = False
        with patch.object(gate, "_scan") as scanner:
            with self.assertRaisesRegex(PermissionError, "Unsafe"):
                await vision_tools._materialize_video(VIDEO_URL, None, owned)
            self.client.assert_not_called()
            scanner.assert_not_called()
        self.video_preflight.return_value = True
        for verdict in (ScanVerdict.DETECTED, ScanVerdict.UNAVAILABLE):
            with self.subTest(verdict=verdict), patch.object(gate, "_scan", return_value=verdict):
                with self.assertRaisesRegex(QuarantineError, "scanner"):
                    await vision_tools._materialize_video(VIDEO_URL, None, owned)
        self.cache_dir.assert_not_called()
        self.assertEqual(owned, [])
        self.assertEqual(list(self.cache.iterdir()), [])

    async def test_video_abandonment_keeps_images_out_until_scan_exits(self):
        for cancel in (False, True):
            entered = asyncio.Event()
            release = threading.Event()
            loop = asyncio.get_running_loop()
            owned = []

            def scan(_):
                loop.call_soon_threadsafe(entered.set)
                release.wait(5)
                return ScanVerdict.CLEAN

            with self.subTest(cancel=cancel), patch.object(gate, "_scan", side_effect=scan), patch.object(
                gate, "_REQUEST_TIMEOUT", 5 if cancel else 0.25,
            ), patch.object(gate, "_WAIT_SECONDS", 0.03):
                task = asyncio.create_task(vision_tools._materialize_video(VIDEO_URL, None, owned))
                try:
                    await asyncio.wait_for(entered.wait(), 2)
                    if cancel:
                        task.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await task
                    else:
                        with self.assertRaisesRegex(QuarantineError, "deadline"):
                            await task
                    with self.assertRaisesRegex(vision_tools._ImagePrepError, "queue wait expired"):
                        await self.prepare()
                    self.assertEqual(owned, [])
                finally:
                    release.set()
                async with asyncio.timeout(2):
                    while not gate._ADMISSION.acquire(blocking=False):
                        await asyncio.sleep(0.01)
                gate._ADMISSION.release()
        self.cache_dir.assert_not_called()
        self.assertEqual(list(self.cache.iterdir()), [])

    @unittest.skipUnless(os.environ.get("SENTINEL_CLAMSCAN"), "protected ClamAV not provisioned")
    async def test_clean_real_scanner(self):
        self.assertNotEqual(os.geteuid(), 0)
        self.assertEqual((await self.prepare()).path.read_bytes(), png_fixture())


@unittest.skipUnless(os.environ.get("SENTINEL_TEST_LIVE_HTTPS") == "1", "live HTTPS opt-in")
class LiveRemoteImageTest(unittest.IsolatedAsyncioTestCase):
    async def test_live_https_through_protected_clamav(self):
        self.assertNotEqual(os.geteuid(), 0)
        for name in ("SENTINEL_CLAMSCAN", "SENTINEL_CLAMAV_DATABASE", "SENTINEL_CLAMAV_CERTS"):
            self.assertTrue(os.environ.get(name), name)
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            protected_scan = gate._scan
            scanned = []

            def observe_scan(payload):
                self.assertEqual(list(cache.iterdir()), [])
                scanned.append(payload)
                return protected_scan(payload)

            with patch.object(gate, "_scan", side_effect=observe_scan), patch.object(
                vision_tools, "_secure_cache_dir", return_value=cache,
            ):
                prepared = await vision_tools._prepare_image(
                    LIVE_PNG, None, None, validate_decode=True,
                )
            self.assertEqual(len(scanned), 1)
            self.assertEqual(prepared.mime, "image/png")
            self.assertEqual(prepared.path.read_bytes(), scanned[0])
            header = f"blob {len(scanned[0])}\0".encode()
            self.assertEqual(hashlib.sha1(header + scanned[0], usedforsecurity=False).hexdigest(), LIVE_PNG_BLOB)

    async def test_live_video_https_through_protected_clamav(self):
        self.assertNotEqual(os.geteuid(), 0)
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            owned = []
            protected_scan = gate._scan
            scanned = []

            def observe_scan(payload):
                self.assertEqual(list(cache.iterdir()), [])
                self.assertEqual(owned, [])
                scanned.append(payload)
                return protected_scan(payload)

            with patch.object(gate, "_scan", side_effect=observe_scan), patch.object(
                vision_tools, "_secure_cache_dir", return_value=cache,
            ):
                prepared = await vision_tools._materialize_video(LIVE_MP4, None, owned)
            self.assertEqual(len(scanned), 1)
            self.assertEqual(owned, [prepared])
            self.assertEqual(prepared.read_bytes(), scanned[0])
            header = f"blob {len(scanned[0])}\0".encode()
            self.assertEqual(hashlib.sha1(header + scanned[0], usedforsecurity=False).hexdigest(), LIVE_MP4_BLOB)


if __name__ == "__main__":
    unittest.main()
