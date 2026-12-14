"""Offline tests against the patched Hermes pin."""
import asyncio
import base64
import json
import time
import unittest
from types import SimpleNamespace as Obj
from unittest.mock import AsyncMock, patch

from plugins.platforms.signal import adapter
from protected_clamav import png_fixture
from sentinel import hermes_image_gate as gate
from sentinel.image_quarantine import QuarantineError, ScanVerdict, MAX_BYTES
from tools import mcp_tool_handlers as h, mcp_tool_content as content


class PostReply(unittest.TestCase):
    def setUp(self):
        self.original = h._loop._run_on_mcp_loop
        self.calls = []
        self.limits = []
        server = Obj(_rpc_lock=asyncio.Lock())
        self.reply = Obj(content=[Obj(type="image", data=base64.b64encode(png_fixture()).decode(),
                                      mimeType="image/png")])

        async def send(*args):
            self.calls.append("write")
            return self.reply

        def run(factory, timeout):
            self.limits.append(timeout)
            return asyncio.run(asyncio.wait_for(factory(), timeout))

        for name, value in [("_trust_gate_check", None), ("_check_circuit_breaker", None),
                            ("_acquire_call_server", (server, None)), ("_tool_is_read_only", False)]:
            self.enterContext(patch.object(h, name, return_value=value))
        self.enterContext(patch.object(h, "_call_tool_racing_stdio_death", send))
        self.enterContext(patch.object(h._loop, "_run_on_mcp_loop", run))
        self.writer = self.enterContext(patch.object(content, "_write_block_cache", return_value=("/fixture", "")))
        self.handler = h._make_tool_handler("fixture", "write", .05)

    def slow(self, payload):
        time.sleep(.12)
        return ScanVerdict.CLEAN

    def test_completed_write_gets_independent_scan_budget(self):
        with patch.object(gate, "_scan", self.slow):
            result = json.loads(self.handler({}))
        self.assertEqual(self.calls, ["write"])
        self.assertIn("MEDIA:", result["result"])
        self.assertEqual(self.limits, [.05, 45.0])
        self.writer.assert_called_once()

    def test_post_reply_timeout_cannot_replay_or_publish(self):
        with patch.object(gate, "_scan", self.slow), patch.object(h, "_SCREEN_SECONDS", .025, create=True), \
             patch.object(h, "_handle_auth_error_and_retry") as recover:
            result = json.loads(self.handler({}))
            time.sleep(.15)
        self.assertEqual(self.calls, ["write"])
        recover.assert_not_called()
        self.assertTrue(result["rpc_completed"])
        self.assertIn("do not retry", result["result"].lower())
        self.writer.assert_not_called()

    def test_local_exception_is_not_transport_failure(self):
        with patch.object(h, "_render_call_tool_result", side_effect=RuntimeError("private detail")), \
             patch.object(h, "_handle_auth_error_and_retry") as recover:
            result = json.loads(self.handler({}))
        recover.assert_not_called()
        self.assertTrue(result["rpc_completed"])
        self.assertNotIn("private detail", str(result))
        self.assertEqual(self.calls, ["write"])

    def test_inner_refusal_preserves_success_text(self):
        self.reply.content.insert(0, Obj(text="receipt"))
        with patch.object(gate, "_scan", return_value=ScanVerdict.DETECTED):
            text = json.loads(self.handler({}))["result"]
        self.assertIn("receipt", text)
        self.assertIn("do not retry", text.lower())
        self.writer.assert_not_called()


    def test_real_loop_timeout_has_one_write_and_no_late_cache(self):
        from threading import Thread, Event
        loop = asyncio.new_event_loop()
        thread = Thread(target=loop.run_forever)
        thread.start()
        started, done = Event(), Event()
        def scan(payload):
            started.set()
            time.sleep(.18)
            done.set()
            return ScanVerdict.CLEAN
        try:
            with patch.object(h._loop, "_running_loop", return_value=loop), \
                 patch.object(h._loop, "_run_on_mcp_loop", self.original), \
                 patch.object(gate, "_scan", scan), patch.object(h, "_SCREEN_SECONDS", .08):
                result = json.loads(h._make_tool_handler("fixture", "write", 1)({}))
                self.assertTrue(started.is_set())
                self.assertTrue(result["rpc_completed"])
                self.assertTrue(done.wait(2))
                asyncio.run_coroutine_threadsafe(asyncio.sleep(.02), loop).result(2)
                self.assertEqual(self.calls, ["write"])
                self.writer.assert_not_called()
        finally:
            loop.call_soon_threadsafe(loop.stop)
            thread.join()
            loop.close()

    def test_resource_read_uses_separate_deadline(self):
        from tools import mcp_tool_discovery as discovery
        rpc = AsyncMock(return_value=Obj(contents=[Obj(text="hello")]))
        server = Obj(session=Obj(read_resource=rpc), _rpc_lock=asyncio.Lock())
        with patch.object(discovery, "_get_connected_server_for_call", return_value=server):
            output = h._make_read_resource_handler("fixture", .05)({"uri": "fixture://doc"})
        self.assertEqual(json.loads(output)["result"], "hello")
        self.assertEqual(self.limits, [.05, 45.0])
        rpc.assert_awaited_once()


class Signal(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = Obj(account="fixture", _rpc=AsyncMock())
        self.writers = [self.enterContext(patch.object(adapter, "cache_"+kind+"_from_bytes_async",
                                                       new_callable=AsyncMock, return_value="cached"))
                        for kind in ("image", "audio", "document")]

    async def fetch(self, data):
        self.client._rpc.return_value = data
        return await adapter.SignalAdapter._fetch_attachment(self.client, "fixture")

    async def test_both_rpc_shapes_and_cache_order(self):
        seen = []
        def scan(payload):
            seen.append(payload)
            return ScanVerdict.CLEAN
        with patch.object(gate, "_scan", scan):
            for idx, data in enumerate((png_fixture(), b"OggS"+bytes(50), b"document")):
                enc = base64.b64encode(data).decode()
                self.assertEqual((await self.fetch({"data": enc} if idx else enc))[0], "cached")
                self.assertEqual(seen[-1], data)
                self.assertEqual(self.writers[idx].await_args.args[0], data)

    async def test_reject_before_inspection_or_cache(self):
        with patch.object(adapter, "_guess_extension") as sniff, \
             patch.object(gate, "_scan", return_value=ScanVerdict.DETECTED) as scan:
            for data in ("%%%", "A"*(4*((MAX_BYTES+2)//3)+4), "YWJj"):
                with self.assertRaises(QuarantineError):
                    await self.fetch(data)
            scan.assert_called_once()
            sniff.assert_not_called()
        for writer in self.writers:
            writer.assert_not_awaited()

    async def test_remux_requires_new_verdict(self):
        with patch.object(adapter, "_guess_extension", return_value=".aac"), \
             patch.object(adapter, "_remux_aac_to_m4a", return_value=(b"changed", ".m4a")), \
             patch.object(gate, "_scan", side_effect=[ScanVerdict.CLEAN, ScanVerdict.DETECTED]) as scan:
            with self.assertRaises(QuarantineError):
                await self.fetch("YWJj")
            self.assertEqual([c.args[0] for c in scan.call_args_list], [b"abc", b"changed"])
        self.writers[1].assert_not_awaited()


    async def test_cancel_during_cache_removes_late_file(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        entered, release, written = asyncio.Event(), asyncio.Event(), asyncio.Event()
        with TemporaryDirectory() as root:
            path = Path(root) / "attachment"

            async def write(*args):
                entered.set()
                try:
                    await asyncio.shield(release.wait())
                except asyncio.CancelledError:
                    # A thread-backed cache write can finish after its await is canceled.
                    await release.wait()
                path.write_bytes(b"abc")
                written.set()
                return str(path)

            self.writers[2].side_effect = write
            with patch.object(gate, "_scan", return_value=ScanVerdict.CLEAN):
                fetch = asyncio.create_task(self.fetch("YWJj"))
                await asyncio.wait_for(entered.wait(), 2)
                fetch.cancel()
                try:
                    await asyncio.sleep(0)
                finally:
                    release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await fetch
                await asyncio.wait_for(written.wait(), 2)
                self.assertFalse(path.exists())

    async def test_streamed_rpc_bounds_and_identity(self):
        import httpx
        payload = json.dumps({"result": {"data": "YWJj"}}).encode()
        async def respond(request):
            self.assertEqual(request.headers["accept-encoding"], "identity")
            self.assertEqual(json.loads(request.content)["params"]["id"], "fixture")
            async def chunks():
                yield payload[:5]
                yield payload[5:]
            return httpx.Response(200, headers=headers, stream=Stream(chunks()))
        class Stream(httpx.AsyncByteStream):
            def __init__(self, chunks):
                self.chunks = chunks
            def __aiter__(self):
                return self.chunks
        client = object.__new__(adapter.SignalAdapter)
        client.account = "fixture"
        client.http_url = "https://fixture.invalid"
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client.client:
            with patch.object(gate, "_scan", return_value=ScanVerdict.CLEAN) as scan:
                headers = {}
                await client._fetch_attachment("fixture")
                headers = {"content-encoding": "gzip"}
                with self.assertRaises(QuarantineError):
                    await client._fetch_attachment("fixture")
                headers = {}
                payload = b" " * (4*((MAX_BYTES+2)//3)+65537)
                with self.assertRaises(QuarantineError):
                    await client._fetch_attachment("fixture")
                scan.assert_called_once_with(b"abc")
                self.writers[2].assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
