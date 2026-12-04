import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

from sentinel.image_quarantine import QuarantineError, ScanVerdict, quarantine_image, scan_local


class QuarantineTests(unittest.TestCase):
    def test_releases_exact_scanned_bytes_and_deletes_staging(self):
        with tempfile.TemporaryDirectory() as root, patch("tempfile.tempdir", root):
            def scan(data):
                [staging] = Path(root).iterdir()
                self.assertEqual(staging.stat().st_mode & 0o777, 0o700)
                self.assertEqual(data, b"synthetic image")
                self.assertEqual((staging / "payload").read_bytes(), data)
                return ScanVerdict.CLEAN
            self.assertEqual(quarantine_image([b"synthetic ", b"image"], scan=scan), b"synthetic image")
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_no_release_on_failure_and_cleanup(self):
        with tempfile.TemporaryDirectory() as root, patch("tempfile.tempdir", root):
            for verdict in (ScanVerdict.DETECTED, ScanVerdict.UNAVAILABLE, "clean", None):
                with self.subTest(verdict=verdict), self.assertRaises(QuarantineError):
                    quarantine_image([b"synthetic"], scan=lambda _: verdict)
                self.assertEqual(list(Path(root).iterdir()), [])
            def broken(_):
                raise RuntimeError("private scanner details")
            with self.assertRaisesRegex(QuarantineError, "^Image scanner unavailable$"):
                quarantine_image([b"synthetic"], scan=broken)
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_oversize_and_empty_never_reach_scanner(self):
        with patch("sentinel.image_quarantine.MAX_BYTES", 4):
            for parts in ([], [b"123", b"45"]):
                with self.assertRaises(QuarantineError):
                    quarantine_image(parts, scan=lambda _: self.fail("unexpected scan"))

    def test_unavailable_and_nonlocal_scanner(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertIs(scan_local(b"test", Path(root) / "missing"), ScanVerdict.UNAVAILABLE)
        self.assertIs(scan_local(b"test", Path("relative.sock")), ScanVerdict.UNAVAILABLE)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "Unix socket required")
    def test_local_protocol_requires_complete_clean_verdict(self):
        cases = (
            ([b"stream: ", b"OK\0"], ScanVerdict.CLEAN),
            ([b"stream: example FOUND\0"], ScanVerdict.DETECTED),
            ([b"stream: OK", b""], ScanVerdict.UNAVAILABLE),
            ([b"stream: ERROR\0"], ScanVerdict.UNAVAILABLE),
            ([b"stream: OK\0junk"], ScanVerdict.UNAVAILABLE),
            ([b""], ScanVerdict.UNAVAILABLE),
            ([TimeoutError()], ScanVerdict.UNAVAILABLE),
        )
        addr = Path("/tmp/test-only.sock")
        for responses, expected in cases:
            with self.subTest(responses=responses):
                client = MagicMock()
                client.__enter__.return_value = client
                client.recv.side_effect = responses
                with patch("sentinel.image_quarantine.socket.socket", return_value=client) as factory:
                    self.assertIs(scan_local(b"synthetic", addr, timeout=2), expected)
                factory.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
                client.connect.assert_called_once_with(str(addr))
                self.assertEqual(client.sendall.call_args_list, [
                    call(b"zINSTREAM\0"), call(struct.pack("!I", 9)),
                    call(b"synthetic"), call(b"\0" * 4),
                ])
