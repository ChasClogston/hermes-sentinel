import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sentinel.image_quarantine import (
    QuarantineError, ScanVerdict, _protected, _published_definitions, _trusted_scanner,
    quarantine_image, scan_local,
)


class QuarantineTests(unittest.TestCase):
    def test_releases_exact_scanned_bytes(self):
        received = []
        def scan(data):
            received.append(data)
            return ScanVerdict.CLEAN
        output = quarantine_image([b"synthetic ", b"image"], scan=scan)
        self.assertEqual(output, b"synthetic image")
        self.assertIs(output, received[0])

    def test_no_release_on_failure(self):
        for verdict in (ScanVerdict.DETECTED, ScanVerdict.UNAVAILABLE, "clean", None):
            with self.subTest(verdict=verdict), self.assertRaises(QuarantineError):
                quarantine_image([b"synthetic"], scan=lambda _: verdict)
        def broken(_):
            raise RuntimeError("private scanner details")
        with self.assertRaisesRegex(QuarantineError, "^Image scanner unavailable$"):
            quarantine_image([b"synthetic"], scan=broken)

    def test_bad_stream_never_reaches_scanner(self):
        def broken():
            yield b"test"
            raise RuntimeError("private URL")
        with self.assertRaisesRegex(QuarantineError, "^Image download did not complete$"):
            quarantine_image(broken(), scan=lambda _: self.fail("unexpected scan"))
        with patch("sentinel.image_quarantine.MAX_BYTES", 4):
            for parts in ([], [b"123", b"45"], ["abc"]):
                with self.assertRaises(QuarantineError):
                    quarantine_image(parts, scan=lambda _: self.fail("unexpected scan"))

    def test_rejects_untrusted_scanner_before_execution(self):
        with patch("sentinel.image_quarantine.subprocess.run") as run:
            self.assertIs(scan_local(b"test", Path("clamscan"), Path("/database"), Path("/trusted/certs")), ScanVerdict.UNAVAILABLE)
            run.assert_not_called()

    def test_protected_path_rejects_links_or_mutable_ancestors(self):
        path = Path("/trusted/clamscan")
        def info(part):
            return SimpleNamespace(st_uid=0, st_mode=0o755 | (
                stat.S_IFREG if part == path else stat.S_IFDIR))
        with patch.object(Path, "lstat", autospec=True, side_effect=info):
            self.assertTrue(_protected(path, stat.S_ISREG))
        for mode, owner in ((stat.S_IFLNK | 0o755, 0), (stat.S_IFDIR | 0o775, 0),
                            (stat.S_IFDIR | 0o755, 1000)):
            def unsafe(part):
                if part == path.parent:
                    return SimpleNamespace(st_uid=owner, st_mode=mode)
                return info(part)
            with patch.object(Path, "lstat", autospec=True, side_effect=unsafe):
                self.assertFalse(_protected(path, stat.S_ISREG))

    def test_definitions_require_a_protected_version_matching_sidecar(self):
        with tempfile.TemporaryDirectory() as root, patch(
            "sentinel.image_quarantine._protected", return_value=True,
        ):
            db = Path(root)
            (db / "main.cvd").write_bytes(b"ClamAV-VDB:synthetic:63:98:".ljust(512))
            (db / "daily.cld").touch()
            good = db / "main-63.cvd.sign"
            wrong = db / "main-62.cvd.sign"
            self.assertFalse(_published_definitions(db))
            wrong.touch()
            self.assertFalse(_published_definitions(db))
            wrong.rename(good)
            self.assertTrue(_published_definitions(db))
            for extra in ("freshclam.dat", "daily.cvd", "custom.ndb", "bytecode-10.cvd.sign"):
                unexpected = db / extra
                unexpected.touch()
                self.assertFalse(_published_definitions(db), extra)
                unexpected.unlink()
            with patch("sentinel.image_quarantine._protected", side_effect=lambda p, _: p != good):
                self.assertFalse(_published_definitions(db))

    def test_certs_require_the_protected_vendor_anchor(self):
        with tempfile.TemporaryDirectory() as root, patch(
            "sentinel.image_quarantine._protected", return_value=True,
        ), patch("sentinel.image_quarantine._published_definitions", return_value=True):
            certs = Path(root)
            exe, db = Path("/managed/clamscan"), Path("/managed/db")
            self.assertFalse(_trusted_scanner(exe, db, certs))
            (certs / "clamav.crt").touch()
            self.assertTrue(_trusted_scanner(exe, db, certs))
            (certs / "additional.crt").touch()
            self.assertFalse(_trusted_scanner(exe, db, certs))

    @patch("sentinel.image_quarantine._trusted_scanner", return_value=True)
    def test_requires_fixed_scan_options_and_unambiguous_clean_result(self, _):
        cases = (
            (0, b"stdin: OK\n", b"", ScanVerdict.CLEAN),
            (0, b"", b"", ScanVerdict.UNAVAILABLE),
            (0, b"stdin: OK\n", b"warning", ScanVerdict.UNAVAILABLE),
            (0, b"skipped\nstdin: OK\n", b"", ScanVerdict.UNAVAILABLE),
            (1, b"stdin: Heuristics.Limits.Exceeded FOUND\n", b"", ScanVerdict.DETECTED),
            (2, b"stdin: OK\n", b"stale database", ScanVerdict.UNAVAILABLE),
        )
        for code, stdout, stderr, expected in cases:
            with self.subTest(code=code, stdout=stdout), patch(
                "sentinel.image_quarantine.subprocess.run",
                return_value=subprocess.CompletedProcess([], code, stdout, stderr),
            ) as run:
                self.assertIs(scan_local(b"synthetic", Path("/trusted/clamscan"), Path("/trusted/db"), Path("/trusted/certs")), expected)
                args, kwargs = run.call_args
                self.assertEqual(kwargs["input"], b"synthetic")
                self.assertEqual(args[0][-1], "-")
                self.assertEqual(kwargs["timeout"], 20)
                for required in ("--fail-if-cvd-older-than=2", "--alert-exceeds-max=yes",
                                 "--scan-image=yes", "--max-filesize=8M", "--max-scansize=32M",
                                 "--cvdcertsdir=/trusted/certs"):
                    self.assertIn(required, args[0])
                self.assertFalse(Path(kwargs["cwd"]).exists())

    @patch("sentinel.image_quarantine._trusted_scanner", return_value=True)
    @patch("sentinel.image_quarantine.subprocess.run", side_effect=subprocess.TimeoutExpired("scanner", 20))
    def test_timeout_is_unavailable(self, run, _):
        self.assertIs(scan_local(b"synthetic", Path("/trusted/clamscan"), Path("/trusted/db"), Path("/trusted/certs")), ScanVerdict.UNAVAILABLE)
        self.assertFalse(Path(run.call_args.kwargs["cwd"]).exists())
