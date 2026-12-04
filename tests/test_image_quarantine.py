import stat
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sentinel.image_quarantine import (
    QuarantineError, ScanVerdict, _protected, _trusted_scanner, quarantine_image, scan_local,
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
            self.assertIs(scan_local(b"test", Path("clamscan"), Path("/database")), ScanVerdict.UNAVAILABLE)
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

    def test_definitions_require_single_main_and_daily(self):
        exe = Path("/trusted/clamscan")
        db = Path("/trusted/db")
        for names, expected in [
            (["main.cvd"], False),
            (["main.cvd", "daily.cvd", "daily.cld"], False),
            (["main.cvd", "daily.cvd", "test.ndb"], False),
            (["main.cld", "daily.cvd", "bytecode.cvd"], True),
        ]:
            with self.subTest(names=names), patch("sentinel.image_quarantine._protected", return_value=True), patch.object(Path, "iterdir", return_value=iter(db / n for n in names)):
                self.assertIs(_trusted_scanner(exe, db), expected)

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
                self.assertIs(scan_local(b"synthetic", Path("/trusted/clamscan"), Path("/trusted/db")), expected)
                args, kwargs = run.call_args
                self.assertEqual(kwargs["input"], b"synthetic")
                self.assertEqual(args[0][-1], "-")
                self.assertEqual(kwargs["timeout"], 20)
                for required in ("--fail-if-cvd-older-than=2", "--alert-exceeds-max=yes",
                                 "--scan-image=yes", "--max-filesize=8M", "--max-scansize=32M"):
                    self.assertIn(required, args[0])
                self.assertFalse(Path(kwargs["cwd"]).exists())

    @patch("sentinel.image_quarantine._trusted_scanner", return_value=True)
    @patch("sentinel.image_quarantine.subprocess.run", side_effect=subprocess.TimeoutExpired("scanner", 20))
    def test_timeout_is_unavailable(self, run, _):
        self.assertIs(scan_local(b"synthetic", Path("/trusted/clamscan"), Path("/trusted/db")), ScanVerdict.UNAVAILABLE)
        self.assertFalse(Path(run.call_args.kwargs["cwd"]).exists())
