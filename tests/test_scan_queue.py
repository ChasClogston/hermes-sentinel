import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from sentinel.image_quarantine import QuarantineError, ScanQueue, ScanVerdict, quarantine_image


class ScanQueueTests(unittest.TestCase):
    def _wait_for(self, queue, count):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with queue._condition:
                if len(queue._waiting) == count:
                    return
            time.sleep(0.002)
        self.fail(f"expected {count} queued scans")

    def test_one_active_two_waiters_fifo_and_no_read_on_overload(self):
        queue = ScanQueue()
        entered, release = threading.Event(), threading.Event()
        starts, reads = [], []

        def run(n):
            def consume():
                reads.append(n)
                yield bytes([n])

            def scan(payload):
                starts.append(payload[0])
                if n == 1:
                    entered.set()
                    if not release.wait(3):
                        raise RuntimeError("test did not release first scan")
                return ScanVerdict.CLEAN

            return quarantine_image(consume(), scan=scan, queue=queue)

        with ThreadPoolExecutor(3) as workers:
            try:
                a = workers.submit(run, 1)
                self.assertTrue(entered.wait(2))
                b = workers.submit(run, 2)
                self._wait_for(queue, 1)
                c = workers.submit(run, 3)
                self._wait_for(queue, 2)
                self.assertEqual(starts, [1])
                self.assertEqual(reads, [1])
                with self.assertRaisesRegex(QuarantineError, "queue is full"):
                    run(4)
                self.assertEqual(reads, [1])
            finally:
                release.set()
            self.assertEqual([f.result(2) for f in (a, b, c)], [b"\x01", b"\x02", b"\x03"])
        self.assertEqual(starts, [1, 2, 3])
        self.assertEqual(reads, [1, 2, 3])

    def test_queued_timeout_does_not_read_or_scan_and_slot_is_reusable(self):
        queue = ScanQueue(max_waiting=1, wait_seconds=0.04)

        def unconsumed():
            self.fail("timed out request consumed input")
            yield b"sentinel"

        with ThreadPoolExecutor(1) as worker, queue.admit():
            pending = worker.submit(
                quarantine_image, unconsumed(), scan=lambda _: self.fail("timed out request scanned"), queue=queue,
            )
            with self.assertRaisesRegex(QuarantineError, "queue wait expired"):
                pending.result(2)
            with queue._condition:
                self.assertEqual(len(queue._waiting), 0)
        self.assertEqual(quarantine_image([b"new"], scan=lambda _: ScanVerdict.CLEAN, queue=queue), b"new")

    def test_unavailable_or_raised_scanner_frees_slot_without_releasing(self):
        queue = ScanQueue(max_waiting=0)
        for verdict in (ScanVerdict.UNAVAILABLE, ScanVerdict.DETECTED):
            with self.assertRaises(QuarantineError):
                quarantine_image([b"blocked"], scan=lambda _: verdict, queue=queue)

        def unavailable(_):
            raise TimeoutError("private scanner details")

        with self.assertRaisesRegex(QuarantineError, "^Image scanner unavailable$"):
            quarantine_image([b"blocked"], scan=unavailable, queue=queue)
        self.assertEqual(quarantine_image([b"safe"], scan=lambda _: ScanVerdict.CLEAN, queue=queue), b"safe")

    def test_waiter_wakes_after_active_scanner_fails(self):
        queue = ScanQueue(max_waiting=1)
        entered, fail = threading.Event(), threading.Event()

        def failed_scan(_):
            entered.set()
            if not fail.wait(3):
                raise AssertionError("test did not release scanner")
            return ScanVerdict.UNAVAILABLE

        with ThreadPoolExecutor(2) as workers:
            try:
                active = workers.submit(quarantine_image, [b"first"], scan=failed_scan, queue=queue)
                self.assertTrue(entered.wait(2))
                later = workers.submit(
                    quarantine_image, [b"second"], scan=lambda _: ScanVerdict.CLEAN, queue=queue,
                )
                self._wait_for(queue, 1)
                self.assertFalse(later.done())
            finally:
                fail.set()
            with self.assertRaises(QuarantineError):
                active.result(2)
            self.assertEqual(later.result(2), b"second")

    def test_rejects_queue_limits_above_the_resource_budget(self):
        for kwargs in ({"max_waiting": -1}, {"max_waiting": 3}, {"wait_seconds": 16},
                       {"wait_seconds": float("nan")}, {"wait_seconds": float("inf")}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                ScanQueue(**kwargs)
