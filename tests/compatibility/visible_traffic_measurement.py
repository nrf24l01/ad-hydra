"""Pure measurement-math tests: no sockets, child processes or Hydra startup.

Covers the r11 report correction:

* the retained-traffic rate uses the observed **status window** (before status
  read midpoint to after status read midpoint), never the load-only duration;
* an incomparable epoch or a missing sample yields an explicit `unknown`, not a
  guessed rate;
* the bounded capture-status sampler caps samples/bytes and records errors and
  drops instead of raising into the measurement.
"""
import pathlib
import sys
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "performance"))

import visible_traffic as harness  # noqa: E402


def capture_status(*, durable=5, floor=4, messages=9, store_bytes=100, epoch="epoch-1"):
    return {
        "proxy_epoch_id": epoch,
        "capture": {
            "spool_durable_sequence": durable,
            "spool_acked_floor": floor,
            "store_messages": messages,
            "store_bytes": store_bytes,
            "spool_degraded": False,
            "worker_queue_depth": 0,
            "reparse_lag": 0,
            "protocol_version": 1,
        },
    }


class RetentionWindow(unittest.TestCase):
    def retention(self, durable_delta, **overrides):
        kwargs = {
            "status_window_seconds": 107.0,
            "load_seconds": 60.0,
            "window_basis": "status_reads",
            "epoch_compatible": True,
            "quota_bytes": None,
        }
        kwargs.update(overrides)
        return harness.retention_depth(
            {"messages": 10},
            {"store_messages": 1070, "store_bytes": 1070},
            durable_delta,
            **kwargs,
        )

    def test_rate_divides_by_the_observed_status_window_not_the_load_window(self):
        # before=0 at load start, load ends at t=60, after=107 is read after the
        # probe wait: delta 107 over the 107 s status window is 1/s, not 107/60.
        report = self.retention(107)
        self.assertEqual(report["durable_delta"], 107)
        self.assertEqual(report["status_window_seconds"], 107.0)
        self.assertEqual(report["load_seconds"], 60.0)
        self.assertEqual(report["messages_per_second"], 1.0)
        self.assertNotAlmostEqual(report["messages_per_second"], 107 / 60, places=2)
        self.assertEqual(report["seconds_of_load_covered"], 1070.0)
        self.assertIsNone(report["rate_unknown_reason"])

    def test_an_epoch_change_between_samples_is_unknown(self):
        report = self.retention(
            107, epoch_compatible=False, window_basis="status_reads_epoch_changed"
        )
        self.assertIsNone(report["messages_per_second"])
        self.assertIsNone(report["seconds_of_load_covered"])
        self.assertIn("epoch", report["rate_unknown_reason"])
        # The raw delta is still reported, just not turned into a rate.
        self.assertEqual(report["durable_delta"], 107)

    def test_a_missing_delta_is_unknown(self):
        report = self.retention(None)
        self.assertIsNone(report["messages_per_second"])
        self.assertIn("delta", report["rate_unknown_reason"])

    def test_missing_epochs_are_unavailable_not_a_change(self):
        # Both status reads simply lacked an epoch. Reporting a resync would
        # invent an event that did not happen.
        report = self.retention(
            107,
            epoch_compatible=False,
            epochs_present=False,
            window_basis="status_reads_epoch_missing",
        )
        self.assertIsNone(report["messages_per_second"])
        self.assertIn("unavailable", report["rate_unknown_reason"])
        self.assertNotIn("changed", report["rate_unknown_reason"])

    def test_a_missing_or_nonpositive_window_is_unknown(self):
        for window in (None, 0.0, -1.0):
            report = self.retention(107, status_window_seconds=window)
            self.assertIsNone(report["messages_per_second"], window)
            self.assertIn("window", report["rate_unknown_reason"], window)

    def test_quota_percentage_is_independent_of_the_rate(self):
        report = self.retention(
            107, quota_bytes=1070, epoch_compatible=False
        )
        self.assertIsNone(report["messages_per_second"])
        self.assertAlmostEqual(report["store_percent_of_quota"], 100.0)


class _FakeFixture:
    def __init__(self, statuses=None, error=None):
        self._statuses = list(statuses or [])
        self._error = error
        self.calls = 0

    def status(self):
        self.calls += 1
        if self._error is not None:
            raise self._error
        index = min(self.calls - 1, len(self._statuses) - 1)
        return self._statuses[index]


class CaptureStatusSamplerBounds(unittest.TestCase):
    def test_samples_head_floor_gauges_and_source_epoch(self):
        sampler = harness.CaptureStatusSampler(_FakeFixture([capture_status()]))
        sampler.sample_once()
        summary = sampler.summary()
        self.assertEqual(summary["samples"], 1)
        record = summary["series"][0]
        self.assertEqual(record["proxy_epoch_id"], "epoch-1")
        self.assertEqual(record["spool_durable_sequence"], 5)
        self.assertEqual(record["spool_acked_floor"], 4)
        self.assertEqual(record["store_messages"], 9)
        self.assertEqual(record["store_bytes"], 100)
        self.assertTrue(record["capture_present"])
        self.assertIsInstance(record["t"], float)
        self.assertIsNotNone(summary["first_t"])
        self.assertEqual(summary["first_t"], summary["last_t"])

    def test_samples_are_bounded_and_drops_are_explicit(self):
        fixture = _FakeFixture([capture_status()])
        sampler = harness.CaptureStatusSampler(fixture, max_samples=3)
        for _ in range(5):
            sampler.sample_once()
        summary = sampler.summary()
        self.assertEqual(summary["samples"], 3)
        self.assertEqual(summary["dropped"], 2)
        self.assertTrue(summary["truncated"])
        self.assertEqual(len(summary["series"]), 3)

    def test_a_status_error_is_recorded_and_never_raised(self):
        sampler = harness.CaptureStatusSampler(_FakeFixture(error=RuntimeError("boom")))
        sampler.sample_once()
        summary = sampler.summary()
        self.assertEqual(summary["samples"], 1)
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["series"][0]["error_type"], "RuntimeError")

    def test_the_byte_cap_drops_samples_instead_of_growing(self):
        sampler = harness.CaptureStatusSampler(
            _FakeFixture([capture_status()]), max_bytes=1
        )
        sampler.sample_once()
        summary = sampler.summary()
        self.assertEqual(summary["samples"], 0)
        self.assertEqual(summary["dropped"], 1)
        self.assertTrue(summary["truncated"])
        self.assertIsNone(summary["first_t"])


class _BlockingFixture:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def status(self):
        self.entered.set()
        self.release.wait(10.0)
        return capture_status()


class CaptureStatusSamplerStop(unittest.TestCase):
    def test_a_fast_stop_is_complete(self):
        sampler = harness.CaptureStatusSampler(_FakeFixture([capture_status()]))
        sampler.start()
        sampler.stop()
        summary = sampler.summary()
        self.assertFalse(summary["incomplete"])
        self.assertGreaterEqual(summary["stop_timeout_seconds"], 15.0)

    def test_stop_is_bounded_and_flags_an_unfinished_read(self):
        fixture = _BlockingFixture()
        # status_timeout=0 keeps the test fast; the join covers it plus 1 s.
        sampler = harness.CaptureStatusSampler(fixture, status_timeout=0.0)
        sampler.start()
        self.assertTrue(fixture.entered.wait(5.0), "sampler never sampled")
        started = time.monotonic()
        sampler.stop()
        elapsed = time.monotonic() - started
        # Bounded by the documented join, never an unbounded wait.
        self.assertLess(elapsed, 2.0)
        summary = sampler.summary()
        self.assertTrue(summary["incomplete"])
        self.assertAlmostEqual(summary["stop_timeout_seconds"], 1.0, places=3)
        fixture.release.set()


if __name__ == "__main__":
    unittest.main()
