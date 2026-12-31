import asyncio
from unittest.mock import patch
import contextlib
import io
import unittest
from types import SimpleNamespace

from app.db import Database
from app.tester import ConfigTester
from app.worker import Worker


class FakeQueueDatabase:
    def __init__(self):
        self.settings = SimpleNamespace(
            config_retest_interval_seconds=900,
            test_workers=1,
        )
        self.fetch_calls = []
        self.marked = []

    def fetch_pending_configs(self, limit=100, status=None, max_age_seconds=None, cycle_started_at=None):
        self.fetch_calls.append((status, limit, max_age_seconds, cycle_started_at))
        normalized_status = status or "unknown"
        return [
            {
                "link": f"fixture://{normalized_status}/{index}",
                "link_hash": f"{normalized_status}-{index}",
                "protocol": "fixture",
                "channel": "fixture-source",
                "message_date": None,
                "last_status": normalized_status,
            }
            for index in range(limit)
        ]

    def mark_config_result(self, link_hash, status, latency_ms=None, details="", **kwargs):
        self.marked.append((link_hash, status))

    def archive_failed(self):
        pass


class BatchPipelineTests(unittest.TestCase):
    def test_tester_total_limit_applies_across_status_queues(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: True
        tester.test_link = lambda link, stage="all": {
            "status": "pass",
            "latency_ms": 1,
            "details": "fixture passed",
        }

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            tested = tester.run_pending_tests(limit=500)

        self.assertEqual(tested, 100)
        self.assertEqual(len(database.marked), 100)
        self.assertEqual([call[0] for call in database.fetch_calls], [None])
        self.assertEqual(database.fetch_calls[0][1], 100)
        self.assertIsNone(database.fetch_calls[0][2])
        self.assertIsNone(database.fetch_calls[0][3])
        self.assertIn("Batch group 5/5", output.getvalue())
        self.assertIn("Speed test 20/20", output.getvalue())
        self.assertEqual(len(database.fetch_calls), 1)

    def test_health_groups_finish_before_serial_speed_queue(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.test_workers = 4
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: True
        events = []

        def fake_test_link(link, stage="all"):
            events.append((stage, link))
            if stage == "health":
                return {
                    "status": "pass",
                    "latency_ms": 1,
                    "probe_latency_ms": 10,
                    "download_speed_kbps": None,
                    "test_duration_ms": 1,
                    "details": "HEALTH=PASS",
                }
            return {
                "status": "pass",
                "latency_ms": 1,
                "probe_latency_ms": None,
                "download_speed_kbps": 250.0,
                "test_duration_ms": 1,
                "details": "SPEED=pass",
            }

        tester.test_link = fake_test_link
        with contextlib.redirect_stdout(io.StringIO()):
            tested = tester.run_pending_tests(limit=21)

        self.assertEqual(tested, 21)
        self.assertEqual(len(database.marked), 21)
        self.assertEqual([stage for stage, _ in events[:20]], ["health"] * 20)
        self.assertEqual([stage for stage, _ in events[20:40]], ["speed"] * 20)
        self.assertEqual([stage for stage, _ in events[40:]], ["health", "speed"])
        self.assertTrue(all(status == "pass" for _, status in database.marked))
        log = output.getvalue()
        self.assertIn("HEALTH=PASS", log)
        self.assertIn("DOWNLOAD=PASS", log)
        self.assertIn("SPEED=250.00 KB/s", log)

    def test_logs_health_pass_download_fail_and_speed_per_config(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: True

        def fake_test_link(link, stage="all"):
            if stage == "health":
                return {
                    "status": "pass", "latency_ms": 20,
                    "probe_latency_ms": 20, "download_speed_kbps": None,
                    "test_duration_ms": 20, "details": "HEALTH=PASS",
                }
            return {
                "status": "fail", "latency_ms": 80,
                "probe_latency_ms": None, "download_speed_kbps": 18.25,
                "test_duration_ms": 80, "details": "SPEED=FAIL",
            }

        tester.test_link = fake_test_link
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            tested = tester.run_pending_tests(limit=1)

        self.assertEqual(tested, 1)
        self.assertIn("HEALTH=PASS", output.getvalue())
        self.assertIn("DOWNLOAD=FAIL", output.getvalue())
        self.assertIn("SPEED=18.25 KB/s", output.getvalue())

    def test_logs_health_failure_and_marks_download_not_run(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: True
        tester.test_link = lambda link, stage="all": {
            "status": "fail", "latency_ms": 40,
            "probe_latency_ms": None, "download_speed_kbps": None,
            "test_duration_ms": 40, "details": "HEALTH=FAIL",
        }

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            tested = tester.run_pending_tests(limit=1)

        self.assertEqual(tested, 1)
        self.assertIn("HEALTH=FAIL", output.getvalue())
        self.assertIn("DOWNLOAD=NOT_RUN", output.getvalue())
        self.assertIn("SPEED=N/A", output.getvalue())

    def test_refresh_cycle_tests_each_config_once_even_if_checked_within_last_hour(self):
        import tempfile
        from datetime import datetime, timedelta, timezone
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            settings = SimpleNamespace(
                sqlite_path=str(Path(directory) / "queue.sqlite3"),
                max_fail_streak=3,
            )
            database = Database(settings)
            database.init_schema()
            link_hash = database.insert_or_update_config(
                "fixture://queue", "fixture", "fixture-source", 1, None
            )
            database.mark_config_result(link_hash, "pass")
            cycle_started_at = (
                datetime.now(timezone.utc) - timedelta(minutes=60)
            ).isoformat().replace("+00:00", "Z")
            with database.connect() as conn:
                conn.execute(
                    "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                    ((datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat().replace("+00:00", "Z"), link_hash),
                )
            # A config already checked after this cycle began is not retested.
            self.assertEqual(
                database.fetch_pending_configs(limit=100, cycle_started_at=cycle_started_at),
                [],
            )
            with database.connect() as conn:
                conn.execute(
                    "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                    ((datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"), link_hash),
                )
            # The cycle intentionally ignores the one-hour interval: every
            # active config not yet checked in this cycle gets one attempt.
            pending = database.fetch_pending_configs(limit=100, cycle_started_at=cycle_started_at)
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["link_hash"], link_hash)

    def test_cycle_refresh_passes_marker_to_queue(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: True
        tester.test_link = lambda link, stage="all": {
            "status": "pass",
            "latency_ms": 1,
            "details": "fixture passed",
        }
        marker = object()

        with contextlib.redirect_stdout(io.StringIO()):
            tested = tester.run_pending_tests(limit=1, cycle_started_at=marker)

        self.assertEqual(tested, 1)
        self.assertIs(database.fetch_calls[0][3], marker)

    def test_inconclusive_test_result_is_persisted(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: True
        tester.test_link = lambda link, stage="all": {
            "status": "inconclusive",
            "latency_ms": 9000,
            "probe_latency_ms": None,
            "download_speed_kbps": 0,
            "test_duration_ms": 9000,
            "test_id": "inconclusive-fixture",
            "details": "direct fallback unavailable",
        }

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            tested = tester.run_pending_tests(limit=1)

        self.assertEqual(tested, 1)
        self.assertEqual(database.marked, [("unknown-0", "inconclusive")])

    def test_cancelled_test_is_never_persisted(self):
        database = FakeQueueDatabase()
        tester = ConfigTester(database)
        tester.internet_monitor.confirm_online = lambda: True
        tester.internet_monitor.is_online = lambda: False
        tester.test_link = lambda link, stage="all": {
            "status": "cancel",
            "test_id": "cancel-fixture",
            "details": "direct internet unavailable",
        }

        with contextlib.redirect_stdout(io.StringIO()):
            tested = tester.run_pending_tests(limit=1)

        self.assertEqual(tested, 0)
        self.assertEqual(database.marked, [])

    def test_worker_waits_for_direct_internet_then_resumes(self):
        states = iter([False, False, True])
        sleeps = []

        async def fake_sleep(seconds):
            sleeps.append(seconds)

        worker = Worker.__new__(Worker)
        worker.tester = SimpleNamespace(
            internet_monitor=SimpleNamespace(
                confirm_online=lambda: next(states)
            )
        )

        with patch("app.worker.asyncio.sleep", side_effect=fake_sleep):
            asyncio.run(worker._wait_for_direct_internet())

        self.assertEqual(sleeps, [5, 5])

    def test_worker_publishes_between_each_full_test_batch(self):
        events = []

        class FakeTester:
            def __init__(self):
                self.results = [100, 100, 23]
                self.internet_monitor = SimpleNamespace(confirm_online=lambda: True)

            def run_pending_tests(self, limit, cycle_started_at=None):
                events.append(("test", limit))
                return self.results.pop(0)

        class FakePublisher:
            async def publish_pending(self, limit):
                events.append(("publish", limit))
                return 12

        worker = Worker.__new__(Worker)
        worker.tester = FakeTester()
        worker.publisher = FakePublisher()
        worker.database = SimpleNamespace(
            delete_expired_configs=lambda max_age_hours: 0,
            get_config_refresh_cycle_started_at=lambda: None,
        )

        tested, published = asyncio.run(worker.run_test_publish_batches())

        self.assertEqual((tested, published), (223, 12))
        self.assertEqual(
            events,
            [
                ("test", 100),
                ("test", 100),
                ("test", 100),
                ("publish", 100),
            ],
        )

    def test_worker_test_only_drains_batches_without_publishing(self):
        events = []

        class FakeTester:
            def __init__(self):
                self.results = [100, 17]
                self.internet_monitor = SimpleNamespace(confirm_online=lambda: True)

            def run_pending_tests(self, limit, cycle_started_at=None):
                events.append(("test", limit))
                return self.results.pop(0)

        class FakePublisher:
            async def publish_pending(self, limit):
                events.append(("publish", limit))
                return 0

        worker = Worker.__new__(Worker)
        worker.tester = FakeTester()
        worker.publisher = FakePublisher()
        worker.database = SimpleNamespace(
            delete_expired_configs=lambda max_age_hours: 0,
            get_config_refresh_cycle_started_at=lambda: None,
        )

        tested, published = asyncio.run(worker.run_test_publish_batches(publish=False))

        self.assertEqual((tested, published), (117, 0))
        self.assertEqual(events, [("test", 100), ("test", 100)])


if __name__ == "__main__":
    unittest.main()
