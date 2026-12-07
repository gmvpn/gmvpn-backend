import tempfile
import threading
import unittest
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from app.db import Database


class SchedulerSerializationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "scheduler.sqlite3"),
            max_fail_streak=3,
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp.cleanup()

    def test_only_one_concurrent_invocation_can_acquire_scheduler_lease(self):
        barrier = threading.Barrier(2)

        def acquire():
            barrier.wait(timeout=5)
            return self.database.try_mark_run_started()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: acquire(), range(2)))

        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(self.database.get_scheduler_state()["run_status"], "running")

    def test_cooldown_is_measured_from_completion_and_force_does_not_break_active_lock(self):
        self.assertTrue(self.database.try_mark_run_started())
        self.database.mark_run_finished(success=True)

        self.assertFalse(self.database.try_mark_run_started())
        self.assertTrue(self.database.try_mark_run_started(force=True))
        self.assertFalse(self.database.try_mark_run_started(force=True))

    def test_delayed_probe_force_request_is_satisfied_by_later_completed_cycle(self):
        self.assertTrue(self.database.try_mark_run_started())
        self.database.mark_run_finished(success=True)

        # The Probe request was created before that run finished, but its
        # GitHub Actions workflow was delayed in the runner queue.
        state = self.database.get_scheduler_state()
        request_time = state["last_run_started_at"]
        self.assertFalse(self.database.try_mark_run_started(
            force=True, request_created_at=request_time
        ))

    def test_probe_force_request_bypasses_cooldown_when_not_already_satisfied(self):
        self.assertTrue(self.database.try_mark_run_started())
        self.database.mark_run_finished(success=True)
        state = self.database.get_scheduler_state()
        request_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        self.assertTrue(self.database.try_mark_run_started(
            force=True, request_created_at=request_time
        ))
        self.assertEqual(self.database.get_scheduler_state()["run_status"], "running")

    def test_failed_run_also_sets_one_hour_cooldown(self):
        self.assertTrue(self.database.try_mark_run_started())
        self.database.mark_run_finished(success=False)

        state = self.database.get_scheduler_state()
        self.assertEqual(state["run_status"], "failed")
        self.assertIsNotNone(state["last_test_finished_at"])
        self.assertIsNotNone(state["next_run_at"])
        self.assertFalse(self.database.scheduler_is_due())


if __name__ == "__main__":
    unittest.main()
