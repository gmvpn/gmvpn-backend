import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from app.db import Database


class SchedulerLeaseRecoveryTests(unittest.TestCase):
    def make_connection(self, started_at):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("""
            CREATE TABLE scheduler_state(
                id INTEGER PRIMARY KEY,
                last_run_started_at TEXT,
                last_test_finished_at TEXT,
                next_run_at TEXT,
                run_status TEXT NOT NULL
            )
        """)
        conn.execute(
            "INSERT INTO scheduler_state(id,last_run_started_at,run_status) VALUES(1,?,'running')",
            (started_at,),
        )
        return conn

    def test_recent_running_lease_is_not_recovered(self):
        from check_schedule import recover_stale_running_lease

        now = datetime.now(timezone.utc)
        started = (now - timedelta(hours=5, minutes=59)).isoformat().replace("+00:00", "Z")
        conn = self.make_connection(started)
        try:
            self.assertFalse(recover_stale_running_lease(conn, now=now))
            self.assertEqual(
                conn.execute("SELECT run_status FROM scheduler_state WHERE id=1").fetchone()[0],
                "running",
            )
        finally:
            conn.close()

    def test_lease_beyond_github_hard_timeout_is_recovered_with_short_backoff(self):
        from check_schedule import recover_stale_running_lease

        now = datetime.now(timezone.utc)
        started = (now - timedelta(hours=6, minutes=11)).isoformat().replace("+00:00", "Z")
        conn = self.make_connection(started)
        try:
            self.assertTrue(recover_stale_running_lease(conn, now=now))
            row = conn.execute(
                "SELECT run_status,next_run_at FROM scheduler_state WHERE id=1"
            ).fetchone()
            self.assertEqual(row["run_status"], "failed")
            next_run = datetime.fromisoformat(row["next_run_at"].replace("Z", "+00:00"))
            self.assertGreater(next_run, now)
            self.assertLessEqual(next_run, now + timedelta(minutes=16))
        finally:
            conn.close()

    def test_terminal_github_run_releases_lease_before_hard_timeout(self):
        from check_schedule import recover_stale_running_lease

        now = datetime.now(timezone.utc)
        started = (now - timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
        conn = self.make_connection(started)
        conn.execute("ALTER TABLE scheduler_state ADD COLUMN github_run_id TEXT")
        conn.execute("UPDATE scheduler_state SET github_run_id='52052237319' WHERE id=1")
        try:
            self.assertTrue(recover_stale_running_lease(
                conn, now=now,
                run_state_lookup=lambda run_id: ("completed", "cancelled"),
            ))
            row = conn.execute(
                "SELECT run_status,github_run_id FROM scheduler_state WHERE id=1"
            ).fetchone()
            self.assertEqual(row["run_status"], "failed")
            self.assertIsNone(row["github_run_id"])
        finally:
            conn.close()

    def test_active_github_run_is_never_recovered_even_after_timeout(self):
        from check_schedule import recover_stale_running_lease

        now = datetime.now(timezone.utc)
        started = (now - timedelta(hours=7)).isoformat().replace("+00:00", "Z")
        conn = self.make_connection(started)
        conn.execute("ALTER TABLE scheduler_state ADD COLUMN github_run_id TEXT")
        conn.execute("UPDATE scheduler_state SET github_run_id='12345' WHERE id=1")
        try:
            self.assertFalse(recover_stale_running_lease(
                conn, now=now,
                run_state_lookup=lambda run_id: ("in_progress", None),
            ))
            self.assertEqual(
                conn.execute("SELECT run_status FROM scheduler_state WHERE id=1").fetchone()[0],
                "running",
            )
        finally:
            conn.close()

    def test_github_api_error_fails_closed_and_preserves_lease(self):
        from check_schedule import recover_stale_running_lease

        now = datetime.now(timezone.utc)
        started = (now - timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
        conn = self.make_connection(started)
        conn.execute("ALTER TABLE scheduler_state ADD COLUMN github_run_id TEXT")
        conn.execute("UPDATE scheduler_state SET github_run_id='12345' WHERE id=1")
        try:
            def unavailable(_run_id):
                raise RuntimeError("API unavailable")
            self.assertFalse(recover_stale_running_lease(
                conn, now=now, run_state_lookup=unavailable,
            ))
            self.assertEqual(
                conn.execute("SELECT run_status FROM scheduler_state WHERE id=1").fetchone()[0],
                "running",
            )
        finally:
            conn.close()

    def test_running_lease_without_timestamp_is_not_stolen(self):
        from check_schedule import recover_stale_running_lease

        conn = self.make_connection(None)
        try:
            self.assertFalse(recover_stale_running_lease(conn))
            self.assertEqual(
                conn.execute("SELECT run_status FROM scheduler_state WHERE id=1").fetchone()[0],
                "running",
            )
        finally:
            conn.close()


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

    def test_probe_request_runs_after_terminal_lease_recovery_without_faking_completion(self):
        from check_schedule import recover_stale_running_lease

        # A real cycle completed before this Probe request was created.
        self.assertTrue(self.database.try_mark_run_started())
        self.database.mark_run_finished(success=True)
        request_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        before = self.database.get_scheduler_state()["last_test_finished_at"]

        # Simulate a later workflow that was cancelled while holding the lease.
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE scheduler_state SET run_status='running', "
                "last_run_started_at=?, github_run_id='12345' WHERE id=1",
                ((datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat().replace("+00:00", "Z"),),
            )

        with self.database.connect() as conn:
            self.assertTrue(recover_stale_running_lease(
                conn,
                now=datetime.now(timezone.utc),
                run_state_lookup=lambda _run_id: ("completed", "cancelled"),
            ))

        after = self.database.get_scheduler_state()
        self.assertEqual(after["run_status"], "failed")
        self.assertEqual(after["last_test_finished_at"], before)

        # The request is newer than the last REAL cycle, so recovery must not
        # suppress it; force bypasses cooldown but still respects active lease.
        self.assertTrue(self.database.try_mark_run_started(
            force=True, request_created_at=request_time
        ))
        self.assertEqual(self.database.get_scheduler_state()["run_status"], "running")

    def test_yielded_run_preserves_last_completed_cycle_and_retries_in_15_minutes(self):
        self.assertTrue(self.database.try_mark_run_started())
        self.database.mark_run_finished(success=True)
        before = self.database.get_scheduler_state()["last_test_finished_at"]

        self.assertTrue(self.database.try_mark_run_started(force=True))
        self.database.mark_run_yielded()
        state = self.database.get_scheduler_state()

        self.assertEqual(state["run_status"], "yielded")
        self.assertEqual(state["last_test_finished_at"], before)
        next_run = datetime.fromisoformat(state["next_run_at"].replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        self.assertGreaterEqual(next_run, now + timedelta(minutes=14))
        self.assertLessEqual(next_run, now + timedelta(minutes=16))
        self.assertTrue(self.database.try_mark_run_started(force=True))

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
