import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.db import Database
from main import format_config_stats


class ConfigStatsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "test.sqlite3"),
            max_fail_streak=3,
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp.cleanup()

    def add_config(self, link="fixture://example", status=None):
        link_hash = self.database.insert_or_update_config(
            link, "fixture", "fixture-source", 1, None
        )
        if status:
            self.database.mark_config_result(link_hash, status, latency_ms=12)
        return link_hash

    def add_mobile_pass(self, job_id, link_hash, issue_number):
        self.database.save_probe_job(job_id, link_hash, issue_number)
        self.database.update_probe_job(job_id, "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": job_id,
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "PASS",
            "speed_kbps": 250.0,
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        self.database.save_probe_result(job_id, link_hash, result)

    def test_pending_configs_use_global_priority_and_one_hour_retest_floor(self):
        pass_hash = self.add_config("fixture://pass", "pass")
        fail_hash = self.add_config("fixture://fail", "fail")
        unknown_hash = self.add_config("fixture://unknown")
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                ((datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat(), pass_hash),
            )
            conn.execute(
                "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                ((datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(), fail_hash),
            )
        pending = self.database.fetch_pending_configs(limit=10)
        hashes = [item["link_hash"] for item in pending]
        self.assertNotIn(pass_hash, hashes)
        self.assertIn(fail_hash, hashes)
        self.assertIn(unknown_hash, hashes)
        self.assertEqual(pending[0]["last_status"], "unknown")

    def test_cycle_queue_preserves_one_hour_floor(self):
        link_hash = self.add_config(status="pass")
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                ((datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat(), link_hash),
            )
        self.assertEqual(
            self.database.fetch_pending_configs(limit=10, cycle_started_at="cycle-marker"),
            [],
        )

    def test_cycle_queue_excludes_configs_already_tested_in_current_cycle(self):
        older_hash = self.add_config("fixture://before-cycle", "pass")
        current_hash = self.add_config("fixture://during-cycle", "pass")
        cycle_started = datetime.now(timezone.utc) - timedelta(hours=2)
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                ((cycle_started - timedelta(hours=1)).isoformat(), older_hash),
            )
            conn.execute(
                "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                ((cycle_started + timedelta(minutes=30)).isoformat(), current_hash),
            )
        pending = self.database.fetch_pending_configs(
            limit=10, cycle_started_at=cycle_started.isoformat()
        )
        self.assertEqual([item["link_hash"] for item in pending], [older_hash])

    def test_never_tested_configs_are_prioritized_over_old_non_passes(self):
        failed_hash = self.add_config("fixture://failed-priority", "fail")
        self.database.mark_config_result(failed_hash, "fail", details="second failure")
        unknown_hash = self.add_config("fixture://never-tested")
        pending = self.database.fetch_pending_configs(limit=10)
        self.assertEqual(pending[0]["link_hash"], unknown_hash)

    def test_pass_result_is_persisted_and_resets_non_pass_streak(self):
        link_hash = self.add_config("fixture://streak")
        self.database.mark_config_result(link_hash, "error", details="temporary")
        self.database.mark_config_result(link_hash, "pass", latency_ms=12, details="passed")
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT last_status,fail_streak,pass_streak FROM raw_configs WHERE link_hash=?",
                (link_hash,),
            ).fetchone()
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM config_checks WHERE link_hash=?",
                (link_hash,),
            ).fetchone()["n"]
        self.assertEqual(row["last_status"], "pass")
        self.assertEqual(row["fail_streak"], 0)
        self.assertEqual(row["pass_streak"], 1)
        self.assertEqual(count, 2)

    def test_error_result_is_normalized_to_inconclusive_and_does_not_count_as_fail(self):
        link_hash = self.add_config("fixture://error")
        self.database.mark_config_result(link_hash, "error", details="Xray binary missing")
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT last_status,fail_streak FROM raw_configs WHERE link_hash=?",
                (link_hash,),
            ).fetchone()
        self.assertEqual(row["last_status"], "unknown")
        self.assertEqual(row["fail_streak"], 0)
        with self.database.connect() as conn:
            check = conn.execute(
                "SELECT status FROM config_checks WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertEqual(check["status"], "inconclusive")

    def test_three_failures_are_retained_until_a_verified_replacement_exists(self):
        old_hash = self.add_config("fixture://old-failed")
        for _ in range(3):
            self.database.mark_config_result(old_hash, "fail", details="proxy failed")

        with self.database.connect() as conn:
            old = conn.execute(
                "SELECT fail_streak FROM raw_configs WHERE link_hash=?", (old_hash,)
            ).fetchone()
        self.assertIsNotNone(old)
        self.assertEqual(old["fail_streak"], 3)
        self.assertEqual(
            [item["link_hash"] for item in self.database.get_replacement_candidates()],
            [old_hash],
        )

        self.assertFalse(self.database.replace_failed_config(
            old_link_hash=old_hash,
            new_link="fixture://unverified",
            protocol="fixture",
            channel="subscription-test",
            result={"status": "fail", "details": "candidate failed"},
        ))
        with self.database.connect() as conn:
            self.assertIsNotNone(conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (old_hash,)
            ).fetchone())

    def test_verified_subscription_candidate_is_committed_before_old_config_delete(self):
        old_hash = self.add_config("fixture://old-to-replace")
        for _ in range(3):
            self.database.mark_config_result(old_hash, "fail", details="proxy failed")

        replacement_link = "fixture://verified-replacement"
        committed = self.database.replace_failed_config(
            old_link_hash=old_hash,
            new_link=replacement_link,
            protocol="fixture",
            channel="subscription-test",
            result={
                "status": "pass",
                "latency_ms": 24,
                "probe_latency_ms": 30,
                "download_speed_kbps": 0,
                "test_duration_ms": 800,
                "details": "Xray Health PASS",
            },
        )
        self.assertTrue(committed)
        new_hash = self.database.hash_link(replacement_link)
        with self.database.connect() as conn:
            old = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (old_hash,)
            ).fetchone()
            new = conn.execute(
                "SELECT last_status,fail_streak,last_test_core FROM raw_configs WHERE link_hash=?",
                (new_hash,),
            ).fetchone()
            check = conn.execute(
                "SELECT status,details FROM config_checks WHERE link_hash=? ORDER BY id DESC LIMIT 1",
                (new_hash,),
            ).fetchone()
        self.assertIsNone(old)
        self.assertEqual(new["last_status"], "pass")
        self.assertEqual(new["fail_streak"], 0)
        self.assertEqual(new["last_test_core"], "xray")
        self.assertEqual(check["status"], "pass")
        self.assertIn("Health PASS", check["details"])

    def test_existing_unverified_subscription_entry_can_be_promoted_to_replacement(self):
        old_hash = self.add_config("fixture://old-existing-candidate")
        for _ in range(3):
            self.database.mark_config_result(old_hash, "fail")
        replacement_hash = self.add_config("fixture://already-ingested-candidate")
        self.assertTrue(self.database.is_subscription_replacement_candidate(
            "fixture://already-ingested-candidate", old_hash
        ))
        committed = self.database.replace_failed_config(
            old_link_hash=old_hash,
            new_link="fixture://already-ingested-candidate",
            protocol="fixture",
            channel="subscription-test",
            result={"status": "pass", "details": "Health PASS"},
        )
        self.assertTrue(committed)
        with self.database.connect() as conn:
            self.assertIsNone(conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (old_hash,)
            ).fetchone())
            self.assertEqual(conn.execute(
                "SELECT last_status FROM raw_configs WHERE link_hash=?", (replacement_hash,)
            ).fetchone()["last_status"], "pass")

    def test_database_returns_totals_and_counts_by_status(self):
        self.add_config("fixture://pass", "pass")
        self.add_config("fixture://fail", "fail")
        self.add_config("fixture://unknown")
        stats = self.database.get_config_stats()
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["active"], 3)
        self.assertEqual(stats["inactive"], 0)
        self.assertEqual(stats["statuses"]["pass"], 1)
        self.assertEqual(stats["statuses"]["fail"], 1)
        self.assertEqual(stats["statuses"]["unknown"], 1)

    def test_stats_output_separates_all_known_and_other_statuses(self):
        output = format_config_stats({
            "total": 16, "active": 15, "inactive": 1, "published": 1,
            "statuses": {"pass": 1, "fail": 1, "error": 2, "inconclusive": 3, "unknown": 4, "custom": 5},
        })
        self.assertEqual(output.splitlines(), [
            "📊 وضعیت کانفیگ‌ها", "سالم: 1", "خراب: 1", "خطای تست: 2",
            "نامشخص: 3", "تست‌نشده: 4", "سایر وضعیت‌ها: 5", "کل: 16",
        ])

    def test_expired_config_cleanup_deletes_old_unknown_and_fail_rows(self):
        old = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
        unknown_hash = self.add_config("fixture://old-unknown")
        fail_hash = self.add_config("fixture://old-fail", "fail")
        with self.database.connect() as conn:
            conn.execute("UPDATE raw_configs SET first_seen=? WHERE link_hash=?", (old, unknown_hash))
            conn.execute("UPDATE config_checks SET checked_at=? WHERE link_hash=?", (old, fail_hash))
        with patch("builtins.print"):
            deleted = self.database.delete_expired_configs(max_age_hours=24)
        self.assertEqual(deleted, 1)
        with self.database.connect() as conn:
            remaining = conn.execute("SELECT COUNT(*) AS n FROM raw_configs").fetchone()["n"]
            retained_fail = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (fail_hash,)
            ).fetchone()
        self.assertEqual(remaining, 1)
        self.assertIsNotNone(retained_fail)


    def test_ranked_subscription_uses_only_recent_probe_download_results(self):
        slow_hash = self.add_config("fixture://slow")
        fast_hash = self.add_config("fixture://fast")
        failed_hash = self.add_config("fixture://failed")
        self.database.mark_config_result(slow_hash, "fail", download_speed_kbps=1)
        self.database.mark_config_result(fast_hash, "inconclusive", download_speed_kbps=2)
        self.database.mark_config_result(failed_hash, "fail", download_speed_kbps=3)
        self.add_mobile_pass("job-slow", slow_hash, 701)
        self.add_mobile_pass("job-fast", fast_hash, 702)
        self.add_mobile_pass("job-failed", failed_hash, 703)
        with self.database.connect() as conn:
            conn.execute("UPDATE probe_results SET speed_status='FAIL',speed_kbps=120 WHERE job_id='job-slow'")
            conn.execute("UPDATE probe_results SET speed_status='FAIL',speed_kbps=850 WHERE job_id='job-fast'")
            conn.execute("UPDATE probe_results SET speed_status='FAIL',speed_kbps=0 WHERE job_id='job-failed'")
        self.assertEqual(
            self.database.get_ranked_subscription_configs(limit=10),
            ["fixture://fast", "fixture://slow"],
        )

    def test_backend_age_does_not_affect_fresh_probe_publication(self):
        link_hash = self.add_config("fixture://stale-xray")
        self.database.mark_config_result(link_hash, "pass", latency_ms=10)
        stale = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE config_checks SET checked_at=? WHERE link_hash=?",
                (stale, link_hash),
            )
        self.add_mobile_pass("job-stale-xray", link_hash, 704)
        self.assertEqual(self.database.get_probe_candidates(), [])
        self.assertEqual(
            self.database.get_ranked_subscription_configs(),
            ["fixture://stale-xray"],
        )

    def test_subscription_ignores_legacy_non_xray_pass_results(self):
        link_hash = self.add_config("fixture://legacy-core")
        self.database.mark_config_result(
            link_hash, "pass", probe_latency_ms=10, download_speed_kbps=500,
            test_core="legacy-core",
        )
        self.assertEqual(self.database.get_ranked_subscription_configs(limit=10), [])

        self.database.mark_config_result(
            link_hash, "pass", probe_latency_ms=8, download_speed_kbps=600,
            test_core="xray",
        )
        # An Xray PASS alone is not enough; mobile Health must independently pass.
        self.assertEqual(self.database.get_ranked_subscription_configs(limit=10), [])
        self.add_mobile_pass("job-legacy-core", link_hash, 703)
        self.assertEqual(
            self.database.get_ranked_subscription_configs(limit=10),
            ["fixture://legacy-core"],
        )

    def test_scheduler_waits_one_hour_after_completed_operation(self):
        self.assertTrue(self.database.scheduler_is_due())
        self.database.mark_run_started()
        self.assertEqual(self.database.get_scheduler_state()["run_status"], "running")
        self.database.mark_run_finished(success=True)
        state = self.database.get_scheduler_state()
        self.assertEqual(state["run_status"], "completed")
        self.assertIsNotNone(state["last_test_finished_at"])
        self.assertIsNotNone(state["next_run_at"])
        self.assertFalse(self.database.scheduler_is_due())

    def test_interrupted_run_recovery_sets_one_hour_cooldown(self):
        self.database.mark_run_started()
        self.database.recover_interrupted_run()
        state = self.database.get_scheduler_state()
        self.assertEqual(state["run_status"], "failed")
        self.assertFalse(self.database.scheduler_is_due())


    def test_sqlite_serializes_concurrent_writers_without_losing_rows(self):
        from concurrent.futures import ThreadPoolExecutor

        def insert(index):
            return self.database.insert_or_update_config(
                f"fixture://parallel/{index}", "fixture", "parallel-test", index, None
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            hashes = list(pool.map(insert, range(24)))

        self.assertEqual(len(set(hashes)), 24)
        with self.database.connect() as conn:
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM raw_configs WHERE channel='parallel-test'"
            ).fetchone()["n"]
        self.assertEqual(count, 24)


if __name__ == "__main__":
    unittest.main()
