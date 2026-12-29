import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from app.db import Database


class RetentionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "retention.sqlite3"),
            max_fail_streak=3,
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp.cleanup()

    def add_config(self, link="vless://retention@example.com:443?security=tls"):
        return self.database.insert_or_update_config(
            link, "vless", "retention-test", 1, None
        )

    def add_probe_result(self, link_hash, index, submitted_at=None, speed_status="PASS"):
        submitted = submitted_at or datetime.now(timezone.utc)
        created = submitted - timedelta(minutes=1)
        job_id = f"retention-job-{index}"
        self.database.save_probe_job(
            job_id, link_hash, 900 + index,
            created_at=created.isoformat().replace("+00:00", "Z"),
        )
        self.database.update_probe_job(job_id, "claimed", "probe-test")
        result = {
            "schema_version": 1,
            "job_id": job_id,
            "link_hash": link_hash,
            "probe_id": "probe-test",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": speed_status,
            "speed_kbps": 250.0 + index,
            "speed_bytes": 524288 if speed_status == "PASS" else 0,
            "direct_speed_kbps": 1000.0,
            "health_ttfb_ms": 100,
            "speed_ttfb_ms": 150,
            "duration_ms": 2000,
            "failure_reason": None,
            "network": {
                "transport": "CELLULAR",
                "plmn": "43235",
                "process_bound": True,
            },
            "submitted_at": submitted.isoformat().replace("+00:00", "Z"),
        }
        self.assertTrue(self.database.save_probe_result(job_id, link_hash, result))
        return job_id

    def test_only_three_latest_github_results_are_kept(self):
        link_hash = self.add_config()
        for index in range(5):
            self.database.mark_config_result(
                link_hash, "pass", details=f"HEALTH=PASS; SPEED=PASS; sample={index}"
            )
        # Operational rows are pruned by the explicit retention maintenance;
        # the permanent backend_test_history keeps every attempt.
        self.database.cleanup_retained_history(max_age_hours=24)
        with self.database.connect() as conn:
            rows = conn.execute(
                "SELECT details FROM config_checks WHERE link_hash=? "
                "ORDER BY checked_at DESC,id DESC",
                (link_hash,),
            ).fetchall()
        self.assertEqual(len(rows), 3)
        self.assertIn("sample=4", rows[0]["details"])
        self.assertIn("sample=2", rows[-1]["details"])

    def test_backend_health_fail_with_direct_internet_deletes_config(self):
        link_hash = self.add_config()
        self.database.mark_config_result(
            link_hash, "fail", details="HEALTH=FAIL", direct_internet_online=True
        )
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNone(row)

    def test_backend_health_fail_without_direct_internet_keeps_config(self):
        link_hash = self.add_config()
        self.database.mark_config_result(
            link_hash, "fail", details="HEALTH=FAIL", direct_internet_online=False
        )
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNotNone(row)

    def test_backend_speed_fail_after_health_pass_with_direct_internet_deletes_config(self):
        link_hash = self.add_config()
        self.database.mark_config_result(
            link_hash, "pass", details="HEALTH=PASS; SPEED=FAIL",
            direct_internet_online=True,
        )
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNone(row)

    def test_backend_speed_inconclusive_does_not_delete_config(self):
        link_hash = self.add_config()
        self.database.mark_config_result(
            link_hash, "pass", details="HEALTH=PASS; SPEED=INCONCLUSIVE",
            direct_internet_online=True,
        )
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNotNone(row)

    def test_three_consecutive_probe_download_failures_delete_config(self):
        link_hash = self.add_config()
        for index in range(3):
            self.add_probe_result(link_hash, index, speed_status="FAIL")
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNone(row)

    def test_three_latest_probe_results_without_any_speed_pass_delete_config(self):
        link_hash = self.add_config(
            "vless://mixed-nonpass@example.com:443?security=tls"
        )
        self.add_probe_result(link_hash, 1, speed_status="FAIL")
        self.add_probe_result(link_hash, 2, speed_status="INCONCLUSIVE")
        self.add_probe_result(link_hash, 3, speed_status="FAIL")
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNone(row)

    def test_one_proxy_download_pass_in_latest_three_probe_results_keeps_config(self):
        link_hash = self.add_config()
        self.add_probe_result(link_hash, 1, speed_status="PASS")
        self.add_probe_result(link_hash, 2, speed_status="FAIL")
        self.add_probe_result(link_hash, 3, speed_status="FAIL")
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertIsNotNone(row)

    def test_only_three_latest_probe_results_are_kept(self):
        link_hash = self.add_config()
        for index in range(5):
            self.add_probe_result(
                link_hash, index,
                datetime.now(timezone.utc) - timedelta(minutes=5-index),
            )
        with self.database.connect() as conn:
            rows = conn.execute(
                "SELECT COUNT(*) AS n FROM probe_results WHERE link_hash=?",
                (link_hash,),
            ).fetchone()
        self.assertEqual(rows["n"], 3)

    def test_24_hour_cleanup_deletes_old_terminal_jobs_but_preserves_active_jobs(self):
        link_hash = self.add_config()
        self.database.save_probe_job("old-completed", link_hash, 990)
        self.database.update_probe_job("old-completed", "completed", "probe-test", "{}")
        self.database.save_probe_job("old-error", link_hash, 991)
        self.database.update_probe_job("old-error", "error", "probe-test")
        self.database.save_probe_job("still-queued", link_hash, 992)
        self.database.save_probe_job("still-claimed", link_hash, 993)
        self.database.update_probe_job("still-claimed", "claimed", "probe-test")
        old = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat().replace("+00:00", "Z")
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE probe_jobs SET updated_at=? WHERE job_id IN ('old-completed','old-error')",
                (old,),
            )
        summary = self.database.cleanup_retained_history(max_age_hours=24)
        self.assertEqual(summary["terminal_operation_rows_deleted"], 2)
        with self.database.connect() as conn:
            statuses = {
                row["job_id"]: row["status"]
                for row in conn.execute(
                    "SELECT job_id,status FROM probe_jobs ORDER BY job_id"
                ).fetchall()
            }
        self.assertEqual(set(statuses), {"still-queued", "still-claimed"})

    def test_deleting_config_cascades_all_dependent_test_and_probe_data(self):
        link_hash = self.add_config()
        for index in range(3):
            self.add_probe_result(link_hash, index, speed_status="FAIL")
        with self.database.connect() as conn:
            counts = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}"
                    + (" WHERE link_hash=?" if table != "probe_jobs" else " WHERE link_hash=?"),
                    (link_hash,),
                ).fetchone()["n"]
                for table in ("raw_configs", "config_checks", "probe_jobs", "probe_results")
            }
        self.assertEqual(counts, {
            "raw_configs": 0,
            "config_checks": 0,
            "probe_jobs": 0,
            "probe_results": 0,
        })


    def test_age_based_cleanup_never_deletes_unknown_or_github_failed_configs(self):
        unknown_hash = self.add_config(
            "vless://unknown-old@example.com:443?security=tls"
        )
        failed_hash = self.add_config(
            "vless://github-failed-old@example.com:443?security=tls"
        )
        self.database.mark_config_result(
            failed_hash, "fail", details="backend test failed"
        )
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE raw_configs SET first_seen=strftime('%Y-%m-%dT%H:%M:%fZ','now','-30 days') "
                "WHERE link_hash IN (?,?)",
                (unknown_hash, failed_hash),
            )
            conn.execute(
                "UPDATE config_checks SET checked_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','-30 days') "
                "WHERE link_hash=?",
                (failed_hash,),
            )

        self.assertEqual(self.database.delete_expired_configs(max_age_hours=24), 0)
        with self.database.connect() as conn:
            remaining = {
                row["link_hash"]
                for row in conn.execute(
                    "SELECT link_hash FROM raw_configs WHERE link_hash IN (?,?)",
                    (unknown_hash, failed_hash),
                ).fetchall()
            }
        self.assertEqual(remaining, {unknown_hash, failed_hash})

    def test_active_probe_jobs_include_batch_siblings_and_orphan_release_is_age_gated(self):
        first_hash = self.add_config(
            "vless://active-one@example.com:443?security=tls"
        )
        second_hash = self.add_config(
            "vless://active-two@example.com:443?security=tls"
        )
        self.database.save_probe_job("active-job-one", first_hash, 9001)
        self.database.save_probe_job("active-job-two", second_hash, None)
        self.database.update_probe_job("active-job-one", "queued")
        self.database.update_probe_job("active-job-two", "claimed", "probe-device")

        active = self.database.get_active_probe_jobs()
        self.assertEqual(
            {row["job_id"] for row in active},
            {"active-job-one", "active-job-two"},
        )
        self.assertEqual(
            self.database.release_orphaned_probe_jobs(
                ["active-job-one"], older_than_minutes=120
            ),
            0,
        )

        with self.database.connect() as conn:
            conn.execute(
                "UPDATE probe_jobs SET updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','-3 hours') "
                "WHERE job_id='active-job-one'"
            )

        self.assertEqual(
            self.database.release_orphaned_probe_jobs(
                ["active-job-one"], older_than_minutes=120
            ),
            1,
        )
        with self.database.connect() as conn:
            statuses = {
                row["job_id"]: row["status"]
                for row in conn.execute(
                    "SELECT job_id,status FROM probe_jobs WHERE job_id LIKE 'active-job-%'"
                ).fetchall()
            }
        self.assertEqual(
            statuses,
            {"active-job-one": "error", "active-job-two": "claimed"},
        )


if __name__ == "__main__":
    unittest.main()
