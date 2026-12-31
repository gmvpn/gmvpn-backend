import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import Settings
from app.db import Database


class ProbeOnlySubscriptionGateTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        settings = Settings(
            telegram_api_id=0,
            telegram_api_hash="",
            telegram_session="",
            sqlite_path=str(Path(self.temp_dir.name) / "backend.sqlite3"),
        )
        self.database = Database(settings)
        self.database.init_schema()
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        self.temp_dir.cleanup()

    def add_probe(self, suffix, speed_status, speed_kbps, age_hours=1,
                  backend_status="pass", health_status="PASS", network_json=None,
                  create_job=False):
        link = f"vless://{suffix}@example.com:443?security=tls"
        link_hash = self.database.insert_or_update_config(
            link, "vless", "unit-test", 1, self.now
        )
        submitted = (self.now - timedelta(hours=age_hours)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
        job_id = f"job-{suffix}"
        self.database.mark_config_result(
            link_hash, backend_status, details="publication gate fixture", test_core="hiddify-core"
        )
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE raw_configs SET last_status=?,last_test_core='hiddify-core',is_active=1 WHERE link_hash=?",
                (backend_status, link_hash),
            )
            if create_job:
                conn.execute(
                    """INSERT INTO probe_jobs(job_id,link_hash,status,created_at,updated_at,probe_id)
                       VALUES(?,?,'queued',?,?,?)""",
                    (job_id, link_hash, submitted, submitted, "probe-test"),
                )
            conn.execute(
                """INSERT INTO probe_results(
                    job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                    speed_kbps,speed_bytes,network_json,submitted_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (job_id, link_hash, "probe-test", "FAIL", health_status, speed_status,
                 speed_kbps, 524288 if speed_status == "PASS" else 0, network_json, submitted),
            )
        return link

    def test_recent_speed_pass_and_over_40_kbps_are_both_required(self):
        pass_zero = self.add_probe("pass-zero", "PASS", 0)
        fail_positive = self.add_probe("fail-positive", "FAIL", 0.25)
        inconclusive_positive = self.add_probe("inconclusive-positive", "INCONCLUSIVE", 1.5)
        fail_zero = self.add_probe("fail-zero", "FAIL", 0)
        no_status_positive = self.add_probe("unknown-positive", None, 2.0)
        fail_over_threshold = self.add_probe("fail-over-threshold", "FAIL", 40.0)
        pass_over_threshold = self.add_probe("pass-over-threshold", "PASS", 40.1)

        # A prior PASS must not combine with a newer fast FAIL.
        pass_low_then_fast_fail = self.add_probe("pass-low-then-fast-fail", "PASS", 50)
        pass_low_hash = self.database.hash_link(pass_low_then_fast_fail)
        newer = (self.now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self.database.connect() as conn:
            conn.execute(
                """INSERT INTO probe_results(
                    job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                    speed_kbps,speed_bytes,submitted_at
                ) VALUES('newest-fast-fail',?,'probe-test','FAIL','PASS','FAIL',25,0,?)""",
                (pass_low_hash, newer),
            )

        published = self.database.get_ranked_subscription_configs(limit=50)
        self.assertEqual(set(published), {pass_over_threshold})
        self.assertNotIn(pass_zero, published)
        self.assertNotIn(fail_over_threshold, published)

    def test_probe_result_older_than_24_hours_is_not_publishable(self):
        stale = self.add_probe("stale", "PASS", 100, age_hours=24.1)
        fresh = self.add_probe("fresh", "PASS", 40.1, age_hours=23.9)
        published = self.database.get_ranked_subscription_configs(limit=50)
        self.assertNotIn(stale, published)
        self.assertIn(fresh, published)

    def test_latest_failed_speed_result_blocks_older_success(self):
        link = self.add_probe("latest-controls", "PASS", 50, age_hours=2)
        link_hash = self.database.hash_link(link)
        newer = (self.now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self.database.connect() as conn:
            conn.execute(
                """INSERT INTO probe_results(
                    job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                    speed_kbps,speed_bytes,submitted_at
                ) VALUES('newest-result',?,'probe-test','PASS','PASS','FAIL',0,0,?)""",
                (link_hash, newer),
            )
        self.assertNotIn(link, self.database.get_ranked_subscription_configs())

    def test_backend_fail_and_probe_health_fail_block_publication(self):
        link = self.add_probe(
            "independent", "FAIL", 40.0, backend_status="fail",
            health_status="FAIL", network_json=None, create_job=False
        )
        link_hash = self.database.hash_link(link)
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE probe_results SET speed_kbps=40 WHERE link_hash=?",
                (link_hash,),
            )
        self.assertNotIn(link, self.database.get_ranked_subscription_configs())


if __name__ == "__main__":
    unittest.main()
