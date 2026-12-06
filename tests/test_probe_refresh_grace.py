import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import Settings
from app.db import Database


class ProbeRefreshGracePublicationTests(unittest.TestCase):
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
        self.link = "vless://refresh-grace@example.com:443?security=tls"
        self.link_hash = self.database.insert_or_update_config(
            self.link, "vless", "unit-test", 1, datetime.now(timezone.utc)
        )
        now = datetime.now(timezone.utc)
        self.latest_check = (now - timedelta(minutes=1)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
        self.old_probe = (now - timedelta(minutes=2)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
        network = json.dumps({
            "transport": "CELLULAR",
            "plmn": "43235",
            "process_bound": True,
        })
        with self.database.connect() as conn:
            conn.execute(
                """UPDATE raw_configs
                   SET last_status='pass',last_test_core='xray',is_active=1
                   WHERE link_hash=?""",
                (self.link_hash,),
            )
            conn.execute(
                """INSERT INTO config_checks(link_hash,status,checked_at)
                   VALUES(?,'pass',?)""",
                (self.link_hash, self.latest_check),
            )
            conn.execute(
                """INSERT INTO probe_jobs(
                       job_id,link_hash,issue_number,status,created_at,updated_at,probe_id
                   ) VALUES('old-probe-job',?,901,'completed',?,?, 'probe-test')""",
                (self.link_hash, self.old_probe, self.old_probe),
            )
            conn.execute(
                """INSERT INTO probe_results(
                       job_id,link_hash,probe_id,overall_status,health_status,
                       speed_status,speed_kbps,failure_reason,network_json,submitted_at
                   ) VALUES(
                       'old-probe-job',?,'probe-test','PASS','PASS','PASS',
                       120.0,'completed speed sample',?,?
                   )""",
                (self.link_hash, network, self.old_probe),
            )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_old_probe_pass_remains_publishable_while_new_probe_job_is_pending(self):
        with self.database.connect() as conn:
            conn.execute(
                """INSERT INTO probe_jobs(
                       job_id,link_hash,issue_number,status,created_at,updated_at
                   ) VALUES(
                       'new-probe-job',?,902,'queued',
                       strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                       strftime('%Y-%m-%dT%H:%M:%fZ','now')
                   )""",
                (self.link_hash,),
            )

        self.assertIn(self.link, self.database.get_ranked_subscription_configs())

    def test_old_probe_pass_is_not_enough_without_pending_refresh_job(self):
        self.assertNotIn(self.link, self.database.get_ranked_subscription_configs())

    def test_new_backend_fail_still_removes_config_even_if_probe_is_pending(self):
        with self.database.connect() as conn:
            conn.execute(
                """UPDATE config_checks SET status='fail'
                   WHERE link_hash=? AND checked_at=?""",
                (self.link_hash, self.latest_check),
            )
            conn.execute(
                """UPDATE raw_configs SET last_status='fail' WHERE link_hash=?""",
                (self.link_hash,),
            )
            conn.execute(
                """INSERT INTO probe_jobs(
                       job_id,link_hash,issue_number,status,created_at,updated_at
                   ) VALUES(
                       'new-probe-job',?,903,'queued',
                       strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                       strftime('%Y-%m-%dT%H:%M:%fZ','now')
                   )""",
                (self.link_hash,),
            )

        self.assertNotIn(self.link, self.database.get_ranked_subscription_configs())


if __name__ == "__main__":
    unittest.main()
