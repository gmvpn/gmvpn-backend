import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.config import Settings
from app.db import Database


class PartialSpeedSubscriptionTests(unittest.TestCase):
    def test_only_timed_partial_speed_with_positive_measurement_is_publishable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            settings = Settings(
                telegram_api_id=0,
                telegram_api_hash="",
                telegram_session="",
                sqlite_path=str(Path(temp_dir) / "backend.sqlite3"),
            )
            database = Database(settings)
            database.init_schema()
            checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            network = json.dumps({
                "transport": "CELLULAR",
                "plmn": "43235",
                "process_bound": True,
            })

            cases = [
                ("vless://partial@example.com:443?security=tls", "job-partial", 42.5,
                 "FAIL", "5-second download window elapsed; partial throughput retained: 212500/262144 bytes"),
                ("vless://partial-inconclusive@example.com:443?security=tls", "job-partial-inconclusive", 20.0,
                 "INCONCLUSIVE", "5-second download window elapsed; partial throughput retained: 100000/262144 bytes"),
                ("vless://unrelated-failure@example.com:443?security=tls", "job-failed", 18.0,
                 "FAIL", "Connection reset before the five-second measurement window"),
            ]

            for link, job_id, speed, speed_status, reason in cases:
                link_hash = database.insert_or_update_config(
                    link, "vless", "unit-test", 1, datetime.now(timezone.utc)
                )
                with database.connect() as conn:
                    conn.execute(
                        "UPDATE raw_configs SET last_status='pass',last_test_core='xray' WHERE link_hash=?",
                        (link_hash,),
                    )
                    conn.execute(
                        "INSERT INTO config_checks(link_hash,status,checked_at) VALUES(?,'pass',?)",
                        (link_hash, checked_at),
                    )
                    conn.execute(
                        """INSERT INTO probe_jobs(
                            job_id,link_hash,issue_number,status,created_at,updated_at,probe_id
                        ) VALUES(?,?,?,'completed',?,?,?)""",
                        (job_id, link_hash, 100 + len(job_id), checked_at, checked_at, "probe-test"),
                    )
                    conn.execute(
                        """INSERT INTO probe_results(
                            job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                            speed_kbps,failure_reason,network_json,submitted_at
                        ) VALUES(?,?,?,'PASS','PASS',?,?,?, ?,?)""",
                        (job_id, link_hash, "probe-test", speed_status, speed, reason, network, checked_at),
                    )

            published = database.get_ranked_subscription_configs(limit=50)
            self.assertIn(cases[0][0], published)
            self.assertIn(cases[1][0], published)
            self.assertNotIn(cases[2][0], published)
            self.assertLess(published.index(cases[0][0]), published.index(cases[1][0]))


if __name__ == "__main__":
    unittest.main()
