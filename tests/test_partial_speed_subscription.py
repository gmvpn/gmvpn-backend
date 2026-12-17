import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import Settings
from app.db import Database


class PartialSpeedSubscriptionTests(unittest.TestCase):
    def test_one_of_two_latest_probe_speed_results_must_reach_40_kbps(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            settings = Settings(
                telegram_api_id=0,
                telegram_api_hash="",
                telegram_session="",
                sqlite_path=str(Path(temp_dir) / "backend.sqlite3"),
            )
            database = Database(settings)
            database.init_schema()

            now = datetime.now(timezone.utc)
            cases = [
                # The older of the two latest results qualifies.
                ("vless://older-pass@example.com:443", [12.0, 45.0], True),
                # The latest result qualifies.
                ("vless://latest-pass@example.com:443", [55.0, 8.0], True),
                # Exactly 40 KB/s qualifies.
                ("vless://threshold@example.com:443", [40.0, 0.0], True),
                # Positive speed alone is no longer sufficient.
                ("vless://below-threshold@example.com:443", [39.9, 20.0], False),
                # A PASS verdict without the required measured speed is not enough.
                ("vless://pass-without-speed@example.com:443", [0.0, 0.0], False, "PASS", "PASS"),
                ("vless://probe-health-fail@example.com:443", [80.0, 0.0], False, "PASS", "FAIL"),
                ("vless://backend-fail@example.com:443", [80.0, 0.0], False, "FAIL", "PASS"),
            ]

            for case_index, (link, speeds, _expected, backend_status, probe_health) in enumerate(cases):
                link_hash = database.insert_or_update_config(
                    link, "vless", "unit-test", case_index + 1, now
                )
                with database.connect() as conn:
                    conn.execute(
                        "UPDATE raw_configs SET last_status='pass',last_test_core='xray' WHERE link_hash=?",
                        (link_hash,),
                    )
                    backend_checked_at = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    conn.execute(
                        """INSERT INTO config_checks(
                            link_hash,status,details,checked_at,test_core
                        ) VALUES(?,?,?,?,'xray')""",
                        (link_hash, backend_status.lower(), "unit-test", backend_checked_at),
                    )
                    for result_index, speed in enumerate(speeds):
                        submitted_at = (now - timedelta(minutes=2 - result_index)).strftime(
                            "%Y-%m-%dT%H:%M:%S.%fZ"
                        )
                        job_id = f"job-{case_index}-{result_index}"
                        conn.execute(
                            """INSERT INTO probe_jobs(
                                job_id,link_hash,status,created_at,updated_at,probe_id
                            ) VALUES(?,?,'completed',?,?,?)""",
                            (job_id, link_hash, submitted_at, submitted_at, "probe-test"),
                        )
                        conn.execute(
                            """INSERT INTO probe_results(
                                job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                                speed_kbps,submitted_at
                            ) VALUES(?,?,?,'PASS',?,'PASS',?,?)""",
                            (job_id, link_hash, "probe-test", probe_health, speed, submitted_at),
                        )

            published = set(database.get_ranked_subscription_configs(limit=50))
            for link, _speeds, expected, _backend_status, _probe_health in cases:
                self.assertEqual(link in published, expected, link)


if __name__ == "__main__":
    unittest.main()
