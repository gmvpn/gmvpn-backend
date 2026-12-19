import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import Settings
from app.db import Database


class PartialSpeedSubscriptionTests(unittest.TestCase):
    def test_subscription_requires_at_least_one_speed_pass_in_two_latest_results(self):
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
                # Both independent conditions must hold within the two latest results:
                # at least one Speed PASS, and at least one measured speed strictly above 20 KB/s.
                ("vless://pass-and-over-threshold@example.com:443", [12.0, 45.0], ["PASS", "FAIL"], True),
                ("vless://latest-pass-and-over-threshold@example.com:443", [8.0, 55.0], ["FAIL", "PASS"], True),
                # The PASS and >20 KB/s conditions may be satisfied by different recent results.
                ("vless://separate-results-qualify@example.com:443", [5.0, 25.0], ["PASS", "FAIL"], True),
                ("vless://speed-exactly-20@example.com:443", [20.0, 20.0], ["PASS", "FAIL"], False),
                ("vless://speed-below-20@example.com:443", [19.9, 0.0], ["PASS", "FAIL"], False),
                # A high speed without any Speed PASS must not qualify.
                ("vless://failed-high-speed@example.com:443", [150.0, 90.0], ["FAIL", "INCONCLUSIVE"], False),
                ("vless://inconclusive-high-speed@example.com:443", [180.0, 0.0], ["INCONCLUSIVE", "FAIL"], False),
                ("vless://pass-without-speed@example.com:443", [0.0, 0.0], ["PASS", "FAIL"], False),
            ]

            for case_index, (link, speeds, speed_statuses, expected) in enumerate(cases):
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
                        ) VALUES(?,'pass','unit-test',?,'xray')""",
                        (link_hash, backend_checked_at),
                    )
                    for result_index, (speed, speed_status) in enumerate(zip(speeds, speed_statuses)):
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
                            ) VALUES(?,?,?,'PASS','PASS',?,?,?)""",
                            (job_id, link_hash, "probe-test", speed_status, speed, submitted_at),
                        )

            published = set(database.get_ranked_subscription_configs(limit=50))
            for link, _speeds, _statuses, expected in cases:
                self.assertEqual(link in published, expected, link)


if __name__ == "__main__":
    unittest.main()
