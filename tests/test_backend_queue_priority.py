import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from app.db import Database


class BackendQueuePriorityTests(unittest.TestCase):
    def test_pending_configs_follow_probe_and_backend_priority_order(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Database(SimpleNamespace(
                sqlite_path=str(Path(directory) / "priority.sqlite3"),
                max_fail_streak=3,
            ))
            database.init_schema()
            checked_at = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
            configs = [
                # Latest Probe download PASS wins even when Health/overall and
                # the latest Backend result are FAIL.
                ("probe-pass", "fail", 5, "fail", "FAIL", "PASS"),
                ("untested", "unknown", 0, None, None, None),
                ("backend-pass", "pass", 0, "pass", None, None),
                ("two-fails", "fail", 2, "fail", None, None),
                ("other", "inconclusive", 0, "inconclusive", None, None),
            ]

            with database.connect() as conn:
                for name, last_status, fail_streak, check_status, health, speed in configs:
                    link_hash = f"hash-{name}"
                    conn.execute(
                        """
                        INSERT INTO raw_configs(
                            link,link_hash,protocol,channel,last_status,fail_streak
                        ) VALUES(?,?,?,?,?,?)
                        """,
                        (f"fixture://{name}", link_hash, "fixture", "tests", last_status, fail_streak),
                    )
                    if check_status is not None:
                        conn.execute(
                            """
                            INSERT INTO config_checks(link_hash,status,checked_at)
                            VALUES(?,?,?)
                            """,
                            (link_hash, check_status, checked_at),
                        )
                    if speed is not None:
                        conn.execute(
                            """
                            INSERT INTO probe_results(
                                job_id,link_hash,probe_id,overall_status,
                                health_status,speed_status,submitted_at
                            ) VALUES(?,?,?,?,?,?,?)
                            """,
                            (
                                f"job-{name}", link_hash, "probe-fixture",
                                "FAIL", health, speed, checked_at,
                            ),
                        )

            pending = database.fetch_pending_configs(limit=100)
            self.assertEqual(
                [item["link_hash"] for item in pending],
                [
                    "hash-probe-pass",
                    "hash-untested",
                    "hash-backend-pass",
                    "hash-two-fails",
                    "hash-other",
                ],
            )


if __name__ == "__main__":
    unittest.main()
