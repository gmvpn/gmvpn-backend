import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app.db import Database


class BackendTestHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "history.sqlite3"),
            max_fail_streak=3,
        ))
        self.db.init_schema()
        self.link_hash = self.db.insert_or_update_config(
            "fixture://history", "fixture", "tests", 1, None
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_all_attempts_are_retained_and_latest_is_separate_from_definitive(self):
        attempts = [
            ("pass", "HEALTH=PASS; SPEED=PASS"),
            ("fail", "HEALTH=FAIL"),
            ("inconclusive", "HEALTH=INCONCLUSIVE; SPEED=INCONCLUSIVE"),
            ("error", "HEALTH=ERROR"),
            ("cancel", "HEALTH=CANCEL"),
        ]
        for status, details in attempts:
            self.db.mark_config_result(
                self.link_hash, status, details=details,
                test_core="hiddify-core",
            )

        with self.db.connect() as conn:
            history = conn.execute(
                "SELECT status,speed_status FROM backend_test_history "
                "WHERE link_hash=? ORDER BY id",
                (self.link_hash,),
            ).fetchall()
            checks_count = conn.execute(
                "SELECT COUNT(*) AS n FROM config_checks WHERE link_hash=?",
                (self.link_hash,),
            ).fetchone()["n"]

        self.assertEqual([row["status"] for row in history],
                         ["pass", "fail", "inconclusive", "error", "cancel"])
        self.assertEqual(history[0]["speed_status"], "PASS")
        self.assertEqual(history[2]["speed_status"], "INCONCLUSIVE")
        self.assertEqual(len(history), 5)
        self.assertEqual(checks_count, 5)

        stats = self.db.get_config_stats()
        self.assertEqual(stats["statuses"]["inconclusive"], 1)
        self.assertEqual(stats["historical_attempt_statuses"]["cancel"], 1)
        self.assertEqual(stats["definitive_statuses"]["fail"], 1)

    def test_history_survives_config_cleanup(self):
        self.db.mark_config_result(
            self.link_hash, "fail", details="HEALTH=FAIL",
            direct_internet_online=True,
        )
        with self.db.connect() as conn:
            raw_count = conn.execute(
                "SELECT COUNT(*) AS n FROM raw_configs WHERE link_hash=?",
                (self.link_hash,),
            ).fetchone()["n"]
            history_count = conn.execute(
                "SELECT COUNT(*) AS n FROM backend_test_history WHERE link_hash=?",
                (self.link_hash,),
            ).fetchone()["n"]
        self.assertEqual(raw_count, 0)
        self.assertEqual(history_count, 1)


if __name__ == "__main__":
    unittest.main()
