import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.db import Database


class PendingConfigPriorityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=f"{self.temp_dir.name}/priority.sqlite3",
            max_fail_streak=10,
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp_dir.cleanup()

    def add_config(self, name, status, checked_minutes_ago=None, fail_streak=0):
        link = f"vless://{name}@example.com:443?security=tls"
        link_hash = self.database.hash_link(link)
        now = datetime.now(timezone.utc)
        checked_at = (
            (now - timedelta(minutes=checked_minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            if checked_minutes_ago is not None else None
        )
        with self.database.connect() as conn:
            conn.execute("""
                INSERT INTO raw_configs(
                    link,link_hash,protocol,channel,first_seen,last_seen,
                    last_status,fail_streak,is_active
                ) VALUES(?,?, 'vless','test',?,?,?, ?,1)
            """, (link, link_hash, now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), status, fail_streak))
            if checked_at is not None:
                conn.execute("""
                    INSERT INTO config_checks(link_hash,status,checked_at)
                    VALUES(?,?,?)
                """, (link_hash, status, checked_at))
        return link_hash

    def test_queue_uses_probe_backend_and_failure_priority_levels(self):
        self.add_config("unknown", "unknown")
        self.add_config("single-fail", "fail", 90, 1)
        self.add_config("repeat-fail", "fail", 100, 2)
        self.add_config("pass", "pass", 80)

        rows = self.database.fetch_pending_configs(limit=100)
        self.assertEqual(
            [row["last_status"] for row in rows],
            ["unknown", "pass", "fail", "fail"],
        )
        self.assertEqual(
            [row["link"].split("://")[1].split("@")[0] for row in rows],
            ["unknown", "pass", "repeat-fail", "single-fail"],
        )

    def test_config_is_not_eligible_until_at_least_sixty_minutes(self):
        self.add_config("too-soon", "pass", 59)
        self.add_config("eligible", "pass", 61)

        rows = self.database.fetch_pending_configs(limit=100)
        names = [row["link"].split("://")[1].split("@")[0] for row in rows]
        self.assertEqual(names, ["eligible"])


if __name__ == "__main__":
    unittest.main()
