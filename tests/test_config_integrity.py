import base64
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app.db import Database
from app.subscription_publisher import GitHubSubscriptionPublisher


class ImmutableConfigIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "backend.sqlite3")
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp.cleanup()

    def test_sha256_is_over_exact_stored_utf8_content(self):
        link = "vless://id@example.com:443?security=reality&pbk=abc&sid=01#tag"
        link_hash = self.database.insert_or_update_config(link, "vless", "fixture", 1, None)
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT link,config_sha256 FROM raw_configs WHERE link_hash=?",
                (link_hash,),
            ).fetchone()
        self.assertEqual(row["link"], link)
        self.assertEqual(row["config_sha256"], hashlib.sha256(link.encode("utf-8")).hexdigest())

    def test_database_rejects_link_and_sha256_mutations(self):
        link = "vless://immutable@example.com:443?x=1&y=2"
        link_hash = self.database.insert_or_update_config(link, "vless", "fixture", 1, None)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.connect() as conn:
                conn.execute(
                    "UPDATE raw_configs SET link=? WHERE link_hash=?",
                    (link + "&rewritten=1", link_hash),
                )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.connect() as conn:
                conn.execute(
                    "UPDATE raw_configs SET config_sha256=? WHERE link_hash=?",
                    ("0" * 64, link_hash),
                )

    def test_publisher_encodes_exact_values_without_trimming(self):
        link = "vless://id@example.com:443?first=1&second=2#remark"
        encoded = GitHubSubscriptionPublisher.encode_subscription([link])
        decoded = base64.b64decode(encoded).decode("utf-8")
        self.assertEqual(decoded, link + "\n")
        with self.assertRaises(ValueError):
            GitHubSubscriptionPublisher.encode_subscription([link + " "])

    def test_legacy_rows_are_sealed_during_schema_migration(self):
        legacy_path = Path(self.temp.name) / "legacy.sqlite3"
        link = "vless://legacy@example.com:443?security=tls"
        legacy_hash = hashlib.md5(link.encode("utf-8")).hexdigest()
        raw = sqlite3.connect(legacy_path)
        raw.execute("""
            CREATE TABLE raw_configs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                link TEXT NOT NULL UNIQUE,
                link_hash TEXT NOT NULL UNIQUE,
                protocol TEXT NOT NULL,
                channel TEXT NOT NULL,
                message_id INTEGER,
                message_date TEXT
            )
        """)
        raw.execute(
            "INSERT INTO raw_configs(link,link_hash,protocol,channel) VALUES(?,?,?,?)",
            (link, legacy_hash, "vless", "legacy"),
        )
        raw.commit()
        raw.close()

        migrated = Database(SimpleNamespace(sqlite_path=str(legacy_path)))
        migrated.init_schema()
        with migrated.connect() as conn:
            row = conn.execute(
                "SELECT link,config_sha256 FROM raw_configs WHERE link_hash=?",
                (legacy_hash,),
            ).fetchone()
        self.assertEqual(row["link"], link)
        self.assertEqual(row["config_sha256"], hashlib.sha256(link.encode("utf-8")).hexdigest())


if __name__ == "__main__":
    unittest.main()
