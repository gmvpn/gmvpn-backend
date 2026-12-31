import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from publish_scheduler_status import publish_scheduler_status


class SchedulerStatusPublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "backend.sqlite3"
        with sqlite3.connect(self.db_path) as db:
            db.execute("""
                CREATE TABLE scheduler_state(
                    id INTEGER PRIMARY KEY,
                    last_run_started_at TEXT,
                    last_test_finished_at TEXT,
                    next_run_at TEXT,
                    run_status TEXT
                )
            """)
            db.execute("""
                INSERT INTO scheduler_state VALUES(
                    1,
                    '2026-12-06T10:00:00.000Z',
                    '2026-12-06T10:30:00.000Z',
                    '2026-12-06T11:30:00.000Z',
                    'completed'
                )
            """)

    def tearDown(self):
        self.temp.cleanup()

    def test_creates_labels_and_status_issue_from_sqlite_state(self):
        calls = []
        labels = []
        created_issues = []

        def fake_api(method, url, token, payload=None):
            calls.append((method, url, payload))
            if method == "GET" and url.endswith("/labels?per_page=100"):
                return list(labels)
            if method == "POST" and url.endswith("/labels"):
                labels.append({"name": payload["name"]})
                return {"name": payload["name"]}
            if method == "GET" and "/issues?" in url:
                return []
            if method == "POST" and url.endswith("/issues"):
                created_issues.append(payload)
                return {"number": 123}
            raise AssertionError(f"Unexpected API call: {method} {url}")

        with patch.dict(os.environ, {
            "GITHUB_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "gmvpn/gmvpn-backend",
            "SQLITE_PATH": str(self.db_path),
            "SCHEDULER_DUE": "true",
            "SCHEDULER_WORKFLOW_STATUS": "success",
        }):
            with patch("publish_scheduler_status._api", side_effect=fake_api):
                self.assertTrue(publish_scheduler_status())

        self.assertEqual(
            {item["name"] for item in labels},
            {"gmvpn:scheduler-status", "gmvpn:force-run-request"},
        )
        self.assertEqual(len(created_issues), 1)
        payload = json.loads(
            created_issues[0]["body"].split(
                "<!-- GMVPN_SCHEDULER_STATUS ", 1
            )[1].split(" -->", 1)[0]
        )
        self.assertEqual(payload["run_status"], "completed")
        self.assertEqual(payload["operation_status"], "completed")
        self.assertEqual(payload["workflow_status"], "success")
        self.assertEqual(payload["scheduler_due"], "true")
        self.assertEqual(payload["next_run_at"], "2026-12-06T11:30:00.000Z")
        self.assertEqual(payload["last_test_finished_at"], "2026-12-06T10:30:00.000Z")


    def test_reports_yielded_cycle_as_pending_resume(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute("UPDATE scheduler_state SET run_status='yielded' WHERE id=1")
        labels = []
        created = []

        def fake_api(method, url, token, payload=None):
            if method == "GET" and url.endswith("/labels?per_page=100"):
                return list(labels)
            if method == "POST" and url.endswith("/labels"):
                labels.append({"name": payload["name"]})
                return {"name": payload["name"]}
            if method == "GET" and "/issues?" in url:
                return []
            if method == "POST" and url.endswith("/issues"):
                created.append(payload)
                return {"number": 124}
            raise AssertionError(f"Unexpected API call: {method} {url}")

        with patch.dict(os.environ, {
            "GITHUB_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "gmvpn/gmvpn-backend",
            "SQLITE_PATH": str(self.db_path),
        }):
            with patch("publish_scheduler_status._api", side_effect=fake_api):
                self.assertTrue(publish_scheduler_status())

        payload = json.loads(
            created[0]["body"].split(
                "<!-- GMVPN_SCHEDULER_STATUS ", 1
            )[1].split(" -->", 1)[0]
        )
        self.assertEqual(payload["run_status"], "yielded")
        self.assertEqual(payload["operation_status"], "cycle_yielded_pending_resume")

    def test_publishes_live_probe_batch_counts_and_oldest_wait_age(self):
        labels = []
        created = []

        def fake_api(method, url, token, payload=None):
            if method == "GET" and url.endswith("/labels?per_page=100"):
                return list(labels)
            if method == "POST" and url.endswith("/labels"):
                labels.append({"name": payload["name"]})
                return {"name": payload["name"]}
            if method == "GET" and "/issues?" in url:
                if "probe%3Aqueued" in url:
                    return [
                        {"number": 1, "created_at": "2026-12-06T09:00:00Z"},
                        {"number": 2, "created_at": "2026-12-06T10:00:00Z"},
                    ]
                if "probe%3Aclaimed" in url:
                    return [{"number": 3, "created_at": "2026-12-06T10:30:00Z"}]
                return []
            if method == "POST" and url.endswith("/issues"):
                created.append(payload)
                return {"number": 123}
            raise AssertionError(f"Unexpected API call: {method} {url}")

        with patch.dict(os.environ, {
            "GITHUB_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "gmvpn/gmvpn-backend",
            "SQLITE_PATH": str(self.db_path),
        }):
            with patch("publish_scheduler_status._api", side_effect=fake_api):
                self.assertTrue(publish_scheduler_status())

        payload = json.loads(
            created[0]["body"].split(
                "<!-- GMVPN_SCHEDULER_STATUS ", 1
            )[1].split(" -->", 1)[0]
        )
        queue = payload["probe_queue"]
        self.assertTrue(queue["available"])
        self.assertEqual(queue["queued_batches"], 2)
        self.assertEqual(queue["claimed_batches"], 1)
        self.assertEqual(queue["oldest_queued_at"], "2026-12-06T09:00:00Z")
        self.assertGreaterEqual(queue["oldest_queued_age_seconds"], 0)

    def test_closes_only_probe_requests_already_satisfied_by_last_completed_cycle(self):
        labels = []
        closed = []
        pending = [
            {
                "number": 41,
                "created_at": "2026-12-06T10:20:00Z",
                "body": "Probe request <!-- GMVPN_FORCE_RUN_REQUEST {} -->",
            },
            {
                "number": 42,
                "created_at": "2026-12-06T10:31:00Z",
                "body": "Probe request <!-- GMVPN_FORCE_RUN_REQUEST {} -->",
            },
            {
                "number": 43,
                "created_at": "2026-12-06T10:10:00Z",
                "body": "Unrelated issue",
            },
        ]

        def fake_api(method, url, token, payload=None):
            if method == "GET" and url.endswith("/labels?per_page=100"):
                return list(labels)
            if method == "POST" and url.endswith("/labels"):
                labels.append({"name": payload["name"]})
                return {"name": payload["name"]}
            if method == "GET" and "/issues?" in url:
                if "gmvpn%3Aforce-run-request" in url:
                    return pending
                return []
            if method == "POST" and url.endswith("/issues"):
                return {"number": 100}
            if method == "PATCH" and "/issues/" in url:
                closed.append((url.rsplit("/", 1)[-1], payload))
                return {"state": "closed"}
            raise AssertionError(f"Unexpected API call: {method} {url}")

        with patch.dict(os.environ, {
            "GITHUB_TOKEN": "test-token",
            "GITHUB_REPOSITORY": "gmvpn/gmvpn-backend",
            "SQLITE_PATH": str(self.db_path),
        }):
            with patch("publish_scheduler_status._api", side_effect=fake_api):
                self.assertTrue(publish_scheduler_status())

        self.assertEqual(len(closed), 1)
        self.assertEqual(closed[0][0], "41")
        self.assertEqual(closed[0][1]["state"], "closed")
        self.assertEqual(closed[0][1]["state_reason"], "completed")


if __name__ == "__main__":
    unittest.main()
