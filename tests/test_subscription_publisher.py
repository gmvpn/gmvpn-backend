import base64
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.subscription_publisher import GitHubSubscriptionPublisher


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self.payload = payload or {}

    def json(self):
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400 and self.status_code != 404:
            raise RuntimeError(f"HTTP {self.status_code}")


class SubscriptionPublisherTests(unittest.TestCase):
    def test_subscription_is_base64_and_branch_update_is_atomic(self):
        database = SimpleNamespace(
            get_ranked_subscription_configs=lambda limit: [
                "vless://uuid@example.com:443",
                "vmess://base64config",
            ]
        )
        settings = SimpleNamespace(github_token="test-token")
        publisher = GitHubSubscriptionPublisher(settings, database)
        branch = FakeResponse(200, {"object": {"sha": "branch-sha"}})
        missing_file = FakeResponse(404)
        saved = FakeResponse(201, {"commit": {"sha": "published-commit"}})

        with patch("app.subscription_publisher.requests.get", side_effect=[branch, missing_file]) as get, patch("app.subscription_publisher.requests.put", return_value=saved) as put:
            commit = publisher.publish(limit=10)

        self.assertEqual(commit, "published-commit")
        body = put.call_args.kwargs["json"]
        decoded = base64.b64decode(body["content"]).decode("utf-8")
        self.assertEqual(decoded.splitlines(), [
            "vless://uuid@example.com:443",
            "vmess://base64config",
        ])
        self.assertEqual(body["branch"], "gh-pages")
        self.assertEqual(get.call_count, 2)

    def test_empty_xray_pool_clears_previous_subscription(self):
        database = SimpleNamespace(get_ranked_subscription_configs=lambda limit: [])
        settings = SimpleNamespace(github_token="test-token")
        publisher = GitHubSubscriptionPublisher(settings, database)
        branch = FakeResponse(200, {"object": {"sha": "branch-sha"}})
        current_file = FakeResponse(200, {"sha": "old-subscription-sha"})
        cleared = FakeResponse(200, {"commit": {"sha": "clear-commit"}})

        with patch("app.subscription_publisher.requests.get", side_effect=[branch, current_file]), \
             patch("app.subscription_publisher.requests.put", return_value=cleared) as put:
            commit = publisher.publish()

        self.assertEqual(commit, "clear-commit")
        body = put.call_args.kwargs["json"]
        self.assertEqual(body["content"], "")
        self.assertEqual(body["sha"], "old-subscription-sha")
        self.assertIn("Clear subscription", body["message"])


class ScheduledRunnerPublishingTests(unittest.IsolatedAsyncioTestCase):
    async def test_publishes_only_after_each_database_checkpoint(self):
        from run_scheduled import run_operation

        events = []

        class FakeDatabase:
            def get_config_refresh_cycle_started_at(self):
                return None

            def start_config_refresh_cycle(self):
                return "cycle-start"

            def delete_expired_configs(self, max_age_hours):
                events.append(("cleanup", max_age_hours))

            def get_config_stats(self):
                return {"active": 50}

            def get_replacement_candidates(self, limit=50):
                return []

        class FakeTester:
            def __init__(self, database):
                self.internet_monitor = SimpleNamespace(confirm_online=lambda: True)
                self.remaining = [100, 100, 20]

            def run_pending_tests(self, limit, cycle_started_at):
                return self.remaining.pop(0)

        class FakePublisher:
            def __init__(self, settings, database):
                self.commits = iter(["commit-1", "commit-2", "commit-3"])

            def publish(self, limit):
                events.append(("publish", limit))
                return next(self.commits)

        settings = SimpleNamespace(
            telegram_api_id=0,
            telegram_api_hash="",
            telegram_session_string="",
            github_token="",
            github_subscription_urls=[],
        )
        database = FakeDatabase()

        def checkpoint(_database):
            events.append(("checkpoint", None))

        with patch("run_scheduled.ConfigTester", FakeTester), patch("run_scheduled.GitHubSubscriptionPublisher", FakePublisher), patch("run_scheduled.checkpoint_database", side_effect=checkpoint):
            tested, last_commit = await run_operation(settings, database)

        self.assertEqual(tested, 220)
        self.assertEqual(last_commit, "commit-3")
        batch_events = [event[0] for event in events if event[0] in {"checkpoint", "publish"}]
        self.assertEqual(
            batch_events,
            ["checkpoint", "publish", "checkpoint", "publish", "checkpoint", "publish"],
        )


if __name__ == "__main__":
    unittest.main()
