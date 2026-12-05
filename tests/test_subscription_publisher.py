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

        with patch("app.subscription_publisher.requests.get", side_effect=[branch, missing_file]) as get, \
             patch("app.subscription_publisher.requests.put", return_value=saved) as put:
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

    def test_empty_healthy_pool_does_not_replace_previous_subscription(self):
        database = SimpleNamespace(get_ranked_subscription_configs=lambda limit: [])
        settings = SimpleNamespace(github_token="")
        publisher = GitHubSubscriptionPublisher(settings, database)
        with patch("app.subscription_publisher.requests.put") as put:
            self.assertIsNone(publisher.publish())
        put.assert_not_called()


if __name__ == "__main__":
    unittest.main()
