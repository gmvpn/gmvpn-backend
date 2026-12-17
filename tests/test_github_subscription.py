import base64
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.github_subscription import GitHubSubscriptionCollector


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload
        self.status_code = 200

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size):
        yield self.payload


class FakeDatabase:
    def __init__(self):
        self.rows = []

    def batch_insert_configs(self, rows):
        self.rows.extend(rows)
        return len(rows)


class GitHubSubscriptionCollectorTests(unittest.TestCase):
    def setUp(self):
        self.url = "https://raw.githubusercontent.com/example/subscription/main/sub.txt"
        self.settings = SimpleNamespace(github_subscription_urls=[self.url])
        self.database = FakeDatabase()

    def collect(self, payload):
        with patch(
            "app.github_subscription.requests.get",
            return_value=FakeResponse(payload),
        ):
            return GitHubSubscriptionCollector(self.settings, self.database).run_once()

    def test_collects_plain_share_links(self):
        link = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls"
        count = self.collect(link.encode())

        self.assertEqual(count, 1)
        self.assertEqual(len(self.database.rows), 1)
        self.assertEqual(self.database.rows[0][0], link)
        self.assertEqual(self.database.rows[0][2], "vless")
        self.assertEqual(self.database.rows[0][1], hashlib.md5(link.encode()).hexdigest())

    def test_collects_base64_encoded_share_links(self):
        link = "vmess://node.example:443?security=tls"
        payload = base64.b64encode(link.encode())
        count = self.collect(payload)

        self.assertEqual(count, 1)
        self.assertEqual(self.database.rows[0][0], link)
        self.assertEqual(self.database.rows[0][2], "vmess")

    def test_deduplicates_links_within_feed(self):
        link = "trojan://secret@example.com:443?sni=example.com"
        count = self.collect((link + "\n" + link).encode())

        self.assertEqual(count, 1)
        self.assertEqual(len(self.database.rows), 1)


if __name__ == "__main__":
    unittest.main()
