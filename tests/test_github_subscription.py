import base64
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.github_subscription import GitHubSubscriptionCollector
from app.config import DEFAULT_SUBSCRIPTION_URLS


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


    def test_all_eight_mahsa_files_are_default_sources_and_one_category(self):
        urls = [
            url for url in DEFAULT_SUBSCRIPTION_URLS
            if "/mahsanet/MahsaFreeConfig/" in url
        ]
        self.assertEqual(len(urls), 8)

        link = "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls"
        self.settings.github_subscription_urls = urls
        with patch(
            "app.github_subscription.requests.get",
            side_effect=[FakeResponse(link.encode()) for _ in urls],
        ) as mocked_get:
            count = GitHubSubscriptionCollector(self.settings, self.database).run_once()

        self.assertEqual(mocked_get.call_count, 8)
        self.assertEqual(count, 1)
        self.assertEqual(len(self.database.rows), 1)
        self.assertEqual(self.database.rows[0][3], "mahsa-free-config")

    def test_anonymous_fetcher_is_a_single_default_source(self):
        url = (
            "https://raw.githubusercontent.com/4n0nymou3/"
            "multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt"
        )
        self.assertIn(url, DEFAULT_SUBSCRIPTION_URLS)

        payload = b"\\n".join([
            b"//profile-title: base64:QW5vbnltb3Vz",
            b"//profile-update-interval: 1",
            b"hysteria2://secret@example.com:443?sni=example.com",
            b"vmess://secret@example.com:443?security=tls",
            b"ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388",
            b"vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls",
            b"trojan://secret@example.com:443?sni=example.com",
        ])
        self.settings.github_subscription_urls = [url]
        count = self.collect(payload)

        self.assertEqual(count, 5)
        self.assertEqual(
            {row[2] for row in self.database.rows},
            {"hysteria2", "vmess", "ss", "vless", "trojan"},
        )
        self.assertEqual(
            {row[3] for row in self.database.rows},
            {"anonymous-proxy-fetcher"},
        )

    def test_anonymous_fetcher_is_not_truncated_at_300_configs(self):
        url = (
            "https://raw.githubusercontent.com/4n0nymou3/"
            "multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt"
        )
        links = [
            f"trojan://secret{i}@node{i}.example.com:443?sni=example.com"
            for i in range(305)
        ]
        self.settings.github_subscription_urls = [url]
        count = self.collect("\\n".join(links).encode())

        self.assertEqual(count, 305)
        self.assertEqual(len(self.database.rows), 305)
        self.assertTrue(all(row[3] == "anonymous-proxy-fetcher" for row in self.database.rows))

    def test_deduplicates_links_within_feed(self):
        link = "trojan://secret@example.com:443?sni=example.com"
        count = self.collect((link + "\n" + link).encode())

        self.assertEqual(count, 1)
        self.assertEqual(len(self.database.rows), 1)


if __name__ == "__main__":
    unittest.main()
