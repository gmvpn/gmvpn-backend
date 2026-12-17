import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.config_links import CONFIG_REGEX
from app.github_scraper import GitHubCollector, NATIVE_SEARCH_QUERIES, PROTOCOLS, SEARCH_QUERIES


class FakeSearchResponse:
    status_code = 200
    headers = {}

    def __init__(self, items):
        self._items = items

    def json(self):
        return {"items": self._items}

    def raise_for_status(self):
        return None


class FakeFileResponse:
    status_code = 200
    headers = {}

    def __init__(self, content):
        self.content = content.encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def iter_content(self, chunk_size):
        yield self.content


class FakeDatabase:
    def __init__(self, existing_hashes=()):
        self.existing_hashes = set(existing_hashes)
        self.rows = []
        self.identity_lookups = 0

    def get_existing_config_identities(self, link_hashes, dedup_hashes=()):
        self.identity_lookups += 1
        return self.existing_hashes.intersection(link_hashes), set()

    def batch_insert_configs(self, rows):
        self.rows.extend(rows)
        return len(rows)


class FakeApiSession:
    def __init__(self, pages):
        self.headers = {}
        self.pages = pages
        self.calls = []

    def get(self, _url, params, timeout):
        self.calls.append((dict(params), timeout))
        return FakeSearchResponse(self.pages.get((params["q"], params["page"]), []))


class GitHubCollectorTests(unittest.TestCase):
    def test_scraper_does_not_ingest_ssr_unsupported_by_available_cores(self):
        self.assertFalse(any("ssr://" in query for query in SEARCH_QUERIES))
        self.assertIsNone(CONFIG_REGEX.search("ssr://unsupported@example.com:443"))

    def test_github_search_covers_every_share_uri_adapter_scheme(self):
        for scheme in ("http", "https", "ssh", "naive", "naive+https", "wireguard", "masque"):
            with self.subTest(scheme=scheme):
                self.assertIn(scheme, PROTOCOLS)
                self.assertIsNotNone(CONFIG_REGEX.search(f"{scheme}://user:pass@example.com:443"))
    def test_shadowsocks_alias_is_normalized_to_standard_ss_uri(self):
        from app.config_links import normalize_config_link, canonical_protocol
        alias = "shadowsocks://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388"
        normalized = normalize_config_link(alias)
        self.assertTrue(normalized.startswith("ss://"))
        self.assertEqual(canonical_protocol(normalized), "ss")
        self.assertIn("shadowsocks", PROTOCOLS)
        self.assertIsNotNone(CONFIG_REGEX.search(alias))

    def test_native_json_closing_delimiters_are_not_trimmed(self):
        from app.config_links import normalize_config_link
        native = '{"outbounds":[{"type":"tuic","server":"example.com","server_port":443}]}'
        self.assertEqual(normalize_config_link(native), native)

    def test_native_config_searches_are_prioritized_after_first_link_query(self):
        self.assertEqual(SEARCH_QUERIES[0], '"vless://" size:<2097152')
        self.assertTrue(NATIVE_SEARCH_QUERIES)
        self.assertEqual(SEARCH_QUERIES[1:1 + len(NATIVE_SEARCH_QUERIES)], NATIVE_SEARCH_QUERIES)
        self.assertTrue(any("extension:json" in query for query in NATIVE_SEARCH_QUERIES))
        self.assertTrue(any("extension:yaml" in query for query in NATIVE_SEARCH_QUERIES))
        self.assertTrue(any("[Interface]" in query for query in NATIVE_SEARCH_QUERIES))

    def test_paginates_and_stops_at_500_target_without_file_cap(self):
        target = 101
        protocol_query = '"vless://" size:<2097152'
        first_page = [
            {
                "repository": {
                    "full_name": "sample/configs",
                    "default_branch": "main",
                },
                "path": f"configs/{index}.txt",
            }
            for index in range(100)
        ]
        second_page = [
            {
                "repository": {
                    "full_name": "sample/configs",
                    "default_branch": "main",
                },
                "path": "configs/100.txt",
            }
        ]
        api = FakeApiSession({
            (protocol_query, 1): first_page,
            (protocol_query, 2): second_page,
        })
        database = FakeDatabase()
        settings = SimpleNamespace(
            github_token="test-token",
            github_search_target_configs=target,
            github_search_timeout_seconds=300,
        )

        def fetch_file(url, **kwargs):
            index = int(url.rsplit("/", 1)[-1].split(".", 1)[0])
            link = (
                f"vless://uuid-{index}@node-{index}.example:443"
                "?security=tls&type=ws&path=%2Fws"
            )
            return FakeFileResponse(link)

        with patch("app.github_scraper.requests.Session", return_value=api), patch(
            "app.github_scraper.requests.get", side_effect=fetch_file
        ):
            collected = GitHubCollector(settings, database).run_once()

        self.assertEqual(collected, target)
        self.assertEqual(len(database.rows), target)
        self.assertEqual(len({row[1] for row in database.rows}), target)
        self.assertEqual([call[0]["page"] for call in api.calls], [1, 2])
        self.assertTrue(all(call[0]["per_page"] == 100 for call in api.calls))
        self.assertTrue(all(call[1] <= 15 for call in api.calls))

    def test_existing_database_configs_are_not_counted_as_new(self):
        link = "vless://uuid-existing@node.example:443?security=tls&type=ws&path=%2Fws"
        link_hash = hashlib.md5(link.encode()).hexdigest()
        api = FakeApiSession({
            ('"vless://" size:<2097152', 1): [{
                "repository": {
                    "full_name": "sample/configs",
                    "default_branch": "main",
                },
                "path": "existing.txt",
            }]
        })
        database = FakeDatabase(existing_hashes={link_hash})
        settings = SimpleNamespace(
            github_token="test-token",
            github_search_target_configs=500,
            github_search_timeout_seconds=300,
        )

        with patch("app.github_scraper.requests.Session", return_value=api), patch(
            "app.github_scraper.requests.get",
            return_value=FakeFileResponse(link),
        ):
            collected = GitHubCollector(settings, database).run_once()

        self.assertEqual(collected, 0)
        self.assertEqual(database.rows, [])
        self.assertEqual(database.identity_lookups, 1)


if __name__ == "__main__":
    unittest.main()
