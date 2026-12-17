import hashlib
import time
from urllib.parse import quote

import requests

from app.config import Settings
from app.config_links import canonical_protocol, extract_config_candidates
from app.db import Database
from app.deduplicator import calculate_dedup_hash

PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hy2", "ss", "tuic", "anytls", "shadowtls", "hysteria", "socks", "socks4", "socks5", "http", "https", "ssh", "naive", "naive+https", "wg", "wireguard", "masque")
NATIVE_SEARCH_QUERIES = (
    '"outbounds" extension:json size:<2097152',
    '"outbounds:" extension:yaml size:<2097152',
    '"proxies:" extension:yaml size:<2097152',
    '"protocol" "settings" extension:json size:<2097152',
    '"type:" "server:" extension:yaml size:<2097152',
    '"[Interface]" "PrivateKey" size:<2097152',
)
SEARCH_QUERIES = (
    ('"vless://" size:<2097152',)
    + NATIVE_SEARCH_QUERIES
    + tuple('"' + protocol + '://" size:<2097152' for protocol in PROTOCOLS[1:])
)
MAX_FILE_BYTES = 2 * 1024 * 1024
SEARCH_PAGE_SIZE = 100
MAX_SEARCH_PAGES_PER_QUERY = 10
SEARCH_REQUEST_TIMEOUT_SECONDS = 15
FILE_CONNECT_TIMEOUT_SECONDS = 5
FILE_READ_TIMEOUT_SECONDS = 10


class GitHubCollector:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database

    @staticmethod
    def _read_public_file(url: str, timeout=(FILE_CONNECT_TIMEOUT_SECONDS, FILE_READ_TIMEOUT_SECONDS)) -> str:
        chunks = []
        size = 0
        with requests.get(
            url,
            headers={"User-Agent": "gmvpn-config-collector"},
            timeout=timeout,
            stream=True,
        ) as response:
            if response.status_code != 200:
                return ""
            if int(response.headers.get("Content-Length", "0") or 0) > MAX_FILE_BYTES:
                return ""
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > MAX_FILE_BYTES:
                    return ""
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="ignore")

    def run_once(self) -> int:
        token = self.settings.github_token
        if not token:
            print("ℹ️ GitHub search disabled; set GITHUB_TOKEN to enable it")
            return 0

        target = max(1, int(getattr(self.settings, "github_search_target_configs", 500)))
        time_budget = max(30, int(getattr(self.settings, "github_search_timeout_seconds", 300)))
        started = time.monotonic()
        deadline = started + time_budget

        api = requests.Session()
        api.headers.update({
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gmvpn-config-collector",
        })

        rows = []
        seen_links = set()
        seen_dedup = set()
        seen_files = set()
        files_read = 0
        stop_reason = "search space exhausted"

        for search_query in SEARCH_QUERIES:
            if len(rows) >= target:
                stop_reason = "target reached"
                break

            for page in range(1, MAX_SEARCH_PAGES_PER_QUERY + 1):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    stop_reason = "time budget reached"
                    break
                if len(rows) >= target:
                    stop_reason = "target reached"
                    break

                try:
                    response = api.get(
                        "https://api.github.com/search/code",
                        params={
                            "q": search_query,
                            "per_page": SEARCH_PAGE_SIZE,
                            "page": page,
                            "sort": "indexed",
                            "order": "desc",
                        },
                        timeout=max(1, min(SEARCH_REQUEST_TIMEOUT_SECONDS, remaining)),
                    )
                    if response.status_code in {403, 429}:
                        retry_after = response.headers.get("Retry-After")
                        reset_at = response.headers.get("X-RateLimit-Reset")
                        print(
                            "⚠️ GitHub search rate-limited; "
                            f"retry-after={retry_after or reset_at or 'not supplied'}"
                        )
                        stop_reason = "GitHub API rate limit"
                        break
                    if response.status_code == 401:
                        print("⚠️ GitHub search rejected GITHUB_TOKEN; use a token with public code-search access")
                        stop_reason = "GitHub token rejected"
                        break
                    response.raise_for_status()
                    payload = response.json()
                    items = payload.get("items", [])
                except requests.RequestException as exc:
                    print(f"⚠️ GitHub search failed for query={search_query!r} page={page}: {exc}")
                    break

                if not items:
                    break

                for item in items:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        stop_reason = "time budget reached"
                        break
                    if len(rows) >= target:
                        stop_reason = "target reached"
                        break

                    repository = item.get("repository") or {}
                    full_name = repository.get("full_name")
                    path = item.get("path")
                    if not full_name or not path:
                        continue

                    file_key = (full_name, path)
                    if file_key in seen_files:
                        continue
                    seen_files.add(file_key)

                    branch = repository.get("default_branch") or "main"
                    raw_url = (
                        f"https://raw.githubusercontent.com/{full_name}/"
                        f"{quote(branch, safe='')}/{quote(path, safe='/')}"
                    )
                    timeout = (
                        max(1, min(FILE_CONNECT_TIMEOUT_SECONDS, remaining)),
                        max(1, min(FILE_READ_TIMEOUT_SECONDS, remaining)),
                    )
                    try:
                        contents = self._read_public_file(raw_url, timeout=timeout)
                    except requests.RequestException as exc:
                        print(f"⚠️ GitHub file fetch failed for {full_name}/{path}: {exc}")
                        continue
                    files_read += 1

                    source = f"github:{full_name}"
                    file_candidates = []
                    file_hashes = set()
                    file_dedup_hashes = set()
                    for link in extract_config_candidates(contents):
                        if not link:
                            continue
                        link_hash = hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()
                        if link_hash in seen_links or link_hash in file_hashes:
                            continue
                        file_hashes.add(link_hash)
                        dedup_hash = calculate_dedup_hash(link)
                        if dedup_hash:
                            if dedup_hash in seen_dedup or dedup_hash in file_dedup_hashes:
                                continue
                            file_dedup_hashes.add(dedup_hash)
                        file_candidates.append((link, link_hash, dedup_hash, canonical_protocol(link)))

                    if not file_candidates:
                        continue

                    try:
                        existing_links, existing_dedup = self.database.get_existing_config_identities(
                            [candidate[1] for candidate in file_candidates],
                            [candidate[2] for candidate in file_candidates if candidate[2]],
                        )
                    except AttributeError:
                        # Compatibility with lightweight test doubles and older DB adapters.
                        existing_links, existing_dedup = set(), set()

                    for link, link_hash, dedup_hash, protocol_name in file_candidates:
                        if link_hash in existing_links or (dedup_hash and dedup_hash in existing_dedup):
                            continue
                        if link_hash in seen_links or (dedup_hash and dedup_hash in seen_dedup):
                            continue
                        seen_links.add(link_hash)
                        if dedup_hash:
                            seen_dedup.add(dedup_hash)
                        rows.append((link, link_hash, protocol_name, source, None, None))
                        if len(rows) >= target:
                            stop_reason = "target reached"
                            break

                if stop_reason in {"time budget reached", "target reached", "GitHub API rate limit", "GitHub token rejected"}:
                    break
                if len(items) < SEARCH_PAGE_SIZE:
                    break

            if stop_reason in {"time budget reached", "target reached", "GitHub API rate limit", "GitHub token rejected"}:
                break

        if rows:
            self.database.batch_insert_configs(rows)

        elapsed = time.monotonic() - started
        print(
            f"🔎 GitHub search collected {len(rows)} NEW unique config links "
            f"from {files_read} files in {elapsed:.1f}s "
            f"(target={target}, reason={stop_reason})"
        )
        return len(rows)
