import hashlib
import os
from urllib.parse import quote

import requests

from app.config import Settings
from app.config_links import CONFIG_REGEX, canonical_protocol, normalize_config_link
from app.db import Database

PROTOCOLS = ("vless", "vmess", "trojan", "hysteria2", "hy2", "ss", "ssr")
MAX_FILE_BYTES = 2 * 1024 * 1024


class GitHubCollector:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database

    @staticmethod
    def _read_public_file(url: str) -> str:
        chunks = []
        size = 0
        with requests.get(
            url,
            headers={"User-Agent": "telegram-config-collector"},
            timeout=20,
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

        api = requests.Session()
        api.headers.update({
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "telegram-config-collector",
        })

        rows = []
        seen_links = set()
        seen_files = set()

        for protocol in PROTOCOLS:
            try:
                response = api.get(
                    "https://api.github.com/search/code",
                    params={
                        "q": f'"{protocol}://" size:<2097152',
                        "per_page": 30,
                        "sort": "indexed",
                        "order": "desc",
                    },
                    timeout=20,
                )
                if response.status_code in {403, 429}:
                    retry_after = response.headers.get("Retry-After")
                    reset_at = response.headers.get("X-RateLimit-Reset")
                    print(
                        "⚠️ GitHub search rate-limited; "
                        f"retry-after={retry_after or reset_at or 'not supplied'}"
                    )
                    break
                if response.status_code == 401:
                    print("⚠️ GitHub search rejected GITHUB_TOKEN; use a token with public code-search access")
                    break
                response.raise_for_status()
                items = response.json().get("items", [])
            except requests.RequestException as exc:
                print(f"⚠️ GitHub search failed for {protocol}: {exc}")
                continue

            files_read = 0
            for item in items:
                repository = item.get("repository") or {}
                full_name = repository.get("full_name")
                path = item.get("path")
                if not full_name or not path:
                    continue
                file_key = (full_name, path)
                if file_key in seen_files:
                    continue
                seen_files.add(file_key)
                if files_read >= self.settings.github_max_files_per_protocol:
                    break
                files_read += 1

                branch = repository.get("default_branch") or "main"
                raw_url = (
                    f"https://raw.githubusercontent.com/{full_name}/"
                    f"{quote(branch, safe='')}/{quote(path, safe='/')}"
                )
                try:
                    contents = self._read_public_file(raw_url)
                except requests.RequestException as exc:
                    print(f"⚠️ GitHub file fetch failed for {full_name}/{path}: {exc}")
                    continue

                source = f"github:{full_name}"
                for match in CONFIG_REGEX.finditer(contents):
                    link = normalize_config_link(match.group())
                    if not link:
                        continue
                    link_hash = hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()
                    if link_hash in seen_links:
                        continue
                    seen_links.add(link_hash)
                    protocol_name = canonical_protocol(link)
                    rows.append((link, link_hash, protocol_name, source, None, None))

        if rows:
            self.database.batch_insert_configs(rows)
        print(f"🔎 GitHub search collected {len(rows)} unique config links from {len(seen_files)} files")
        return len(rows)