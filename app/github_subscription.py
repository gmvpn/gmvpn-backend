import hashlib
from urllib.parse import urlsplit

import requests

from app.config import Settings
from app.config_links import (
    CONFIG_REGEX,
    canonical_protocol,
    normalize_config_link,
)
from app.db import Database


MAX_SUBSCRIPTION_BYTES = 5 * 1024 * 1024
MAX_CONFIGS_PER_SUBSCRIPTION = 300


class GitHubSubscriptionCollector:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database

    def run_once(self) -> int:
        urls = self.settings.github_subscription_urls

        if not urls:
            print("ℹ️ GitHub subscriptions disabled; URL list is empty")
            return 0

        rows = []
        global_seen = set()

        for index, url in enumerate(urls, start=1):
            try:
                response = requests.get(
                    url,
                    headers={"User-Agent": "telegram-config-collector"},
                    timeout=30,
                    stream=True,
                )

                with response:
                    response.raise_for_status()

                    content = bytearray()

                    for chunk in response.iter_content(chunk_size=65536):
                        content.extend(chunk)

                        if len(content) > MAX_SUBSCRIPTION_BYTES:
                            print(
                                f"⚠️ Subscription {index} exceeds 5 MB"
                            )
                            break
                    else:
                        text = content.decode(
                            "utf-8", errors="ignore"
                        ).replace("\x00", "")

                        source_url = urlsplit(url)
                        source = (
                            f"github-subscription:"
                            f"{source_url.netloc}{source_url.path}"
                        )

                        subscription_seen = set()
                        subscription_count = 0

                        for match in CONFIG_REGEX.finditer(text):
                            if subscription_count >= MAX_CONFIGS_PER_SUBSCRIPTION:
                                break

                            link = normalize_config_link(match.group())

                            if not link or "\x00" in link:
                                continue

                            link_hash = hashlib.md5(
                                link.encode("utf-8", "ignore")
                            ).hexdigest()

                            if link_hash in subscription_seen:
                                continue

                            subscription_seen.add(link_hash)
                            subscription_count += 1

                            if link_hash in global_seen:
                                continue

                            global_seen.add(link_hash)

                            protocol = canonical_protocol(link)

                            rows.append((
                                link,
                                link_hash,
                                protocol,
                                source,
                                None,
                                None,
                            ))

                        print(
                            f"📥 Subscription {index}: "
                            f"{subscription_count} unique configs"
                        )

                        continue

                print(
                    f"⚠️ Subscription {index} skipped"
                )

            except requests.RequestException as exc:
                print(
                    f"⚠️ Subscription {index} download failed: {exc}"
                )
                continue

        if rows:
            self.database.batch_insert_configs(rows)

        print(
            f"📥 GitHub subscriptions collected "
            f"{len(rows)} globally unique config links "
            f"from {len(urls)} subscriptions"
        )

        return len(rows)