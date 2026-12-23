import base64
import binascii
import hashlib
from urllib.parse import urlsplit

import requests

from app.config import Settings
from app.config_links import (
    CONFIG_REGEX,
    canonical_protocol,
    extract_config_candidates,
)
from app.db import Database


MAX_SUBSCRIPTION_BYTES = 20 * 1024 * 1024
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
                                f"⚠️ Subscription {index} exceeds 20 MB"
                            )
                            break
                    else:
                        text = content.decode(
                            "utf-8", errors="ignore"
                        ).replace("\x00", "")

                        source_url = urlsplit(url)
                        if (
                            source_url.netloc.lower() == "raw.githubusercontent.com"
                            and source_url.path.lower().startswith("/mahsanet/mahsafreeconfig/")
                        ):
                            # Treat all eight provider feeds as one source. The
                            # MCI/MTN folders are transport variants, not separate
                            # discovery categories in the backend.
                            source = "mahsa-free-config"
                        elif (
                            source_url.netloc.lower() == "raw.githubusercontent.com"
                            and source_url.path.lower() == (
                                "/4n0nymou3/multi-proxy-config-fetcher/"
                                "refs/heads/main/configs/proxy_configs.txt"
                            )
                        ):
                            source = "anonymous-proxy-fetcher"
                        else:
                            source = (
                                f"github-subscription:"
                                f"{source_url.netloc}{source_url.path}"
                            )

                        # Anonymous currently publishes ~1.7k share links.
                        # Preserve the existing safety cap for all other feeds.
                        max_configs = (
                            5000 if source == "anonymous-proxy-fetcher"
                            else MAX_CONFIGS_PER_SUBSCRIPTION
                        )
                        subscription_seen = set()
                        subscription_count = 0

                        # Feeds may publish either plain URI lines or a Base64-encoded
                        # URI subscription. Keep the original text as the first source.
                        candidate_texts = [text]
                        compact_text = "".join(text.split())
                        if compact_text and not CONFIG_REGEX.search(text):
                            try:
                                decoded = base64.b64decode(
                                    compact_text + "=" * (-len(compact_text) % 4),
                                    altchars=b"-_",
                                    validate=True,
                                ).decode("utf-8", errors="ignore")
                                if CONFIG_REGEX.search(decoded):
                                    candidate_texts.append(decoded)
                            except (binascii.Error, ValueError):
                                pass

                        candidates = (
                            link
                            for candidate_text in candidate_texts
                            for link in extract_config_candidates(candidate_text)
                        )
                        for link in candidates:
                            if subscription_count >= max_configs:
                                break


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