import base64
import os
from typing import Optional

import requests

from app.config import Settings
from app.db import Database


class GitHubSubscriptionPublisher:
    """Atomically publish a base64 V2Ray subscription to the gh-pages branch."""

    API_ROOT = "https://api.github.com"

    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database
        self.repository = (
            os.getenv("SUBSCRIPTION_REPOSITORY")
            or os.getenv("GITHUB_REPOSITORY")
            or "gmvpn/gmvpn-backend"
        ).strip()
        self.token = os.getenv("SUBSCRIPTION_TOKEN", "").strip() or settings.github_token
        self.branch = os.getenv("SUBSCRIPTION_BRANCH", "gh-pages").strip()
        self.path = os.getenv("SUBSCRIPTION_FILE", "subscription.txt").strip()

    @staticmethod
    def encode_subscription(links) -> bytes:
        unique = list(dict.fromkeys(link.strip() for link in links if link and link.strip()))
        if not unique:
            raise ValueError("Refusing to publish an empty subscription")
        return base64.b64encode(("\n".join(unique) + "\n").encode("utf-8"))

    def _headers(self):
        if not self.token:
            raise RuntimeError(
                "SUBSCRIPTION_TOKEN (or GITHUB_TOKEN for same-repository publishing) is required"
            )
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gmvpn-backend-subscription-publisher",
        }

    def _ensure_branch(self, headers):
        url = f"{self.API_ROOT}/repos/{self.repository}/git/ref/heads/{self.branch}"
        response = requests.get(url, headers=headers, timeout=20)
        if response.status_code == 200:
            return
        if response.status_code != 404:
            response.raise_for_status()

        main_ref = requests.get(
            f"{self.API_ROOT}/repos/{self.repository}/git/ref/heads/main",
            headers=headers,
            timeout=20,
        )
        main_ref.raise_for_status()
        sha = main_ref.json()["object"]["sha"]
        create = requests.post(
            f"{self.API_ROOT}/repos/{self.repository}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{self.branch}", "sha": sha},
            timeout=20,
        )
        if create.status_code not in (201, 422):
            create.raise_for_status()
        if create.status_code == 422:
            # A concurrent creator may have won the race; verify the ref exists.
            verify = requests.get(url, headers=headers, timeout=20)
            verify.raise_for_status()

    def publish(self, limit: Optional[int] = None) -> Optional[str]:
        # `limit` remains accepted for compatibility but is intentionally ignored.
        links = self.database.get_ranked_subscription_configs(limit=limit)
        if links:
            payload = self.encode_subscription(links)
            decoded = base64.b64decode(payload).decode("utf-8").splitlines()
            if not decoded or len(decoded) != len(set(decoded)):
                raise ValueError("Subscription validation failed")
        else:
            # Fail closed when no fresh Backend-core verification exists: a feed from a previous core
            # must not remain publicly active when no Backend-core-verified configs exist.
            payload = b""
            decoded = []
            print("No fresh Backend-core and mobile Probe-verified configs; the public subscription will be cleared")

        headers = self._headers()
        self._ensure_branch(headers)

        content_url = f"{self.API_ROOT}/repos/{self.repository}/contents/{self.path}"
        current = requests.get(
            content_url,
            headers=headers,
            params={"ref": self.branch},
            timeout=20,
        )
        file_sha = None
        if current.status_code == 200:
            file_sha = current.json().get("sha")
        elif current.status_code != 404:
            current.raise_for_status()

        body = {
            "message": (f"Publish ranked Backend-core and Probe-verified subscription ({len(decoded)} configs)" if decoded else "Clear subscription: no fresh Backend-core and Probe-verified configs"),
            "content": payload.decode("ascii"),
            "branch": self.branch,
        }
        if file_sha:
            body["sha"] = file_sha

        response = requests.put(content_url, headers=headers, json=body, timeout=30)
        response.raise_for_status()
        commit_sha = response.json()["commit"]["sha"]
        action = "Published" if decoded else "Cleared"
        print(f"{action} subscription ({len(decoded)} Backend-core and mobile Probe-verified configs) at {self.repository}/{self.branch}/{self.path}")
        return commit_sha
