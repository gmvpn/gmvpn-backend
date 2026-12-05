"""GitHub Issues-backed queue for independent mobile DPI/Probe verification.

The Android Probe credential only needs Issues: read/write on this private
repository. Backend automation uses its built-in GITHUB_TOKEN.
"""
import json
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone

import requests

LOG = logging.getLogger(__name__)
API = "https://api.github.com"
QUEUE_LABEL = "probe:queued"
CLAIMED_LABEL = "probe:claimed"
COMPLETED_LABEL = "probe:completed"
JOB_LABEL = "probe:job"
RESULT_MARKER = "GMVPN_PROBE_RESULT "
CLAIM_MARKER = "GMVPN_PROBE_CLAIM "


class ProbeGitHubQueue:
    def __init__(self, database, repository=None, token=None, session=None):
        self.database = database
        self.repository = (repository or os.getenv("GITHUB_REPOSITORY", "")).strip()
        self.token = (token or os.getenv("GITHUB_TOKEN", "")).strip()
        self.session = session or requests.Session()
        self.enabled = bool(self.repository and self.token)

    def _request(self, method, path, **kwargs):
        if not self.enabled:
            raise RuntimeError("Probe GitHub queue is not configured")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        headers.update(kwargs.pop("headers", {}))
        response = self.session.request(
            method, f"{API}/repos/{self.repository}{path}",
            headers=headers, timeout=(10, 30), **kwargs
        )
        response.raise_for_status()
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    def _ensure_labels(self):
        existing = self._request("GET", "/labels", params={"per_page": 100})
        names = {item["name"] for item in existing}
        for name, color, description in (
            (QUEUE_LABEL, "0e8a16", "Waiting for a mobile Probe device"),
            (CLAIMED_LABEL, "fbca04", "Claimed by a mobile Probe device"),
            (COMPLETED_LABEL, "1d76db", "Mobile Probe result submitted"),
            (JOB_LABEL, "5319e7", "GMVPN mobile Probe job"),
        ):
            if name in names:
                continue
            try:
                self._request("POST", "/labels", json={
                    "name": name, "color": color, "description": description
                })
            except requests.HTTPError as exc:
                # A concurrent scheduled invocation may have created it.
                if exc.response is None or exc.response.status_code != 422:
                    raise

    def _list_issues(self, labels, state="open"):
        issues = []
        for page in range(1, 11):
            batch = self._request(
                "GET", "/issues",
                params={
                    "state": state, "labels": ",".join(labels),
                    "per_page": 100, "page": page,
                },
            )
            if not batch:
                break
            issues.extend(batch)
            if len(batch) < 100:
                break
        return issues

    @staticmethod
    def _issue_payload(body):
        if not body:
            return None
        start = body.find("<!-- GMVPN_PROBE_JOB ")
        if start < 0:
            return None
        start += len("<!-- GMVPN_PROBE_JOB ")
        end = body.find(" -->", start)
        if end < 0:
            return None
        try:
            return json.loads(body[start:end])
        except (TypeError, ValueError):
            return None

    def sync_claims_and_results(self):
        if not self.enabled:
            return 0
        self._ensure_labels()
        synced = 0

        for issue in self._list_issues([CLAIMED_LABEL]):
            payload = self._issue_payload(issue.get("body"))
            if not payload:
                continue
            comments = self._request("GET", f"/issues/{issue['number']}/comments",
                                     params={"per_page": 100})
            claim = None
            result = None
            for comment in comments:
                body = comment.get("body", "")
                if body.startswith(CLAIM_MARKER):
                    try:
                        claim = json.loads(body[len(CLAIM_MARKER):])
                    except ValueError:
                        pass
                if body.startswith(RESULT_MARKER):
                    try:
                        result = json.loads(body[len(RESULT_MARKER):])
                    except ValueError:
                        pass

            if result:
                if result.get("job_id") != payload.get("job_id"):
                    LOG.warning("Ignoring Probe result with mismatched job id on issue %s", issue["number"])
                    continue
                if result.get("link_hash") != payload.get("link_hash"):
                    LOG.warning("Ignoring Probe result with mismatched config hash on issue %s", issue["number"])
                    continue
                if self.database.save_probe_result(
                    payload["job_id"], payload["link_hash"], result
                ):
                    synced += 1
                self._request("PATCH", f"/issues/{issue['number']}", json={
                    "state": "closed",
                    "labels": [JOB_LABEL, COMPLETED_LABEL],
                })
                continue

            lease_expired = False
            if claim and claim.get("lease_until"):
                try:
                    lease = datetime.fromisoformat(
                        claim["lease_until"].replace("Z", "+00:00")
                    )
                except ValueError:
                    lease = datetime.now(timezone.utc) - timedelta(minutes=1)
                lease_expired = lease <= datetime.now(timezone.utc)
            elif not claim:
                # Recover the narrow crash window where Probe changed the
                # label but died before it could post its claim comment.
                try:
                    updated = datetime.fromisoformat(
                        issue.get("updated_at", "").replace("Z", "+00:00")
                    )
                    lease_expired = updated <= datetime.now(timezone.utc) - timedelta(minutes=15)
                except ValueError:
                    lease_expired = False

            if lease_expired:
                self._request("PATCH", f"/issues/{issue['number']}", json={
                    "labels": [JOB_LABEL, QUEUE_LABEL],
                })
                self._request("POST", f"/issues/{issue['number']}/comments",
                              json={"body": "Probe claim lease expired; job returned to queue."})
                self.database.update_probe_job(payload["job_id"], "queued")
            elif claim:
                self.database.update_probe_job(
                    payload["job_id"], "claimed", claim.get("probe_id")
                )

        # A completed label is also accepted if the issue was closed by Probe.
        for issue in self._list_issues([COMPLETED_LABEL], state="all"):
            payload = self._issue_payload(issue.get("body"))
            if not payload:
                continue
            comments = self._request("GET", f"/issues/{issue['number']}/comments",
                                     params={"per_page": 100})
            for comment in comments:
                body = comment.get("body", "")
                if not body.startswith(RESULT_MARKER):
                    continue
                try:
                    result = json.loads(body[len(RESULT_MARKER):])
                except ValueError:
                    continue
                if result.get("job_id") == payload.get("job_id") and                         result.get("link_hash") == payload.get("link_hash"):
                    if self.database.save_probe_result(
                        payload["job_id"], payload["link_hash"], result
                    ):
                        synced += 1
                    break
        return synced

    def enqueue(self, limit=10):
        if not self.enabled:
            LOG.info("Probe queue skipped: GITHUB_REPOSITORY/GITHUB_TOKEN not configured")
            return 0
        self._ensure_labels()
        active = self._list_issues([JOB_LABEL], state="open")
        active_hashes = set()
        for issue in active:
            payload = self._issue_payload(issue.get("body"))
            if payload and payload.get("link_hash"):
                active_hashes.add(payload["link_hash"])

        created = 0
        for item in self.database.get_probe_candidates(limit=limit):
            if item["link_hash"] in active_hashes:
                continue
            job_id = str(uuid.uuid4())
            payload = {
                "schema_version": 1,
                "job_id": job_id,
                "link_hash": item["link_hash"],
                "protocol": item["protocol"],
                "config_link": item["link"],
                "required_tests": ["HEALTH", "SPEED"],
                "created_at": datetime.now(timezone.utc).isoformat(),
                "lease_seconds": 900,
            }
            body = (
                "Automatically queued mobile verification job. The Probe device must "
                "run Health followed by Speed on verified IranCell mobile data.\n\n"
                "<!-- GMVPN_PROBE_JOB " + json.dumps(payload, separators=(",", ":")) + " -->"
            )
            issue = self._request("POST", "/issues", json={
                "title": f"GMVPN Probe Job | {item['link_hash'][:16]}",
                "body": body,
                "labels": [JOB_LABEL, QUEUE_LABEL],
            })
            self.database.save_probe_job(job_id, item["link_hash"], issue["number"])
            active_hashes.add(item["link_hash"])
            created += 1
            LOG.info("Created Probe job=%s issue=%s config=%s",
                     job_id, issue["number"], item["link_hash"])
        return created
