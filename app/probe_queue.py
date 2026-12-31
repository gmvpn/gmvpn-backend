"""GitHub Issues-backed queue for independent mobile DPI/Probe verification.

The Android Probe credential only needs Issues: read/write on this private
repository. Backend automation uses its built-in GITHUB_TOKEN.
"""
import hashlib
import json
import logging
import os
import random
import time
import uuid
from datetime import datetime, timedelta, timezone

import requests

LOG = logging.getLogger(__name__)
API = "https://api.github.com"
QUEUE_LABEL = "probe:queued"
CLAIMED_LABEL = "probe:claimed"
COMPLETED_LABEL = "probe:completed"
REJECTED_LABEL = "probe:rejected"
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
        url = f"{API}/repos/{self.repository}{path}"
        # Only retry idempotent reads automatically. In particular, never
        # blindly replay POST /issues: a timeout can happen after GitHub has
        # created the Issue, and replaying it would create a duplicate batch.
        retryable_method = method.upper() in {"GET", "HEAD", "OPTIONS"}
        max_attempts = 4 if retryable_method else 1
        response = None
        for attempt in range(max_attempts):
            try:
                response = self.session.request(
                    method, url, headers=headers, timeout=(10, 30), **kwargs
                )
            except requests.RequestException:
                if attempt + 1 >= max_attempts:
                    raise
                delay = min(8.0, 0.75 * (2 ** attempt)) + random.uniform(0.0, 0.35)
                LOG.warning(
                    "Transient GitHub API network error method=%s path=%s attempt=%s/%s; retrying in %.2fs",
                    method, path, attempt + 1, max_attempts, delay,
                )
                time.sleep(delay)
                continue
            retry_status = response.status_code in {429, 500, 502, 503, 504}
            if retryable_method and retry_status and attempt + 1 < max_attempts:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = min(10.0, max(0.0, float(retry_after))) if retry_after else min(8.0, 0.75 * (2 ** attempt))
                except (TypeError, ValueError):
                    delay = min(8.0, 0.75 * (2 ** attempt))
                delay += random.uniform(0.0, 0.35)
                LOG.warning(
                    "Transient GitHub API response method=%s path=%s status=%s attempt=%s/%s; retrying in %.2fs",
                    method, path, response.status_code, attempt + 1, max_attempts, delay,
                )
                time.sleep(delay)
                continue
            break
        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            # GitHub's JSON error message distinguishes missing permissions,
            # SSO authorization, branch/repository policy, rate limits, etc.
            # Never log request headers (they contain the access token).
            request_id = response.headers.get("X-GitHub-Request-Id", "unknown")
            try:
                error_body = response.text
            except Exception:
                error_body = ""
            error_body = (error_body or "<empty response body>").strip()[:2000]
            detail = (
                f"GitHub API {method} {response.url} failed: "
                f"HTTP {response.status_code}; request_id={request_id}; "
                f"response={error_body}"
            )
            LOG.error("%s", detail)
            raise requests.HTTPError(detail, response=response) from exc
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
            (REJECTED_LABEL, "b60205", "Rejected stale or invalid Probe issue; excluded from sync"),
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

    def _list_issues(self, labels, state="open", since=None):
        """Read every matching Issue; keep page order stable while the queue changes."""
        issues = []
        page = 1
        while True:
            params = {
                "state": state, "labels": ",".join(labels),
                "sort": "created", "direction": "asc",
                "per_page": 100, "page": page,
            }
            if since:
                params["since"] = since
            batch = self._request("GET", "/issues", params=params)
            if not batch:
                break
            issues.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return issues

    def _find_issue_by_batch_id(self, batch_id):
        """Find an Issue created by an earlier ambiguous POST attempt."""
        for issue in self._list_issues([JOB_LABEL], state="all"):
            payload = self._issue_payload(issue.get("body"))
            if isinstance(payload, dict) and payload.get("batch_id") == batch_id:
                return issue
        return None

    def _create_issue_with_retry(self, batch_id, issue_payload):
        """Create a Probe Issue with bounded retries and duplicate protection.

        GitHub does not expose an idempotency key for POST /issues. After any
        ambiguous transport/5xx failure, search both open and closed Probe
        Issues for this immutable batch_id before considering another POST.
        """
        max_attempts = 4
        retryable_statuses = {429, 500, 502, 503, 504}
        for attempt in range(max_attempts):
            try:
                return self._request("POST", "/issues", json=issue_payload)
            except requests.RequestException as exc:
                response = getattr(exc, "response", None)
                status = getattr(response, "status_code", None)
                retryable = (
                    status in retryable_statuses
                    or response is None
                )
                if not retryable or attempt + 1 >= max_attempts:
                    raise

                # A POST may have succeeded even when its response was lost.
                # Never replay it until the exact batch marker has been checked.
                existing = self._find_issue_by_batch_id(batch_id)
                if existing:
                    LOG.warning(
                        "Recovered Probe Issue after ambiguous create response batch=%s issue=%s",
                        batch_id, existing.get("number"),
                    )
                    return existing

                retry_after = (
                    response.headers.get("Retry-After") if response is not None else None
                )
                try:
                    delay = (
                        min(15.0, max(0.0, float(retry_after)))
                        if retry_after else min(12.0, 1.0 * (2 ** attempt))
                    )
                except (TypeError, ValueError):
                    delay = min(12.0, 1.0 * (2 ** attempt))
                delay += random.uniform(0.0, 0.4)
                LOG.warning(
                    "Transient Probe Issue create failure batch=%s status=%s attempt=%s/%s; "
                    "retrying after duplicate check in %.2fs",
                    batch_id, status or "network", attempt + 1, max_attempts, delay,
                )
                time.sleep(delay)

                # Recheck after backoff to cover delayed visibility before replay.
                existing = self._find_issue_by_batch_id(batch_id)
                if existing:
                    LOG.warning(
                        "Recovered Probe Issue during retry backoff batch=%s issue=%s",
                        batch_id, existing.get("number"),
                    )
                    return existing
        raise RuntimeError(f"Probe Issue creation exhausted retries for batch {batch_id}")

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

    def _validated_issue_payload(self, issue):
        payload = self._issue_payload(issue.get("body"))
        issue_number = int(issue.get("number") or 0)
        if not isinstance(payload, dict) or issue_number <= 0:
            return None
        try:
            if payload.get("schema_version") == 1:
                items = [payload]
            elif payload.get("schema_version") in (2, 3):
                items = payload.get("items")
                if (
                    not str(payload.get("batch_id") or "")
                    or payload.get("execution_order") != "sequential"
                    or not isinstance(items, list)
                    or not 1 <= len(items) <= 20
                ):
                    return None
            else:
                return None

            seen_hashes = set()
            seen_jobs = set()
            for index, item in enumerate(items):
                job_id = str(item.get("job_id") or "")
                link_hash = str(item.get("link_hash") or "")
                config_link = str(item.get("config_link") or "")
                config_sha256 = str(item.get("config_sha256") or "")
                required_tests = ["SPEED"] if payload.get("schema_version") == 3 else ["HEALTH", "SPEED"]
                if (
                    not job_id or not link_hash or not config_link
                    or not str(item.get("protocol") or "").strip()
                    or item.get("required_tests") != required_tests
                    or (payload.get("schema_version") == 3 and len(config_sha256) != 64)
                ):
                    return None
                if (
                    job_id in seen_jobs or link_hash in seen_hashes
                    or self.database.hash_link(config_link) != link_hash
                    or (
                        payload.get("schema_version") == 3
                        and self.database.sha256_link(config_link) != config_sha256
                    )
                ):
                    LOG.warning("Ignoring Probe issue %s: duplicate or mismatched config identity", issue_number)
                    return None
                seen_jobs.add(job_id)
                seen_hashes.add(link_hash)
                # Use GitHub's immutable issue creation time to repair legacy
                # jobs that were persisted only after the Probe had already
                # submitted its result. New jobs retain their earlier local
                # pre-enqueue timestamp because save_probe_job keeps the minimum.
                issue_created_at = self._parse_iso(issue.get("created_at"))
                if payload.get("schema_version") == 3:
                    self.database.save_probe_job(
                        job_id, link_hash, issue_number if index == 0 else None,
                        issue_created_at, config_sha256=config_sha256,
                    )
                else:
                    self.database.save_probe_job(
                        job_id, link_hash, issue_number if index == 0 else None,
                        issue_created_at,
                    )
                activate = getattr(self.database, "activate_probe_job", None)
                if activate:
                    activate(job_id)
            return payload
        except ValueError as exc:
            if "unknown config hash" in str(exc):
                LOG.warning(
                    "Rejecting stale Probe issue %s: config no longer exists in backend database",
                    issue_number,
                )
                self._close_rejected_issue(
                    issue, payload, "config no longer exists in backend database"
                )
                return None
            LOG.exception("Ignoring unpersistable Probe issue %s", issue_number)
            return None
        except Exception:
            LOG.exception("Ignoring unpersistable Probe issue %s", issue_number)
            return None

    @staticmethod
    def _parse_iso(value):
        try:
            parsed=datetime.fromisoformat(str(value).replace("Z","+00:00"))
            if parsed.tzinfo is None:
                parsed=parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except (TypeError,ValueError):
            return None

    @staticmethod
    def _result_from_comments(comments, payload):
        batch_marker = "GMVPN_PROBE_BATCH_RESULT "
        for comment in comments:
            body = comment.get("body", "")
            if body.startswith(RESULT_MARKER):
                try:
                    result = json.loads(body[len(RESULT_MARKER):])
                except (TypeError, ValueError):
                    continue
                if result.get("job_id") == payload.get("job_id") and result.get("link_hash") == payload.get("link_hash"):
                    return result
            elif body.startswith(batch_marker):
                try:
                    report = json.loads(body[len(batch_marker):])
                except (TypeError, ValueError):
                    continue
                for result in report.get("results", []):
                    if (
                        isinstance(result, dict)
                        and result.get("job_id") == payload.get("job_id")
                        and result.get("link_hash") == payload.get("link_hash")
                    ):
                        return result
        return None

    def _claim_for_result(self,comments,result):
        submitted=self._parse_iso(result.get("submitted_at"))
        if submitted is None:
            return None
        claims=[]
        for comment in comments:
            body=comment.get("body","")
            if not body.startswith(CLAIM_MARKER):
                continue
            try:
                claim=json.loads(body[len(CLAIM_MARKER):])
            except (TypeError,ValueError):
                continue
            probe_id=str(claim.get("probe_id") or "")
            claimed_at=self._parse_iso(claim.get("claimed_at") or comment.get("created_at"))
            lease_until=self._parse_iso(claim.get("lease_until"))
            if not probe_id or claimed_at is None or lease_until is None:
                continue
            if claimed_at <= submitted <= lease_until:
                claims.append((self._parse_iso(comment.get("created_at")) or claimed_at,claim))
        if not claims:
            return None
        # The earliest still-valid claim wins, exactly as Probe's client-side
        # race arbitration does. Do not select a later claimant merely because
        # its Probe ID matches the submitted report.
        winner=min(claims,key=lambda item:item[0])[1]
        return winner if winner.get("probe_id")==result.get("probe_id") else None

    def _active_claim(self,comments):
        now=datetime.now(timezone.utc)
        claims=[]
        for comment in comments:
            body=comment.get("body","")
            if not body.startswith(CLAIM_MARKER):
                continue
            try:
                claim=json.loads(body[len(CLAIM_MARKER):])
            except (TypeError,ValueError):
                continue
            probe_id=str(claim.get("probe_id") or "")
            claimed_at=self._parse_iso(claim.get("claimed_at") or comment.get("created_at"))
            lease_until=self._parse_iso(claim.get("lease_until"))
            if probe_id and claimed_at and lease_until and claimed_at <= now < lease_until:
                claims.append((self._parse_iso(comment.get("created_at")) or claimed_at,claim))
        return min(claims,key=lambda item:item[0])[1] if claims else None

    def _close_rejected_issue(self, issue, payload, reason):
        LOG.warning("Rejecting Probe issue %s: %s", issue.get("number"), reason)
        items = payload.get("items", [payload])
        for item in items:
            self.database.update_probe_job(item["job_id"], "error")
        self._request("PATCH", f"/issues/{issue['number']}", json={
            "state": "closed", "labels": [JOB_LABEL, REJECTED_LABEL],
        })

    def _batch_result_from_comments(self, comments, payload):
        marker = "GMVPN_PROBE_BATCH_RESULT "
        expected_batch = payload.get("batch_id")
        for comment in comments:
            body = comment.get("body", "")
            if not body.startswith(marker):
                continue
            try:
                report = json.loads(body[len(marker):])
            except (TypeError, ValueError):
                continue
            if report.get("batch_id") == expected_batch and isinstance(report.get("results"), list):
                return report["results"]
        return None

    def _close_partial_batch_issue(self, issue, payload, missing_job_ids):
        """Close a partially imported immutable report and release only missing jobs.

        Already persisted results remain completed. Missing/invalid members are
        marked error so the normal enqueue pass can issue fresh job IDs and a
        new claim lease for those configs.
        """
        missing = set(missing_job_ids)
        for item in payload.get("items", []):
            if item.get("job_id") in missing:
                self.database.update_probe_job(item["job_id"], "error")
        self._request("POST", f"/issues/{issue['number']}/comments", json={
            "body": (
                "GMVPN_PROBE_BATCH_PARTIAL: accepted results were retained; "
                f"{len(missing)} missing or invalid config result(s) were released "
                "for a fresh Probe job."
            )
        })
        self._request("PATCH", f"/issues/{issue['number']}", json={
            "state": "closed", "labels": [JOB_LABEL, REJECTED_LABEL],
        })

    def _already_persisted_result(self, job_id, link_hash, probe_id):
        checker = getattr(self.database, "has_probe_result", None)
        if not checker:
            return False
        try:
            return bool(checker(job_id, link_hash, probe_id))
        except Exception:
            LOG.exception("Could not verify an existing Probe result job=%s", job_id)
            return False

    def _sync_issue_result(self, issue, payload, comments):
        if payload.get("schema_version") == 1:
            result = self._result_from_comments(comments, payload)
            if not result:
                return False
            claim = self._claim_for_result(comments, result)
            if not claim:
                self._close_rejected_issue(issue, payload, "result has no matching claim lease/probe identity")
                return False
            job_id = payload["job_id"]
            if not self._already_persisted_result(job_id, payload["link_hash"], result.get("probe_id")):
                self.database.update_probe_job(job_id, "claimed", claim["probe_id"])
                try:
                    saved = self.database.save_probe_result(job_id, payload["link_hash"], result)
                    if not saved:
                        if self._already_persisted_result(job_id, payload["link_hash"], result.get("probe_id")):
                            self.database.update_probe_job(
                                job_id, "completed", claim["probe_id"],
                                json.dumps(result, ensure_ascii=False)
                            )
                        else:
                            raise ValueError("conflicting duplicate Probe result identity")
                except (TypeError, ValueError):
                    LOG.exception("Rejected invalid Probe result for issue %s", issue["number"])
                    self._close_rejected_issue(issue, payload, "result failed schema, provenance, or verdict validation")
                    return False
        else:
            results = self._batch_result_from_comments(comments, payload)
            if results is None:
                return False
            expected = {item["job_id"]: item for item in payload["items"]}
            accepted = set()
            for result in results:
                if not isinstance(result, dict):
                    continue
                job_id = str(result.get("job_id") or "")
                item = expected.get(job_id)
                if (
                    not item or result.get("link_hash") != item["link_hash"] or job_id in accepted
                    or (
                        payload.get("schema_version") == 3
                        and result.get("config_sha256") != item.get("config_sha256")
                    )
                ):
                    continue
                claim = self._claim_for_result(comments, result)
                if not claim:
                    continue
                # Do not reset a completed DB row to claimed on a replay.
                if self._already_persisted_result(
                    job_id, item["link_hash"], result.get("probe_id")
                ):
                    accepted.add(job_id)
                    continue
                self.database.update_probe_job(job_id, "claimed", claim["probe_id"])
                try:
                    saved = self.database.save_probe_result(job_id, item["link_hash"], result)
                    # A concurrent synchronizer may have committed between the
                    # pre-check and insert; confirm the same identity and restore
                    # the completed job state if that race occurred.
                    if saved:
                        accepted.add(job_id)
                    elif self._already_persisted_result(
                        job_id, item["link_hash"], result.get("probe_id")
                    ):
                        self.database.update_probe_job(
                            job_id, "completed", claim["probe_id"],
                            json.dumps(result, ensure_ascii=False)
                        )
                        accepted.add(job_id)
                except (TypeError, ValueError):
                    LOG.exception("Rejected Probe result job=%s issue=%s", job_id, issue["number"])
                    self.database.update_probe_job(job_id, "error")

            missing = set(expected) - accepted
            if missing:
                LOG.warning(
                    "Probe batch issue %s partially synchronized: %s/%s results; releasing %s",
                    issue["number"], len(accepted), len(expected), sorted(missing)
                )
                self._close_partial_batch_issue(issue, payload, missing)
                return True

        self._request("PATCH", f"/issues/{issue['number']}", json={
            "state": "closed", "labels": [JOB_LABEL, COMPLETED_LABEL],
        })
        return True

    def sync_claims_and_results(self):
        if not self.enabled:
            return 0
        self._ensure_labels()
        synced=0
        seen=set()
        LOG.info("Probe reconciliation started repository=%s", self.repository)

        for issue in self._list_issues([CLAIMED_LABEL]):
            payload=self._validated_issue_payload(issue)
            if not payload:
                continue
            issue_number=int(issue["number"])
            seen.add(issue_number)
            comments=self._request(
                "GET",f"/issues/{issue_number}/comments",params={"per_page":100}
            )
            result=self._result_from_comments(comments,payload)
            if result:
                if self._sync_issue_result(issue,payload,comments):
                    synced+=1
                # Valid results close the issue; invalid reports are marked
                # error and closed. Never restore either one to claimed below.
                continue

            claim=self._active_claim(comments)
            lease_expired=False
            if not claim:
                # Recover the crash window where Probe added the claimed label
                # but died before posting its claim comment. Match the timeout
                # to the lease advertised to Probe; a fixed 15-minute timeout
                # can release a legitimate one-hour claim prematurely.
                lease_seconds = payload.get("lease_seconds", 3600)
                if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int):
                    lease_seconds = 3600
                lease_seconds = max(60, min(lease_seconds, 24 * 60 * 60))
                recovery_grace = timedelta(seconds=lease_seconds + 300)
                updated = self._parse_iso(issue.get("updated_at"))
                lease_expired = (
                    updated is not None
                    and updated <= datetime.now(timezone.utc) - recovery_grace
                )
                LOG.info(
                    "Probe claim recovery check issue=%s lease_seconds=%s "
                    "grace_seconds=%s issue_updated_at=%s expired=%s",
                    issue_number, lease_seconds, int(recovery_grace.total_seconds()),
                    issue.get("updated_at"), lease_expired,
                )
            if lease_expired:
                # GitHub's label transition is authoritative. Reconcile SQLite
                # immediately after the PATCH so a comment API failure cannot
                # strand the row in claimed state.
                self._request("PATCH",f"/issues/{issue_number}",json={
                    "labels":[JOB_LABEL,QUEUE_LABEL],
                })
                for item in payload.get("items", [payload]):
                    reconcile = getattr(self.database, "reconcile_probe_job_state", None)
                    if reconcile:
                        reconcile(item["job_id"], "queued", None)
                    else:
                        self.database.update_probe_job(item["job_id"], "queued")
                try:
                    self._request("POST",f"/issues/{issue_number}/comments",json={
                        "body":"Probe claim lease expired; job returned to queue."
                    })
                except Exception:
                    LOG.warning(
                        "Probe lease-expiry comment failed after issue %s was safely requeued",
                        issue_number, exc_info=True,
                    )
            elif claim:
                for item in payload.get("items", [payload]):
                    reconcile = getattr(self.database, "reconcile_probe_job_state", None)
                    if reconcile:
                        reconcile(item["job_id"], "claimed", claim.get("probe_id"))
                    else:
                        self.database.update_probe_job(item["job_id"], "claimed", claim.get("probe_id"))

        # An Issue carrying the queue label is no longer owned by a Probe.
        # Repair stale SQLite claims and clear the old Probe ID before capacity
        # accounting; otherwise the same configs remain blocked indefinitely.
        for issue in self._list_issues([QUEUE_LABEL], state="open"):
            payload = self._validated_issue_payload(issue)
            if not payload:
                continue
            issue_number = int(issue.get("number") or 0)
            if issue_number > 0:
                seen.add(issue_number)
            for item in payload.get("items", [payload]):
                reconcile = getattr(self.database, "reconcile_probe_job_state", None)
                if reconcile:
                    reconcile(item["job_id"], "queued", None)
                else:
                    self.database.update_probe_job(item["job_id"], "queued")

        # Probe removes the claimed label after submitting a report. Completed
        # issues remain open until this backend has validated and imported it.
        # Probe leaves result Issues open until this backend imports and closes them.
        # Scanning state=all would revisit every already-synced closed Issue forever.
        for issue in self._list_issues([COMPLETED_LABEL], state="open"):
            issue_number=int(issue.get("number") or 0)
            if issue_number <= 0 or issue_number in seen:
                continue
            payload=self._validated_issue_payload(issue)
            if not payload:
                continue
            comments=self._request(
                "GET",f"/issues/{issue_number}/comments",params={"per_page":100}
            )
            if self._sync_issue_result(issue,payload,comments):
                synced+=1
            else:
                has_result = (
                    self._batch_result_from_comments(comments, payload) is not None
                    if payload.get("schema_version") == 2
                    else self._result_from_comments(comments, payload) is not None
                )
                if not has_result:
                    # A completed-labelled issue without a structured result cannot
                    # be retried safely; close it so a fresh job can be issued.
                    self._close_rejected_issue(
                        issue, payload, "completed issue has no structured result comment"
                    )
        # Reconcile SQLite's active jobs against every surviving queue Issue.
        # Batch siblings have no issue_number (the DB column is UNIQUE), so
        # identity is recovered from each Issue's immutable payload/job_id.
        known_issues = {}
        reconciliation_issues = self._list_issues([JOB_LABEL], state="open")
        closed_since = (
            datetime.now(timezone.utc) - timedelta(days=3)
        ).isoformat().replace("+00:00", "Z")
        reconciliation_issues.extend(
            self._list_issues([JOB_LABEL], state="closed", since=closed_since)
        )
        for queue_issue in reconciliation_issues:
            raw_payload = self._issue_payload(queue_issue.get("body"))
            if not isinstance(raw_payload, dict):
                continue
            raw_items = (
                raw_payload.get("items", [])
                if raw_payload.get("schema_version") == 2
                else [raw_payload]
            )
            for raw_item in raw_items:
                if isinstance(raw_item, dict) and raw_item.get("job_id"):
                    known_issues[str(raw_item["job_id"])] = queue_issue

        get_active_jobs = getattr(self.database, "get_active_probe_jobs", None)
        release_orphans = getattr(self.database, "release_orphaned_probe_jobs", None)
        closed_without_result = []
        missing_issues = []
        if get_active_jobs and release_orphans:
            active_jobs = get_active_jobs()
            for job in active_jobs:
                job_id = str(job.get("job_id") or "")
                owner_issue = known_issues.get(job_id)
                if owner_issue is None:
                    missing_issues.append(job_id)
                    continue
                if owner_issue.get("state") != "closed":
                    continue

                # A manually closed Issue may still contain a valid result.
                # Import it before considering the job orphaned.
                owner_payload = self._issue_payload(owner_issue.get("body"))
                if not isinstance(owner_payload, dict):
                    closed_without_result.append(job_id)
                    continue
                comments = self._request(
                    "GET", f"/issues/{int(owner_issue['number'])}/comments",
                    params={"per_page": 100},
                )
                try:
                    if self._sync_issue_result(owner_issue, owner_payload, comments):
                        synced += 1
                        continue
                except Exception:
                    LOG.exception(
                        "Closed Probe Issue reconciliation failed issue=%s job=%s",
                        owner_issue.get("number"), job_id,
                    )
                closed_without_result.append(job_id)

            # A closed Issue cannot be claimed again; a short grace allows a
            # just-posted report to arrive before the comment fetch completes.
            released_closed = release_orphans(
                closed_without_result, older_than_minutes=5
            )
            # Missing/deleted Issues may represent a still-running one-hour
            # claim. Wait two hours before releasing their DB rows.
            released_missing = release_orphans(
                missing_issues, older_than_minutes=120
            )
            if released_closed or released_missing:
                LOG.warning(
                    "Probe orphan reconciliation released closed=%s missing=%s "
                    "active_jobs=%s known_issue_jobs=%s",
                    released_closed, released_missing, len(active_jobs),
                    len(known_issues),
                )
        LOG.info(
            "Probe reconciliation finished repository=%s synced_issues=%s "
            "claimed_issues_seen=%s known_jobs=%s missing_jobs=%s "
            "closed_without_result=%s",
            self.repository, synced, len(seen), len(known_issues),
            len(missing_issues), len(closed_without_result),
        )
        return synced

    def enqueue(self, limit=50):
        if not self.enabled:
            LOG.info("Probe queue skipped: GITHUB_REPOSITORY/GITHUB_TOKEN not configured")
            return 0
        self._ensure_labels()
        active = self._list_issues([JOB_LABEL], state="open")
        active_hashes = set()
        queued_issue_configs = 0
        claimed_issue_configs = 0
        for issue in active:
            labels = {item.get("name") for item in issue.get("labels", []) if isinstance(item, dict)}
            if QUEUE_LABEL not in labels and CLAIMED_LABEL not in labels:
                continue
            payload = self._validated_issue_payload(issue)
            if payload:
                items = payload.get("items", [payload])
                active_hashes.update(item["link_hash"] for item in items)
                if CLAIMED_LABEL in labels:
                    claimed_issue_configs += len(items)
                else:
                    queued_issue_configs += len(items)

        # A previous process may have died after pre-registering jobs but
        # before creating their GitHub Issue. Active Issues were recovered
        # above; expire only the remaining orphaned pending_publish rows.
        expire_orphans = getattr(self.database, "expire_unpublished_probe_jobs", None)
        if expire_orphans:
            expired = expire_orphans(max_age_minutes=15)
            if expired:
                LOG.warning("Released %s orphaned pre-publish Probe jobs", expired)

        # The mobile Probe is a finite-capacity consumer. Bound the total
        # active backlog so one backend cycle cannot create thousands of Issues
        # faster than the phone can process them.
        # One mobile device is a finite-capacity consumer. The default is
        # deliberately bounded to roughly one hour at the observed sequential
        # Probe throughput; deployments with additional consumers can override it.
        try:
            max_active_configs = int(os.getenv("PROBE_MAX_ACTIVE_CONFIGS", "5000"))
        except (TypeError, ValueError):
            max_active_configs = 200
        max_active_configs = max(20, min(max_active_configs, 10000))
        get_active_jobs = getattr(self.database, "get_active_probe_jobs", None)
        active_job_rows = list(get_active_jobs() or []) if get_active_jobs else []
        active_job_count = len(active_job_rows) if get_active_jobs else len(active_hashes)
        oldest_created = min(
            (
                self._parse_iso(item.get("created_at"))
                for item in active_job_rows
                if isinstance(item, dict) and self._parse_iso(item.get("created_at")) is not None
            ),
            default=None,
        )
        oldest_active_age_seconds = (
            max(0, int((datetime.now(timezone.utc) - oldest_created).total_seconds()))
            if oldest_created is not None else None
        )
        status_counts = {
            status: sum(1 for item in active_job_rows if item.get("status") == status)
            for status in ("pending_publish", "queued", "claimed")
        }
        LOG.info(
            "Probe backlog snapshot issue_queued_configs=%s issue_claimed_configs=%s "
            "db_pending_publish=%s db_queued=%s db_claimed=%s db_active=%s "
            "oldest_active_age_seconds=%s cap=%s",
            queued_issue_configs, claimed_issue_configs,
            status_counts["pending_publish"], status_counts["queued"],
            status_counts["claimed"], active_job_count,
            oldest_active_age_seconds, max_active_configs,
        )
        available_slots = max_active_configs - max(active_job_count, len(active_hashes))
        if available_slots <= 0:
            LOG.info(
                "Probe dispatch paused: active backlog at capacity active=%s "
                "issue_configs=%s cap=%s",
                active_job_count, len(active_hashes), max_active_configs,
            )
            return 0

        candidate_limit = min(max(int(limit), 0), 50, available_slots)
        candidate_rows = self.database.get_probe_candidates(limit=candidate_limit)
        candidates = [
            item for item in candidate_rows
            if item["link_hash"] not in active_hashes
        ]
        already_active = len(candidate_rows) - len(candidates)
        LOG.info(
            "Probe dispatch capacity active=%s issue_configs=%s cap=%s "
            "available_slots=%s candidate_rows=%s already_active=%s selected=%s",
            active_job_count, len(active_hashes), max_active_configs,
            available_slots, len(candidate_rows), already_active, len(candidates),
        )
        if not candidates:
            LOG.info(
                "Probe dispatch idle reason=%s",
                "no_eligible_candidates" if not candidate_rows else "all_candidates_already_active",
            )
        # Keep each GitHub Issue comfortably below the 65,536-character
        # body limit, even when share links are unusually long.
        groups = []
        current_group = []
        estimated_chars = 0
        for item in candidates:
            item_size = len(item["link"]) + 512
            if current_group and (len(current_group) >= 20 or estimated_chars + item_size > 50000):
                groups.append(current_group)
                current_group = []
                estimated_chars = 0
            current_group.append(item)
            estimated_chars += item_size
        if current_group:
            groups.append(current_group)

        created = 0
        for group in groups:
            batch_id = str(uuid.uuid4())
            created_at = datetime.now(timezone.utc).isoformat()
            items = []
            for item in group:
                items.append({
                    "job_id": str(uuid.uuid4()),
                    "link_hash": item["link_hash"],
                    "config_sha256": item.get("config_sha256") or hashlib.sha256(
                        item["link"].encode("utf-8")
                    ).hexdigest(),
                    "protocol": item["protocol"],
                    "config_link": item["link"],
                    "required_tests": ["SPEED"],
                })
            payload = {
                "schema_version": 3,
                "batch_id": batch_id,
                "created_at": created_at,
                "lease_seconds": 3600,
                "execution_order": "sequential",
                "items": items,
            }
            body = (
                "Automatically queued immutable-config Download verification batch (up to 20 configs). "
                "The Probe device must verify each config SHA-256 and run Download only "
                "over a verified direct Wi-Fi/mobile network. One result report is submitted per batch.\n\n"
                "<!-- GMVPN_PROBE_JOB " + json.dumps(payload, separators=(",", ":")) + " -->"
            )

            # Critical ordering: persist every job before the Issue becomes
            # visible to the polling Android Probe. Otherwise a fast Probe can
            # claim, test and submit before SQLite has created_at/job_id rows.
            for item in items:
                self.database.save_probe_job(
                    item["job_id"], item["link_hash"], None, created_at,
                    "pending_publish",
                )

            try:
                issue = self._create_issue_with_retry(
                    batch_id,
                    {
                        "title": f"GMVPN Probe Batch | {batch_id[:12]} | {len(items)} configs",
                        "body": body,
                        "labels": [JOB_LABEL, QUEUE_LABEL],
                    },
                )
            except Exception:
                # A failed Issue creation must not leave jobs blocking future
                # candidate selection. They remain auditable as error rows.
                for item in items:
                    self.database.update_probe_job(item["job_id"], "error")
                raise

            # Attach the Issue number only after successful creation. Sibling
            # jobs keep NULL because issue_number is unique in the DB schema.
            for index, item in enumerate(items):
                self.database.save_probe_job(
                    item["job_id"], item["link_hash"],
                    issue["number"] if index == 0 else None, created_at,
                )
                activate = getattr(self.database, "activate_probe_job", None)
                if activate:
                    activate(item["job_id"])
                active_hashes.add(item["link_hash"])
            created += 1
            LOG.info(
                "Created Probe batch=%s issue=%s configs=%s first=%s last=%s",
                batch_id, issue["number"], len(items),
                items[0]["link_hash"], items[-1]["link_hash"]
            )
        return created
