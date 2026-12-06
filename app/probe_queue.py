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

    def _validated_issue_payload(self, issue):
        payload = self._issue_payload(issue.get("body"))
        if not isinstance(payload,dict) or payload.get("schema_version") != 1:
            return None
        job_id=str(payload.get("job_id") or "")
        link_hash=str(payload.get("link_hash") or "")
        config_link=str(payload.get("config_link") or "")
        issue_number=int(issue.get("number") or 0)
        if not job_id or not link_hash or not config_link or issue_number <= 0:
            return None
        if self.database.hash_link(config_link) != link_hash:
            LOG.warning("Ignoring Probe issue %s: config hash does not match config_link",issue_number)
            return None
        try:
            # Repairs the small crash window after GitHub issue creation but
            # before the corresponding SQLite job row was committed.
            self.database.save_probe_job(job_id,link_hash,issue_number)
        except Exception:
            LOG.exception("Ignoring unpersistable Probe issue %s",issue_number)
            return None
        return payload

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
    def _result_from_comments(comments,payload):
        for comment in comments:
            body=comment.get("body","")
            if not body.startswith(RESULT_MARKER):
                continue
            try:
                result=json.loads(body[len(RESULT_MARKER):])
            except (TypeError,ValueError):
                continue
            if (
                result.get("job_id")==payload.get("job_id") and
                result.get("link_hash")==payload.get("link_hash")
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

    def _close_rejected_issue(self,issue,payload,reason):
        LOG.warning("Rejecting Probe issue %s: %s",issue.get("number"),reason)
        self.database.update_probe_job(payload["job_id"],"error")
        self._request("PATCH",f"/issues/{issue['number']}",json={
            "state":"closed","labels":[JOB_LABEL,COMPLETED_LABEL],
        })

    def _sync_issue_result(self,issue,payload,comments):
        result=self._result_from_comments(comments,payload)
        if not result:
            return False
        claim=self._claim_for_result(comments,result)
        if not claim:
            self._close_rejected_issue(issue,payload,"result has no matching claim lease/probe identity")
            return False
        self.database.update_probe_job(payload["job_id"],"claimed",claim["probe_id"])
        try:
            self.database.save_probe_result(payload["job_id"],payload["link_hash"],result)
        except (TypeError,ValueError):
            LOG.exception("Rejected invalid Probe result for issue %s",issue["number"])
            self._close_rejected_issue(issue,payload,"result failed schema, provenance, or verdict validation")
            return False
        self._request("PATCH",f"/issues/{issue['number']}",json={
            "state":"closed","labels":[JOB_LABEL,COMPLETED_LABEL],
        })
        return True

    def sync_claims_and_results(self):
        if not self.enabled:
            return 0
        self._ensure_labels()
        synced=0
        seen=set()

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
                # but died before posting its claim comment.
                updated=self._parse_iso(issue.get("updated_at"))
                lease_expired=updated is not None and updated <= datetime.now(timezone.utc)-timedelta(minutes=15)
            if lease_expired:
                self._request("PATCH",f"/issues/{issue_number}",json={
                    "labels":[JOB_LABEL,QUEUE_LABEL],
                })
                self._request("POST",f"/issues/{issue_number}/comments",json={
                    "body":"Probe claim lease expired; job returned to queue."
                })
                self.database.update_probe_job(payload["job_id"],"queued")
            elif claim:
                self.database.update_probe_job(payload["job_id"],"claimed",claim.get("probe_id"))

        # Probe removes the claimed label after submitting a report. Completed
        # issues remain open until this backend has validated and imported it.
        for issue in self._list_issues([COMPLETED_LABEL],state="all"):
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
            elif not self._result_from_comments(comments,payload):
                # A completed-labelled issue without a structured result cannot
                # be retried safely; close it so a fresh job can be issued.
                self._close_rejected_issue(issue,payload,"completed issue has no structured result comment")
        return synced

    def enqueue(self, limit=10):
        if not self.enabled:
            LOG.info("Probe queue skipped: GITHUB_REPOSITORY/GITHUB_TOKEN not configured")
            return 0
        self._ensure_labels()
        active = self._list_issues([JOB_LABEL], state="open")
        active_hashes = set()
        for issue in active:
            labels={item.get("name") for item in issue.get("labels",[]) if isinstance(item,dict)}
            if QUEUE_LABEL not in labels and CLAIMED_LABEL not in labels:
                continue
            payload=self._validated_issue_payload(issue)
            if payload:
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
