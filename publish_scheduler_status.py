"""Publish the authoritative SQLite scheduler state as a GitHub Issue.

The Android Probe uses its existing Issues-only token to read this status and
create a one-shot wake-up Issue. No Actions/Contents token is embedded in APK.
"""
import json
import os
import sqlite3
from datetime import datetime, timezone
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
STATUS_LABEL = "gmvpn:scheduler-status"
FORCE_RUN_LABEL = "gmvpn:force-run-request"
STATUS_MARKER = "<!-- GMVPN_SCHEDULER_STATUS "
FORCE_REQUEST_MARKER = "<!-- GMVPN_FORCE_RUN_REQUEST "
STATUS_REFRESH_MARKER = "<!-- GMVPN_SCHEDULER_STATUS_REFRESH "


def _api(method, url, token, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read()
            return json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:1000]
        if exc.code == 422 and method == "POST" and url.endswith("/labels"):
            return None
        raise RuntimeError(f"GitHub API {method} failed: HTTP {exc.code}: {detail}") from exc


def _parse_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _close_fulfilled_requests(base, token, last_finished_at):
    """Close old Probe wake-ups already satisfied by a completed backend cycle.

    This is essential when the Issue-triggered workflow was delayed behind a
    busy Actions runner but Cron completed the requested work first. Leaving
    those Issues open would make Probe create a fresh duplicate every poll.
    """
    finished = _parse_timestamp(last_finished_at)
    if finished is None:
        return 0
    query = urllib.parse.urlencode({
        "state": "open", "labels": FORCE_RUN_LABEL, "per_page": 100,
    })
    issues = _api("GET", f"{base}/issues?{query}", token) or []
    closed = 0
    for issue in issues:
        if "pull_request" in issue:
            continue
        body = issue.get("body") or ""
        if FORCE_REQUEST_MARKER not in body and STATUS_REFRESH_MARKER not in body:
            continue
        created = _parse_timestamp(issue.get("created_at"))
        if created is None or created > finished:
            continue
        _api("PATCH", f"{base}/issues/{issue['number']}", token, {
            "state": "closed", "state_reason": "completed",
        })
        closed += 1
    return closed



def _probe_queue_snapshot(base, token):
    """Count live GitHub Probe batch Issues without touching the Probe queue."""
    observed_at = datetime.now(timezone.utc)
    snapshot = {
        "available": True,
        "queued_batches": 0,
        "claimed_batches": 0,
        "oldest_queued_at": None,
        "oldest_queued_age_seconds": None,
        "observed_at": observed_at.isoformat().replace("+00:00", "Z"),
    }

    def list_open(label):
        issues = []
        page = 1
        while True:
            query = urllib.parse.urlencode({
                "state": "open", "labels": label,
                "sort": "created", "direction": "asc",
                "per_page": 100, "page": page,
            })
            batch = _api("GET", f"{base}/issues?{query}", token) or []
            batch = [item for item in batch if "pull_request" not in item]
            issues.extend(batch)
            if len(batch) < 100:
                return issues
            page += 1

    queued = list_open("probe:queued")
    claimed = list_open("probe:claimed")
    snapshot["queued_batches"] = len(queued)
    snapshot["claimed_batches"] = len(claimed)
    timestamps = [
        (created, issue)
        for issue in queued
        if (created := _parse_timestamp(issue.get("created_at"))) is not None
    ]
    if timestamps:
        oldest = min(created for created, _ in timestamps)
        snapshot["oldest_queued_at"] = oldest.isoformat().replace("+00:00", "Z")
        snapshot["oldest_queued_age_seconds"] = max(
            0, int((observed_at - oldest).total_seconds())
        )
    return snapshot

def publish_scheduler_status():
    token = os.getenv("GITHUB_TOKEN", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    db_path = os.getenv("SQLITE_PATH", "../state/backend.sqlite3")
    if not token or not repository:
        return False

    with sqlite3.connect(db_path, timeout=30) as db:
        db.row_factory = sqlite3.Row
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduler_state'"
        ).fetchone()
        row = db.execute("SELECT * FROM scheduler_state WHERE id=1").fetchone() if exists else None
    state = dict(row) if row else {
        "run_status": "idle", "next_run_at": None,
        "last_run_started_at": None, "last_test_finished_at": None,
    }
    base = f"{API}/repos/{repository}"
    try:
        probe_queue = _probe_queue_snapshot(base, token)
    except Exception as exc:
        # Never turn an API/read failure into a misleading empty queue.
        probe_queue = {
            "available": False,
            "error": f"{type(exc).__name__}: {str(exc)[:300]}",
            "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    scheduler_run_status = state.get("run_status") or "idle"
    workflow_status = os.getenv("SCHEDULER_WORKFLOW_STATUS", "").strip().lower() or None
    scheduler_due = os.getenv("SCHEDULER_DUE", "").strip().lower()
    if scheduler_due == "false":
        operation_status = "skipped_not_due"
    elif workflow_status == "cancelled":
        operation_status = "workflow_cancelled"
    elif workflow_status in {"failure", "timed_out", "action_required"}:
        operation_status = "workflow_failed"
    elif scheduler_run_status == "yielded":
        operation_status = "cycle_yielded_pending_resume"
    elif scheduler_run_status == "completed":
        operation_status = "completed"
    elif scheduler_run_status == "failed":
        operation_status = "backend_failed"
    elif scheduler_run_status == "running":
        operation_status = "running"
    elif workflow_status == "success":
        operation_status = "workflow_succeeded_without_backend_completion"
    else:
        operation_status = "status_unknown"

    payload = {
        "schema_version": 2,
        "run_status": scheduler_run_status,
        "operation_status": operation_status,
        "workflow_status": workflow_status,
        "scheduler_due": scheduler_due or None,
        "next_run_at": state.get("next_run_at"),
        "last_run_started_at": state.get("last_run_started_at"),
        "last_test_finished_at": state.get("last_test_finished_at"),
        "probe_queue": probe_queue,
    }
    body = STATUS_MARKER + json.dumps(payload, separators=(",", ":")) + " -->"
    labels = _api("GET", f"{base}/labels?per_page=100", token)
    existing_labels = {item.get("name") for item in labels or []}
    for name, color, description in (
        (
            STATUS_LABEL, "1d76db",
            "Authoritative GMVPN backend scheduler status for Probe",
        ),
        (
            FORCE_RUN_LABEL, "fbca04",
            "One-shot backend wake-up request created by the authorized Probe device",
        ),
    ):
        if name not in existing_labels:
            _api("POST", f"{base}/labels", token, {
                "name": name, "color": color, "description": description,
            })

    query = urllib.parse.urlencode({
        "state": "open", "labels": STATUS_LABEL, "per_page": 10,
    })
    issues = _api("GET", f"{base}/issues?{query}", token) or []
    status_issue = next(
        (item for item in issues if "pull_request" not in item), None
    )
    title = "GMVPN Backend Scheduler Status"
    if status_issue:
        _api("PATCH", f"{base}/issues/{status_issue['number']}", token, {
            "title": title, "body": body, "labels": [STATUS_LABEL],
        })
    else:
        _api("POST", f"{base}/issues", token, {
            "title": title, "body": body, "labels": [STATUS_LABEL],
        })
    closed_requests = _close_fulfilled_requests(
        base, token, payload.get("last_test_finished_at")
    )
    print(
        "Scheduler status published: "
        f"status={payload['run_status']} operation_status={payload['operation_status']} "
        f"workflow_status={payload['workflow_status']} due={payload['scheduler_due']} "
        f"next_run_at={payload['next_run_at']} fulfilled_probe_requests_closed={closed_requests}",
        flush=True,
    )
    return True


if __name__ == "__main__":
    publish_scheduler_status()
