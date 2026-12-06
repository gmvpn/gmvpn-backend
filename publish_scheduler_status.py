"""Publish the authoritative SQLite scheduler state as a GitHub Issue.

The Android Probe uses its existing Issues-only token to read this status and
create a one-shot wake-up Issue. No Actions/Contents token is embedded in APK.
"""
import json
import os
import sqlite3
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
STATUS_LABEL = "gmvpn:scheduler-status"
FORCE_RUN_LABEL = "gmvpn:force-run-request"
STATUS_MARKER = "<!-- GMVPN_SCHEDULER_STATUS "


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
    payload = {
        "schema_version": 1,
        "run_status": state.get("run_status") or "idle",
        "next_run_at": state.get("next_run_at"),
        "last_run_started_at": state.get("last_run_started_at"),
        "last_test_finished_at": state.get("last_test_finished_at"),
    }
    body = STATUS_MARKER + json.dumps(payload, separators=(",", ":")) + " -->"
    base = f"{API}/repos/{repository}"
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
    print(
        "Scheduler status published: "
        f"status={payload['run_status']} next_run_at={payload['next_run_at']}",
        flush=True,
    )
    return True


if __name__ == "__main__":
    publish_scheduler_status()
