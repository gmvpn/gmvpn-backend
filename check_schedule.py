import os
import sqlite3
import subprocess
import json
import urllib.error
import urllib.request
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path


# GitHub-hosted jobs have a hard six-hour timeout. Add a ten-minute safety
# margin so a healthy long-running backend is never recovered prematurely.
MAX_BACKEND_RUNTIME = timedelta(hours=6)
STALE_RUN_GRACE = timedelta(minutes=10)


def _parse_utc(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def github_workflow_run_state(run_id):
    """Return the authoritative state of the exact Actions run holding the lease."""
    token = os.getenv("GITHUB_TOKEN", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    if not token or not repository or not str(run_id).isdigit():
        raise RuntimeError("Cannot verify scheduler lease: GitHub token/repository/run id unavailable")
    url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        raise RuntimeError(f"Unable to verify GitHub Actions run {run_id}: {exc}") from exc
    return payload.get("status"), payload.get("conclusion")


def find_github_run_for_lease(started_at):
    """Find a unique legacy run whose start time matches an old lease timestamp."""
    token = os.getenv("GITHUB_TOKEN", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    if not token or not repository:
        raise RuntimeError("Cannot reconcile legacy lease without GitHub API credentials")
    start = _parse_utc(started_at)
    if start is None:
        return None, None
    day = start.date().isoformat()
    query = urllib.parse.urlencode({"created": day, "per_page": 100})
    url = f"https://api.github.com/repos/{repository}/actions/runs?{query}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as exc:
        raise RuntimeError(f"Unable to discover legacy GitHub run: {exc}") from exc

    matches = []
    for run in payload.get("workflow_runs", []):
        path = str(run.get("path") or "")
        if not (path.endswith("/scheduled-backend.yml") or path.endswith("/probe-backend-wakeup.yml")):
            continue
        run_started = _parse_utc(run.get("run_started_at") or run.get("created_at"))
        if run_started is not None and abs((run_started - start).total_seconds()) <= 600:
            matches.append(run)
    if len(matches) > 1:
        raise RuntimeError(
            "Multiple GitHub Actions runs match the legacy lease timestamp; "
            "preserving the lease rather than guessing"
        )
    if not matches:
        return None, None
    match = matches[0]
    return match.get("id"), (match.get("status"), match.get("conclusion"))


def recover_stale_running_lease(conn, now=None, run_state_lookup=None):
    """Recover a lease only after its exact GitHub Actions run is terminal.

    Legacy leases without a stored run id retain the conservative hard-timeout
    recovery path. API errors fail closed and never steal a possibly active lease.
    """
    now = now or datetime.now(timezone.utc)
    columns = {
        item["name"] for item in conn.execute("PRAGMA table_info(scheduler_state)")
    }
    if "last_run_started_at" not in columns:
        print(
            "⚠️ Scheduler table has no run-start timestamp; refusing unsafe automatic recovery",
            flush=True,
        )
        return False
    if "github_run_id" not in columns:
        conn.execute("ALTER TABLE scheduler_state ADD COLUMN github_run_id TEXT")
        conn.commit()
    row = conn.execute(
        "SELECT * FROM scheduler_state WHERE id=1"
    ).fetchone()
    if not row or row["run_status"] != "running":
        return False

    started_at = _parse_utc(row["last_run_started_at"])
    if started_at is None:
        print(
            "⚠️ Scheduler lease is running but has no valid start timestamp; "
            "refusing automatic recovery",
            flush=True,
        )
        return False

    age = now - started_at
    run_id = row["github_run_id"] if "github_run_id" in row.keys() else None
    if run_id:
        lookup = run_state_lookup or github_workflow_run_state
        try:
            status, conclusion = lookup(run_id)
        except Exception as exc:
            print(f"⚠️ GitHub run state unavailable; preserving lease run_id={run_id}: {exc}", flush=True)
            return False
    else:
        try:
            discovered_id, discovered_state = find_github_run_for_lease(row["last_run_started_at"])
        except Exception as exc:
            stale_after = MAX_BACKEND_RUNTIME + STALE_RUN_GRACE
            if age > stale_after:
                print(
                    "⚠️ Legacy Actions lookup unavailable after the hard job limit; "
                    f"using conservative timeout recovery: {exc}",
                    flush=True,
                )
                status, conclusion = "completed", "legacy_hard_timeout"
            else:
                print(f"⚠️ Legacy lease reconciliation unavailable; preserving lease: {exc}", flush=True)
                return False
        else:
            if discovered_id:
                run_id = discovered_id
                status, conclusion = discovered_state
                print(f"Matched legacy scheduler lease to GitHub run_id={run_id}", flush=True)
            else:
                status = None
                conclusion = None

    if status is not None:
        if status != "completed":
            print(
                f"⏳ Backend lease remains protected by GitHub run "
                f"run_id={run_id} status={status!r}",
                flush=True,
            )
            return False
        print(
            f"GitHub run is terminal; reconciling lease run_id={run_id} "
            f"conclusion={conclusion!r}",
            flush=True,
        )
    else:
        stale_after = MAX_BACKEND_RUNTIME + STALE_RUN_GRACE
        if age <= stale_after:
            print(
                "⏳ Legacy backend lease remains protected "
                f"age_seconds={max(0, int(age.total_seconds()))} "
                f"stale_after_seconds={int(stale_after.total_seconds())}",
                flush=True,
            )
            return False

    conn.execute("""
        UPDATE scheduler_state
        -- Lease recovery is not a completed test cycle. Preserve
        -- last_test_finished_at so a queued Probe request is not falsely
        -- considered satisfied by the recovery timestamp.
        SET run_status='failed',
            github_run_id=NULL,
            next_run_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','+15 minutes')
        WHERE id=1 AND run_status='running'
    """)
    conn.commit()
    print(
        "Recovered stale backend lease "
        f"age_seconds={int(age.total_seconds())}; retry backoff=15 minutes",
        flush=True,
    )
    return True


def main():
    db_path = Path(os.getenv("SQLITE_PATH", "../state/backend.sqlite3")).resolve()
    state_dir = Path(os.getenv("BACKEND_DATA_DIR", "../state")).resolve()
    force = os.getenv("FORCE_RUN", "").strip().lower() in {"1", "true", "yes"}
    due = force or not db_path.exists()
    changed = False
    active_lease = False

    if db_path.exists():
        conn = sqlite3.connect(db_path, timeout=60)
        conn.row_factory = sqlite3.Row
        try:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduler_state'"
            ).fetchone()
            row = conn.execute("SELECT * FROM scheduler_state WHERE id=1").fetchone() if table else None
            if row and row["run_status"] == "running":
                changed = recover_stale_running_lease(conn)
                row = conn.execute("SELECT * FROM scheduler_state WHERE id=1").fetchone()
                active_lease = bool(row and row["run_status"] == "running")
            if active_lease:
                due = False
            elif not force:
                if not row or not row["next_run_at"]:
                    due = True
                else:
                    next_run = datetime.fromisoformat(row["next_run_at"].replace("Z", "+00:00"))
                    if next_run.tzinfo is None:
                        next_run = next_run.replace(tzinfo=timezone.utc)
                    due = datetime.now(timezone.utc) >= next_run
            if changed:
                checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                if checkpoint and int(checkpoint[0]) != 0:
                    raise RuntimeError("SQLite WAL checkpoint is busy; refusing to commit stale scheduler state")
        finally:
            conn.close()

    if changed and (state_dir / ".git").exists():
        subprocess.run(["git", "-C", str(state_dir), "add", "backend.sqlite3"], check=True)
        status = subprocess.run(
            ["git", "-C", str(state_dir), "diff", "--cached", "--quiet"],
            check=False,
        )
        if status.returncode != 0:
            subprocess.run(["git", "-C", str(state_dir), "config", "user.name", "github-actions[bot]"], check=True)
            subprocess.run(["git", "-C", str(state_dir), "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], check=True)
            subprocess.run(["git", "-C", str(state_dir), "commit", "-m", "Recover stale backend run"], check=True)
            push = subprocess.run(
                ["git", "-C", str(state_dir), "push", "origin", "HEAD:main"],
                check=False, text=True, capture_output=True,
            )
            if push.returncode != 0:
                detail = (push.stderr or push.stdout or "").strip()
                if not any(token in detail.lower() for token in (
                    "non-fast-forward", "fetch first", "[rejected]", "fetching",
                )):
                    raise RuntimeError(
                        f"Unable to persist scheduler recovery: {detail[-3000:]}"
                    )
                subprocess.run(
                    ["git", "-C", str(state_dir), "fetch", "origin", "main"],
                    check=True,
                )
                remote_db_changed = subprocess.run(
                    [
                        "git", "-C", str(state_dir), "diff", "--quiet",
                        "HEAD^", "origin/main", "--", "backend.sqlite3",
                    ],
                    check=False,
                )
                if remote_db_changed.returncode == 1:
                    raise RuntimeError(
                        "Refusing to overwrite a newer remote SQLite snapshot "
                        "during scheduler recovery; reload the data repository first"
                    )
                if remote_db_changed.returncode != 0:
                    raise RuntimeError(
                        "Unable to determine whether the remote SQLite snapshot changed"
                    )
                subprocess.run(
                    ["git", "-C", str(state_dir), "rebase", "origin/main"],
                    check=True,
                )
                subprocess.run(
                    ["git", "-C", str(state_dir), "push", "origin", "HEAD:main"],
                    check=True,
                )

    print(f"Backend operation due: {due}")
    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"due={'true' if due else 'false'}\n")


if __name__ == "__main__":
    main()
