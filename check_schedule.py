import os
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def main():
    db_path = Path(os.getenv("SQLITE_PATH", "../state/backend.sqlite3")).resolve()
    state_dir = Path(os.getenv("BACKEND_DATA_DIR", "../state")).resolve()
    force = os.getenv("FORCE_RUN", "").strip().lower() in {"1", "true", "yes"}
    due = force or not db_path.exists()
    changed = False

    if db_path.exists():
        conn = sqlite3.connect(db_path, timeout=60)
        conn.row_factory = sqlite3.Row
        try:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduler_state'"
            ).fetchone()
            row = conn.execute("SELECT * FROM scheduler_state WHERE id=1").fetchone() if table else None
            if row and row["run_status"] == "running":
                conn.execute("""
                    UPDATE scheduler_state
                    SET run_status='failed',
                        last_test_finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                        next_run_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                    WHERE id=1
                """)
                conn.commit()
                print(
                    "Recovered interrupted backend lease; allowing the queued "
                    "invocation to resume immediately",
                    flush=True,
                )
                changed = True
                row = conn.execute("SELECT * FROM scheduler_state WHERE id=1").fetchone()
            if not force:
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
            subprocess.run(["git", "-C", str(state_dir), "commit", "-m", "Recover interrupted backend run"], check=True)
            subprocess.run(["git", "-C", str(state_dir), "push", "origin", "HEAD:main"], check=True)

    print(f"Backend operation due: {due}")
    output = os.getenv("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"due={'true' if due else 'false'}\n")


if __name__ == "__main__":
    main()
