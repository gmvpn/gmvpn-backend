import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from check_schedule import main


class StaleSchedulerRecoveryTests(unittest.TestCase):
    def test_interrupted_lease_is_recovered_after_hard_timeout_with_short_backoff(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db_path = root / "backend.sqlite3"
            output_path = root / "github-output.txt"
            with sqlite3.connect(db_path) as conn:
                conn.execute(
                    "CREATE TABLE scheduler_state ("
                    "id INTEGER PRIMARY KEY, run_status TEXT, "
                    "last_run_started_at TEXT, last_test_finished_at TEXT, next_run_at TEXT)"
                )
                started_at = (datetime.now(timezone.utc) - timedelta(hours=6, minutes=11)).isoformat().replace("+00:00", "Z")
                conn.execute(
                    "INSERT INTO scheduler_state VALUES (1, 'running', ?, NULL, NULL)",
                    (started_at,),
                )

            with patch.dict(os.environ, {
                "SQLITE_PATH": str(db_path),
                "BACKEND_DATA_DIR": str(root),
                "GITHUB_OUTPUT": str(output_path),
                "FORCE_RUN": "false",
            }):
                stdout = StringIO()
                with redirect_stdout(stdout):
                    main()

            self.assertIn("Recovered stale backend lease", stdout.getvalue())
            self.assertIn("Backend operation due: False", stdout.getvalue())
            self.assertIn("due=false", output_path.read_text(encoding="utf-8"))

            with sqlite3.connect(db_path) as conn:
                status, next_run = conn.execute(
                    "SELECT run_status, next_run_at FROM scheduler_state WHERE id=1"
                ).fetchone()
            self.assertEqual(status, "failed")
            next_run_at = datetime.fromisoformat(next_run.replace("Z", "+00:00"))
            self.assertGreaterEqual(next_run_at, datetime.now(timezone.utc) + timedelta(minutes=14))
            self.assertLessEqual(next_run_at, datetime.now(timezone.utc) + timedelta(minutes=16))


if __name__ == "__main__":
    unittest.main()
