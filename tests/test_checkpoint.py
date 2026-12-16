import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from run_scheduled import checkpoint_database


class CheckpointDatabasePushTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state = Path(self.temp.name)
        (self.state / ".git").mkdir()
        self.database_file = self.state / "backend.sqlite3"
        self.database_file.write_bytes(b"sqlite snapshot")

        class FakeDatabase:
            db_path = str(self.database_file)

            def checkpoint(self):
                pass

        self.database = FakeDatabase()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def result(code=0, stderr="", stdout=""):
        return SimpleNamespace(returncode=code, stderr=stderr, stdout=stdout)

    def test_non_fast_forward_retries_only_when_remote_database_is_unchanged(self):
        results = [
            self.result(),                         # git add
            self.result(1),                        # diff --cached --quiet: staged changes
            self.result(),                         # config user.name
            self.result(),                         # config user.email
            self.result(),                         # commit
            self.result(1, "! [rejected] HEAD -> main (fetch first)"),  # first push
            self.result(),                         # fetch origin main
            self.result(0),                        # remote DB unchanged from HEAD^
            self.result(),                         # rebase origin/main
            self.result(),                         # retry push
        ]
        with patch.dict("os.environ", {"BACKEND_DATA_DIR": str(self.state)}), patch(
            "run_scheduled.subprocess.run", side_effect=results
        ) as run:
            checkpoint_database(self.database)

        pushes = [
            call.args[0] for call in run.call_args_list
            if call.args[0][-3:] == ["push", "origin", "HEAD:main"]
        ]
        self.assertEqual(len(pushes), 2)
        self.assertEqual(run.call_args_list[-2].args[0][-2:], ["rebase", "origin/main"])

    def test_non_fast_forward_refuses_to_overwrite_a_newer_remote_database(self):
        results = [
            self.result(),                         # git add
            self.result(1),                        # diff --cached --quiet
            self.result(),                         # config user.name
            self.result(),                         # config user.email
            self.result(),                         # commit
            self.result(1, "! [rejected] HEAD -> main (fetch first)"),
            self.result(),                         # fetch origin main
            self.result(1),                        # remote DB changed
        ]
        with patch.dict("os.environ", {"BACKEND_DATA_DIR": str(self.state)}), patch(
            "run_scheduled.subprocess.run", side_effect=results
        ) as run:
            with self.assertRaisesRegex(RuntimeError, "Refusing to overwrite"):
                checkpoint_database(self.database)

        self.assertFalse(any(
            call.args[0][-2:] == ["rebase", "origin/main"]
            for call in run.call_args_list
        ))


if __name__ == "__main__":
    unittest.main()
