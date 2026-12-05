import unittest
from unittest.mock import patch

from app.db import Database
from main import format_config_stats


class ConfigStatsTests(unittest.TestCase):
    def test_pending_configs_use_one_global_priority_queue(self):
        database = Database(None)
        message_date = "2026-10-30T00:00:00Z"
        row = (
            "fixture://example",
            "fixture-hash",
            "vless",
            "fixture-source",
            message_date,
            message_date,
            "pass",
            0,
            message_date,
        )

        with patch.object(database, "connect") as connect:
            cursor = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchall.return_value = [row]
            pending = database.fetch_pending_configs(limit=10)

        query = cursor.execute.call_args.args[0]
        self.assertIn("r.is_active = TRUE", query)
        self.assertIn("l.checked_at IS NULL OR l.checked_at <= NOW() - INTERVAL '1 hour'", query)
        self.assertIn("WHEN r.last_status = 'pass' THEN 1", query)
        self.assertIn("COALESCE(r.fail_streak, 0) >= 2", query)
        self.assertIn("LIMIT %s", query)
        self.assertEqual(cursor.execute.call_args.args[1], (10,))
        self.assertEqual(pending[0]["message_date"], message_date)
        self.assertEqual(pending[0]["channel"], "fixture-source")
        self.assertEqual(pending[0]["last_status"], "pass")

    def test_cycle_queue_keeps_one_hour_floor_and_global_priority_order(self):
        database = Database(None)

        with patch.object(database, "connect") as connect:
            cursor = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchall.return_value = []
            database.fetch_pending_configs(limit=10, cycle_started_at="cycle-marker")

        query = cursor.execute.call_args.args[0]
        self.assertIn("l.checked_at IS NULL OR l.checked_at <= NOW() - INTERVAL '1 hour'", query)
        self.assertIn("WHEN r.last_status = 'pass' THEN 1", query)
        self.assertIn("COALESCE(l.checked_at, '-infinity'::timestamptz) ASC", query)
        self.assertEqual(cursor.execute.call_args.args[1], (10,))

    def test_pass_result_is_persisted_and_resets_non_pass_streak(self):
        database = Database(type("Settings", (), {"max_fail_streak": 3})())

        with patch.object(database, "connect") as connect:
            cursor = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            database.mark_config_result("fixture-hash", "pass", latency_ms=12, details="passed")

        calls = cursor.execute.call_args_list
        self.assertEqual(len(calls), 3)
        self.assertIn("INSERT INTO config_checks", calls[0].args[0])
        self.assertEqual(
            calls[0].args[1],
            ("fixture-hash", "pass", 12, None, None, None, "passed"),
        )
        self.assertIn("fail_streak = CASE", calls[1].args[0])
        self.assertEqual(calls[1].args[1][0], "pass")
        self.assertEqual(calls[1].args[1][-2:], ("pass", "fixture-hash"))
        self.assertEqual(calls[2].args[1], ("fixture-hash", 3))

    def test_error_result_is_preserved_and_counts_toward_non_pass_threshold(self):
        database = Database(type("Settings", (), {"max_fail_streak": 3})())

        with patch.object(database, "connect") as connect:
            cursor = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            database.mark_config_result("fixture-hash", "error", details="sing-box missing")

        calls = cursor.execute.call_args_list
        self.assertEqual(len(calls), 3)
        self.assertEqual(
            calls[0].args[1],
            ("fixture-hash", "error", None, None, None, None, "sing-box missing"),
        )
        update_query, update_params = calls[1].args
        self.assertIn("last_status = %s", update_query)
        self.assertIn("ELSE fail_streak + 1", update_query)
        self.assertEqual(update_params[0], "error")
        self.assertEqual(update_params[-2:], ("error", "fixture-hash"))
        self.assertEqual(calls[2].args[1], ("fixture-hash", 3))

    def test_database_returns_totals_and_counts_by_status(self):
        database = Database(None)
        rows = [
            ("pass", True, 3, 2),
            ("fail", True, 1, 0),
            ("unknown", False, 2, 0),
            ("custom", True, 1, 1),
        ]

        with patch.object(database, "connect") as connect:
            cursor = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchall.return_value = rows
            stats = database.get_config_stats()

        self.assertEqual(stats, {
            "total": 7,
            "active": 5,
            "inactive": 2,
            "published": 3,
            "statuses": {
                "pass": 3,
                "fail": 1,
                "unknown": 2,
                "custom": 1,
            },
        })

    def test_stats_output_separates_all_known_and_other_statuses(self):
        output = format_config_stats({
            "total": 16,
            "active": 15,
            "inactive": 1,
            "published": 1,
            "statuses": {
                "pass": 1,
                "fail": 1,
                "error": 2,
                "inconclusive": 3,
                "unknown": 4,
                "custom": 5,
            },
        })

        self.assertEqual(
            output.splitlines(),
            [
                "📊 وضعیت کانفیگ‌ها",
                "سالم: 1",
                "خراب: 1",
                "خطای تست: 2",
                "نامشخص: 3",
                "تست‌نشده: 4",
                "سایر وضعیت‌ها: 5",
                "کل: 16",
            ],
        )

    def test_expired_config_cleanup_logs_initial_count_and_ten_percent_batches(self):
        class FakeCursor:
            def __init__(self):
                self.candidates = []
                self.result = []
                self.rowcount = 0
                self.executions = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                self.executions.append((query, params))
                if "INSERT INTO config_cleanup_candidates" in query:
                    self.candidates = list(range(10))
                elif query.startswith("SELECT COUNT(*)"):
                    self.result = [(len(self.candidates),)]
                elif query.startswith("DELETE FROM config_cleanup_candidates"):
                    batch_size = params[0]
                    self.result = [(value,) for value in self.candidates[:batch_size]]
                    self.candidates = self.candidates[batch_size:]
                elif query.startswith("DELETE FROM raw_configs"):
                    self.rowcount = len(params[0])

            def fetchone(self):
                return self.result[0]

            def fetchall(self):
                return self.result

        class FakeConnection:
            def __init__(self):
                self.fake_cursor = FakeCursor()
                self.commits = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return self.fake_cursor

            def commit(self):
                self.commits += 1

        database = Database(None)
        connection = FakeConnection()
        with patch.object(database, "connect", return_value=connection), patch("builtins.print") as log:
            deleted = database.delete_expired_configs(max_age_hours=24)

        self.assertEqual(deleted, 10)
        self.assertEqual(connection.commits, 11)
        self.assertEqual(log.call_count, 11)
        self.assertIn("10 configs to delete", log.call_args_list[0].args[0])
        self.assertIn("100%", log.call_args_list[-1].args[0])
        candidate_query, candidate_params = next(
            (query, params)
            for query, params in connection.fake_cursor.executions
            if "INSERT INTO config_cleanup_candidates" in query
        )
        self.assertIn("r.last_status = 'unknown'", candidate_query)
        self.assertIn("r.first_seen <", candidate_query)
        self.assertIn("r.last_status = 'fail'", candidate_query)
        self.assertIn("MAX(c.checked_at)", candidate_query)
        self.assertEqual(candidate_params, (24, 24))


if __name__ == "__main__":
    unittest.main()
