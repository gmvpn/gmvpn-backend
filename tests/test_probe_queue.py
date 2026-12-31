import json
import tempfile
import unittest

import requests
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.db import Database
from app.probe_queue import (
    CLAIMED_LABEL,
    CLAIM_MARKER,
    COMPLETED_LABEL,
    REJECTED_LABEL,
    JOB_LABEL,
    QUEUE_LABEL,
    RESULT_MARKER,
    ProbeGitHubQueue,
)


class ProbeIssuePaginationTests(unittest.TestCase):
    def test_issue_listing_reads_more_than_ten_pages_in_stable_created_order(self):
        calls = []
        queue = ProbeGitHubQueue(
            database=SimpleNamespace(),
            repository="gmvpn/gmvpn-backend",
            token="test-token",
        )

        def fake_request(method, path, **kwargs):
            self.assertEqual((method, path), ("GET", "/issues"))
            params = kwargs["params"]
            calls.append(params.copy())
            page = params["page"]
            if page <= 11:
                return [{"number": (page - 1) * 100 + i} for i in range(100)]
            return []

        with patch.object(queue, "_request", side_effect=fake_request):
            issues = queue._list_issues([JOB_LABEL], state="open")

        self.assertEqual(len(issues), 1100)
        self.assertEqual(len(calls), 12)
        self.assertEqual([item["page"] for item in calls], list(range(1, 13)))
        self.assertTrue(all(item["sort"] == "created" for item in calls))
        self.assertTrue(all(item["direction"] == "asc" for item in calls))


class ProbeQueueDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "probe.sqlite3"),
            max_fail_streak=3,
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp.cleanup()

    def add_pass_config(self, link="vless://fixture@example.com:443?security=tls"):
        link_hash = self.database.insert_or_update_config(
            link, "vless", "fixture", 1, None
        )
        self.database.mark_config_result(
            link_hash, "pass", latency_ms=20,
            details="HEALTH=PASS; SPEED=PASS; fixture download completed",
            test_core="hiddify-core",
        )
        return link_hash

    def add_mobile_result(self, job_id, link_hash, issue_number, health="PASS", speed="PASS", network=None):
        self.database.save_probe_job(job_id, link_hash, issue_number)
        self.database.update_probe_job(job_id, "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": job_id,
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": health,
            "health_status": health,
            "speed_status": speed if health == "PASS" else "SKIPPED",
            "speed_kbps": 250.5 if speed == "PASS" else None,
            "speed_bytes": 524288 if speed == "PASS" else 0,
            "direct_speed_kbps": 1200.0,
            "health_ttfb_ms": 180,
            "speed_ttfb_ms": 210 if health == "PASS" else None,
            "duration_ms": 2500,
            "failure_reason": None,
            "network": network or {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        return self.database.save_probe_result(job_id, link_hash, result)

    def test_speed_only_result_is_accepted_with_health_skipped_and_variable_bytes(self):
        link_hash = self.add_pass_config("vless://speed-only@example.com:443")
        self.database.save_probe_job("job-speed-only", link_hash, 301)
        self.database.update_probe_job("job-speed-only", "claimed", "phone-1")
        result = {
            "schema_version": 1, "job_id": "job-speed-only", "link_hash": link_hash,
            "probe_id": "phone-1", "status": "PASS", "health_status": "SKIPPED",
            "speed_status": "PASS", "speed_kbps": 250.5, "speed_bytes": 524289,
            "direct_speed_kbps": 900.0, "speed_ttfb_ms": 180, "duration_ms": 2400,
            "network": {"transport": "WIFI", "process_bound": True,
                        "vpn_bypassed": True, "internet_validated": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        self.assertTrue(self.database.save_probe_result("job-speed-only", link_hash, result))
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT overall_status,health_status,speed_status,speed_bytes FROM probe_results WHERE job_id=?",
                ("job-speed-only",),
            ).fetchone()
        self.assertEqual(tuple(row), ("PASS", "SKIPPED", "PASS", 524289))

    def test_hiddify_core_only_pass_is_eligible_for_probe_queue(self):
        link_hash = self.database.insert_or_update_config(
            "vless://hiddify-core-only@example.com:443", "vless", "fixture", 9, None
        )
        self.database.mark_config_result(
            link_hash, "pass", latency_ms=18, details="Xray native runtime PASS",
            test_core="hiddify-core",
        )
        candidates = self.database.get_probe_candidates(limit=10)
        self.assertEqual([item["link_hash"] for item in candidates], [link_hash])
        self.assertEqual(candidates[0]["backend_test_core"], "hiddify-core")

    def test_hiddify_core_pass_configs_are_selected_for_probe_queue(self):
        link_hash = self.database.insert_or_update_config(
            "vless://hiddify-core@example.com:443", "vless", "fixture", 10, None
        )
        self.database.mark_config_result(
            link_hash, "pass", latency_ms=18, details="Hiddify Core runtime PASS",
            test_core="hiddify-core",
        )
        candidates = self.database.get_probe_candidates(limit=10)
        self.assertEqual([item["link_hash"] for item in candidates], [link_hash])
        self.assertEqual(candidates[0]["backend_test_core"], "hiddify-core")

    def test_only_hiddify_core_pass_configs_without_active_or_completed_probe_jobs_are_selected(self):
        first = self.add_pass_config()
        second = self.add_pass_config("vmess://fixture-two")
        self.database.save_probe_job("job-1", first, 101)
        self.database.update_probe_job("job-1", "claimed", "phone-1")
        candidates = self.database.get_probe_candidates(limit=10)
        self.assertEqual([item["link_hash"] for item in candidates], [second])

    def test_reconciling_queue_state_clears_stale_claim_owner(self):
        link_hash = self.add_pass_config("vless://requeued@example.com:443")
        self.database.save_probe_job("requeued-job", link_hash, 301)
        self.database.update_probe_job("requeued-job", "claimed", "old-phone")

        self.assertTrue(
            self.database.reconcile_probe_job_state("requeued-job", "queued", None)
        )
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT status,probe_id FROM probe_jobs WHERE job_id='requeued-job'"
            ).fetchone()
        self.assertEqual((row["status"], row["probe_id"]), ("queued", None))

    def test_queue_reconciliation_does_not_downgrade_completed_job(self):
        link_hash = self.add_pass_config("vless://completed@example.com:443")
        self.database.save_probe_job("completed-job", link_hash, 302)
        self.database.update_probe_job("completed-job", "completed", "phone-1")
        self.assertFalse(
            self.database.reconcile_probe_job_state("completed-job", "queued", None)
        )
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT status,probe_id FROM probe_jobs WHERE job_id='completed-job'"
            ).fetchone()
        self.assertEqual((row["status"], row["probe_id"]), ("completed", "phone-1"))

    def test_orphaned_pre_publish_jobs_expire_and_release_candidate(self):
        link_hash = self.add_pass_config("vless://orphan@example.com:443")
        created = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
        self.database.save_probe_job(
            "orphan-job", link_hash, None, created, "pending_publish"
        )
        self.assertEqual(self.database.get_probe_candidates(), [])
        self.assertEqual(self.database.expire_unpublished_probe_jobs(15), 1)
        with self.database.connect() as conn:
            status = conn.execute(
                "SELECT status FROM probe_jobs WHERE job_id='orphan-job'"
            ).fetchone()["status"]
        self.assertEqual(status, "error")
        self.assertEqual(
            [item["link_hash"] for item in self.database.get_probe_candidates()],
            [link_hash],
        )

    def test_inconclusive_results_do_not_advance_fail_streak(self):
        link_hash = self.add_pass_config()
        self.database.mark_config_result(link_hash, "fail", details="proxy failed")
        with self.database.connect() as conn:
            before = conn.execute(
                "SELECT fail_streak FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()["fail_streak"]
        self.database.mark_config_result(link_hash, "inconclusive", details="network changed")
        with self.database.connect() as conn:
            after = conn.execute(
                "SELECT fail_streak,last_status FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertEqual(before, 1)
        self.assertEqual(after["fail_streak"], 1)
        # Inconclusive is kept in config_checks but does not erase the last
        # definitive PASS/FAIL state used by candidate selection.
        self.assertEqual(after["last_status"], "fail")
        stats = self.database.get_config_stats()
        self.assertEqual(stats["statuses"]["inconclusive"], 1)
        self.assertEqual(stats["definitive_statuses"]["fail"], 1)

    def test_inconclusive_backend_check_does_not_remove_probe_candidate(self):
        link_hash = self.add_pass_config("vless://inconclusive@example.com:443")
        self.database.mark_config_result(
            link_hash, "inconclusive", details="temporary resolver timeout"
        )
        self.assertEqual(
            [item["link_hash"] for item in self.database.get_probe_candidates()],
            [link_hash],
        )

    def test_github_results_do_not_delete_config_without_probe_download_history(self):
        link_hash = self.add_pass_config()
        self.database.mark_config_result(link_hash, "fail", details="first failure")
        self.database.mark_config_result(link_hash, "inconclusive", details="network interruption")
        self.database.mark_config_result(link_hash, "fail", details="second failure")
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        # Config removal is driven exclusively by the latest three Probe
        # download results, never by GitHub-side health/test verdicts.
        self.assertIsNotNone(row)

    def test_verified_wifi_probe_result_is_accepted_without_carrier_identity(self):
        link_hash = self.add_pass_config("vless://wifi-probe@example.com:443")
        accepted = self.add_mobile_result(
            "wifi-job", link_hash, 103,
            network={
                "transport": "WIFI",
                "process_bound": True,
                "vpn_bypassed": True,
                "internet_validated": True,
                "interface_name": "wlan0",
            },
        )
        self.assertTrue(accepted)

    def test_wifi_probe_result_without_full_network_attestation_is_rejected(self):
        link_hash = self.add_pass_config("vless://wifi-unverified@example.com:443")
        self.database.save_probe_job("wifi-unverified-job", link_hash, 104)
        self.database.update_probe_job("wifi-unverified-job", "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": "wifi-unverified-job",
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "PASS",
            "speed_kbps": 250.5,
            "speed_bytes": 524288,
            "network": {
                "transport": "WIFI",
                "process_bound": True,
                "vpn_bypassed": True,
                "internet_validated": False,
            },
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        with self.assertRaisesRegex(ValueError, "verified process-bound direct Wi-Fi/cellular"):
            self.database.save_probe_result("wifi-unverified-job", link_hash, result)

    def test_health_pass_is_overall_pass_even_when_speed_fails(self):
        link_hash = self.add_pass_config()
        self.database.save_probe_job("job-health-pass", link_hash, 102)
        self.database.update_probe_job("job-health-pass", "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": "job-health-pass",
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "FAIL",
            "speed_kbps": 12.5,
            "direct_speed_kbps": 900.0,
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        self.assertTrue(self.database.save_probe_result("job-health-pass", link_hash, result))
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT overall_status,health_status,speed_status FROM probe_results WHERE job_id=?",
                ("job-health-pass",),
            ).fetchone()
        self.assertEqual(tuple(row), ("PASS", "PASS", "FAIL"))

    def test_legacy_256k_speed_pass_is_accepted_but_not_publishable(self):
        link_hash = self.add_pass_config("vless://legacy-256k@example.com:443")
        self.database.save_probe_job("job-legacy-256k", link_hash, 106)
        self.database.update_probe_job("job-legacy-256k", "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": "job-legacy-256k",
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "PASS",
            "speed_kbps": 80.0,
            "speed_bytes": 262144,
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        # Older installed Probe builds remain able to complete queue jobs, but
        # their 256 KiB result cannot satisfy the new 512 KiB publication gate.
        self.assertTrue(self.database.save_probe_result("job-legacy-256k", link_hash, result))
        self.assertEqual(self.database.get_ranked_subscription_configs(), [])

    def test_health_failure_does_not_reject_independent_speed_pass(self):
        link_hash = self.add_pass_config("vless://health-fail-speed-pass@example.com:443")
        self.database.save_probe_job("job-health-fail-speed-pass", link_hash, 105)
        self.database.update_probe_job("job-health-fail-speed-pass", "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": "job-health-fail-speed-pass",
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "FAIL",
            "health_status": "FAIL",
            "speed_status": "PASS",
            "speed_kbps": 80.0,
            "speed_bytes": 524288,
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        self.assertTrue(self.database.save_probe_result("job-health-fail-speed-pass", link_hash, result))
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT overall_status,health_status,speed_status,speed_bytes FROM probe_results WHERE job_id=?",
                ("job-health-fail-speed-pass",),
            ).fetchone()
        self.assertEqual(tuple(row), ("FAIL", "FAIL", "PASS", 524288))

    def test_inconsistent_speed_only_overall_verdict_is_rejected(self):
        link_hash = self.add_pass_config()
        self.database.save_probe_job("job-invalid", link_hash, 103)
        self.database.update_probe_job("job-invalid", "claimed", "phone-1")
        result = {
            "schema_version": 1, "job_id": "job-invalid", "link_hash": link_hash,
            "probe_id": "phone-1", "status": "PASS", "health_status": "SKIPPED",
            "speed_status": "FAIL",
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        with self.assertRaisesRegex(ValueError, "match the Speed verdict"):
            self.database.save_probe_result("job-invalid", link_hash, result)

    def test_subscription_requires_speed_pass_in_one_of_two_latest_results_not_minimum_speed(self):
        link_hash = self.add_pass_config()
        self.add_mobile_result("job-speed-fail-positive", link_hash, 201, speed="FAIL")
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE probe_results SET speed_kbps=39.9 WHERE job_id='job-speed-fail-positive'"
            )
        # A Speed FAIL is not publishable even when it has a positive partial throughput.
        self.assertEqual(self.database.get_ranked_subscription_configs(), [])
        older = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
        with self.database.connect() as conn:
            conn.execute(
                """INSERT INTO probe_results(
                    job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                    speed_kbps,speed_bytes,submitted_at
                ) VALUES('job-speed-qualifies',?,'phone-1','PASS','PASS','PASS',55,524288,?)""",
                (link_hash, older),
            )
        # An older PASS cannot combine with the latest failed Speed result.
        self.assertEqual(self.database.get_ranked_subscription_configs(), [])
        with self.database.connect() as conn:
            conn.execute(
                """UPDATE probe_results SET speed_status='PASS',speed_kbps=50,
                   speed_bytes=524288 WHERE job_id='job-speed-fail-positive'"""
            )
        # Publication succeeds only after the latest single result itself meets every gate.
        self.assertEqual(self.database.get_ranked_subscription_configs(), [
            "vless://fixture@example.com:443?security=tls"
        ])

    def test_subscription_is_sorted_by_probe_speed_descending(self):
        slower_hash = self.add_pass_config("vless://slower@example.com:443")
        faster_hash = self.add_pass_config("vless://faster@example.com:443")
        self.add_mobile_result("job-slower", slower_hash, 211, speed="PASS")
        self.add_mobile_result("job-faster", faster_hash, 212, speed="PASS")
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE probe_results SET speed_kbps=75 WHERE job_id='job-slower'"
            )
            conn.execute(
                "UPDATE probe_results SET speed_kbps=450 WHERE job_id='job-faster'"
            )
        self.assertEqual(self.database.get_ranked_subscription_configs(), [
            "vless://faster@example.com:443",
            "vless://slower@example.com:443",
        ])

    def test_probe_pass_older_than_24_hours_cannot_be_published(self):
        link_hash = self.add_pass_config()
        self.add_mobile_result("job-stale-probe", link_hash, 204)
        stale = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat().replace("+00:00", "Z")
        with self.database.connect() as conn:
            conn.execute(
                "UPDATE probe_results SET submitted_at=? WHERE job_id=?",
                (stale, "job-stale-probe"),
            )
        self.assertEqual(self.database.get_ranked_subscription_configs(), [])

    def test_new_backend_pass_allows_reprobe_after_old_probe_result(self):
        link_hash = self.add_pass_config()
        self.add_mobile_result("job-old", link_hash, 202)
        self.assertEqual(self.database.get_probe_candidates(), [])
        self.database.mark_config_result(
            link_hash, "pass", details="new backend pass", test_core="hiddify-core"
        )
        self.assertEqual([x["link_hash"] for x in self.database.get_probe_candidates()], [link_hash])

    def test_probe_accepts_wifi_and_multiple_cellular_carriers(self):
        link_hash = self.add_pass_config()
        for index, transport in enumerate(("WIFI", "CELLULAR", "CELLULAR"), start=1):
            job_id = f"job-direct-network-{index}"
            self.database.save_probe_job(job_id, link_hash, 220 + index)
            self.database.update_probe_job(job_id, "claimed", "phone-1")
            result = {
                "schema_version": 1,
                "job_id": job_id,
                "link_hash": link_hash,
                "probe_id": "phone-1",
                "status": "PASS",
                "health_status": "PASS",
                "speed_status": "PASS",
                "speed_bytes": 524288,
                "network": {
                    "transport": transport,
                    "process_bound": True,
                    "vpn_bypassed": True,
                    "internet_validated": True,
                },
                "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            self.assertTrue(self.database.save_probe_result(job_id, link_hash, result))

    def test_probe_rejects_vpn_or_unbound_network_evidence(self):
        link_hash = self.add_pass_config()
        self.database.save_probe_job("job-unverified", link_hash, 203)
        self.database.update_probe_job("job-unverified", "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": "job-unverified",
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "PASS",
            "speed_bytes": 524288,
            "network": {
                "transport": "WIFI",
                "process_bound": True,
                "vpn_bypassed": False,
                "internet_validated": True,
            },
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        with self.assertRaisesRegex(ValueError, "direct Wi-Fi/cellular"):
            self.database.save_probe_result("job-unverified", link_hash, result)

    def test_probe_result_is_persisted_separately_and_is_idempotent(self):
        link_hash = self.add_pass_config()
        self.database.save_probe_job("job-1", link_hash, 101)
        self.database.update_probe_job("job-1", "claimed", "phone-1")
        result = {
            "schema_version": 1,
            "job_id": "job-1",
            "link_hash": link_hash,
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "PASS",
            "speed_kbps": 250.5,
            "speed_bytes": 524288,
            "direct_speed_kbps": 1200.0,
            "health_ttfb_ms": 180,
            "speed_ttfb_ms": 210,
            "duration_ms": 2500,
            "failure_reason": None,
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        self.assertTrue(self.database.save_probe_result("job-1", link_hash, result))
        self.assertFalse(self.database.save_probe_result("job-1", link_hash, result))
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT overall_status,health_status,speed_status,speed_kbps,network_json "
                "FROM probe_results WHERE job_id='job-1'"
            ).fetchone()
            job = conn.execute(
                "SELECT status,probe_id FROM probe_jobs WHERE job_id='job-1'"
            ).fetchone()
        self.assertEqual(row["overall_status"], "PASS")
        self.assertEqual(row["health_status"], "PASS")
        self.assertEqual(row["speed_status"], "PASS")
        self.assertEqual(row["speed_kbps"], 250.5)
        self.assertEqual(json.loads(row["network_json"])["plmn"], "43235")
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["probe_id"], "phone-1")


class ProbeGitHubQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(SimpleNamespace(
            sqlite_path=str(Path(self.temp.name) / "queue.sqlite3"),
            max_fail_streak=3,
        ))
        self.database.init_schema()

    def tearDown(self):
        self.temp.cleanup()

    def add_pass_config(self, link):
        link_hash = self.database.insert_or_update_config(
            link, "vless", "fixture", 1, None
        )
        self.database.mark_config_result(
            link_hash, "pass", latency_ms=20, test_core="hiddify-core"
        )
        return link_hash

    def test_github_http_error_includes_status_request_id_and_response_body(self):
        class FakeResponse:
            status_code = 403
            url = "https://api.github.com/repos/gmvpn/gmvpn-backend/issues"
            headers = {"X-GitHub-Request-Id": "REQ123"}
            text = '{"message":"Resource not accessible by integration"}'
            content = text.encode()

            def raise_for_status(self):
                raise requests.HTTPError("403 Client Error", response=self)

        class FakeSession:
            def request(self, *args, **kwargs):
                return FakeResponse()

        import requests
        queue = ProbeGitHubQueue(
            database=object(), repository="gmvpn/gmvpn-backend",
            token="test-token", session=FakeSession(),
        )
        with self.assertLogs("app.probe_queue", level="ERROR") as captured:
            with self.assertRaises(requests.HTTPError) as raised:
                queue._request("POST", "/issues", json={"title": "test"})
        message = str(raised.exception)
        self.assertIn("HTTP 403", message)
        self.assertIn("REQ123", message)
        self.assertIn("Resource not accessible by integration", message)
        self.assertIn("Resource not accessible by integration", captured.output[0])

    def test_get_retries_transient_503_then_succeeds(self):
        class FakeResponse:
            url = "https://api.github.com/repos/gmvpn/gmvpn-backend/issues"
            headers = {}
            content = b"[]"
            text = "[]"
            def __init__(self, status):
                self.status_code = status
            def raise_for_status(self):
                if self.status_code >= 400:
                    raise requests.HTTPError(f"HTTP {self.status_code}", response=self)
            def json(self):
                return []

        class FakeSession:
            def __init__(self):
                self.calls = 0
            def request(self, *args, **kwargs):
                self.calls += 1
                return FakeResponse(503 if self.calls == 1 else 200)

        session = FakeSession()
        queue = ProbeGitHubQueue(
            database=object(), repository="gmvpn/gmvpn-backend",
            token="test-token", session=session,
        )
        with patch("app.probe_queue.time.sleep"):
            self.assertEqual(queue._request("GET", "/issues"), [])
        self.assertEqual(session.calls, 2)

    def test_post_is_not_replayed_after_transient_server_error(self):
        class FakeResponse:
            status_code = 503
            url = "https://api.github.com/repos/gmvpn/gmvpn-backend/issues"
            headers = {}
            content = b'{"message":"service unavailable"}'
            text = content.decode()
            def raise_for_status(self):
                raise requests.HTTPError("HTTP 503", response=self)

        class FakeSession:
            calls = 0
            def request(self, *args, **kwargs):
                self.calls += 1
                return FakeResponse()

        session = FakeSession()
        queue = ProbeGitHubQueue(
            database=object(), repository="gmvpn/gmvpn-backend",
            token="test-token", session=session,
        )
        with self.assertRaises(requests.HTTPError):
            queue._request("POST", "/issues", json={"title": "batch"})
        self.assertEqual(session.calls, 1)

    def test_only_earliest_live_claim_can_submit_a_result(self):
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        iso = lambda value: value.isoformat().replace("+00:00", "Z")
        first = {
            "probe_id": "phone-first",
            "claimed_at": iso(now - timedelta(minutes=2)),
            "lease_until": iso(now + timedelta(minutes=13)),
        }
        second = {
            "probe_id": "phone-second",
            "claimed_at": iso(now - timedelta(minutes=1)),
            "lease_until": iso(now + timedelta(minutes=14)),
        }
        comments = [
            {"body": CLAIM_MARKER + json.dumps(first), "created_at": iso(now - timedelta(minutes=2))},
            {"body": CLAIM_MARKER + json.dumps(second), "created_at": iso(now - timedelta(minutes=1))},
        ]
        queue = ProbeGitHubQueue(
            database=object(), repository="gmvpn/gmvpn-backend", token="test"
        )
        self.assertIsNone(queue._claim_for_result(
            comments, {"probe_id": "phone-second", "submitted_at": iso(now)}
        ))
        self.assertEqual(
            queue._claim_for_result(
                comments, {"probe_id": "phone-first", "submitted_at": iso(now)}
            )["probe_id"],
            "phone-first",
        )

    def test_renewed_claim_remains_valid_after_original_lease_expires(self):
        now = datetime.now(timezone.utc)
        iso = lambda value: value.isoformat().replace("+00:00", "Z")
        original = {
            "probe_id": "phone-1",
            "claimed_at": iso(now - timedelta(hours=2)),
            "lease_until": iso(now - timedelta(minutes=5)),
        }
        renewal = {
            "probe_id": "phone-1",
            "claimed_at": iso(now - timedelta(minutes=4)),
            "lease_until": iso(now + timedelta(minutes=56)),
        }
        comments = [
            {"body": CLAIM_MARKER + json.dumps(original), "created_at": iso(now - timedelta(hours=2))},
            {"body": CLAIM_MARKER + json.dumps(renewal), "created_at": iso(now - timedelta(minutes=4))},
        ]
        queue = ProbeGitHubQueue(
            database=object(), repository="gmvpn/gmvpn-backend", token="test"
        )
        winner = queue._claim_for_result(
            comments, {"probe_id": "phone-1", "submitted_at": iso(now)}
        )
        self.assertIsNotNone(winner)
        self.assertEqual(winner["claimed_at"], renewal["claimed_at"])

    def test_issue_payload_parser_rejects_malformed_comments(self):
        queue = ProbeGitHubQueue(database=object(), repository="gmvpn/gmvpn-backend", token="test")
        self.assertIsNone(queue._issue_payload("no marker"))
        self.assertIsNone(queue._issue_payload("<!-- GMVPN_PROBE_JOB {bad} -->"))
        payload = {"job_id": "job-1", "link_hash": "hash-1"}
        body = "<!-- GMVPN_PROBE_JOB " + json.dumps(payload) + " -->"
        self.assertEqual(queue._issue_payload(body), payload)

    def test_enqueue_creates_labeled_issue_and_persists_issue_number(self):
        database = SimpleNamespace(
            get_probe_candidates=lambda limit: [{
                "link": "vless://fixture@example.com:443",
                "link_hash": "abc123",
                "protocol": "vless",
            }],
            save_probe_job=lambda *args: saved.append(args),
        )
        saved = []
        queue = ProbeGitHubQueue(
            database=database,
            repository="gmvpn/gmvpn-backend",
            token="test-token",
        )
        calls = []

        def fake_request(method, path, **kwargs):
            calls.append((method, path, kwargs))
            if method == "GET" and path == "/labels":
                return []
            if method == "POST" and path == "/issues":
                return {"number": 55}
            if method == "GET" and path == "/issues":
                return []
            return None

        with patch.object(queue, "_request", side_effect=fake_request):
            self.assertEqual(queue.enqueue(limit=1), 1)

        # The first persistence happens before GitHub makes the Issue visible;
        # the second attaches the returned Issue number.
        self.assertEqual(len(saved), 2)
        self.assertEqual(saved[0][1:3], ("abc123", None))
        self.assertEqual(saved[1][1:3], ("abc123", 55))
        issue_call = next(call for call in calls if call[0:2] == ("POST", "/issues"))
        issue = issue_call[2]["json"]
        self.assertIn(QUEUE_LABEL, issue["labels"])
        self.assertIn(JOB_LABEL, issue["labels"])
        payload = queue._issue_payload(issue["body"])
        self.assertEqual(payload["schema_version"], 3)
        self.assertEqual(len(payload["items"]), 1)
        self.assertEqual(payload["items"][0]["link_hash"], "abc123")
        self.assertEqual(
            payload["items"][0]["config_sha256"],
            __import__("hashlib").sha256("vless://fixture@example.com:443".encode()).hexdigest(),
        )
        self.assertEqual(payload["items"][0]["required_tests"], ["SPEED"])
        self.assertEqual(payload["execution_order"], "sequential")

    def test_rejected_issue_uses_exclusive_label_and_is_not_marked_completed(self):
        calls = []
        database = SimpleNamespace(update_probe_job=lambda *args: None)
        queue = ProbeGitHubQueue(database, repository="gmvpn/gmvpn-backend", token="test")
        issue = {"number": 123}
        payload = {"job_id": "job-stale", "items": [{"job_id": "job-stale"}]}
        with patch.object(queue, "_request", side_effect=lambda *args, **kwargs: calls.append((args, kwargs))):
            queue._close_rejected_issue(issue, payload, "config no longer exists")
        patch_call = next(item for item in calls if item[0][0] == "PATCH")
        labels = patch_call[1]["json"]["labels"]
        self.assertIn(REJECTED_LABEL, labels)
        self.assertNotIn(COMPLETED_LABEL, labels)
        self.assertEqual(patch_call[1]["json"]["state"], "closed")

    def test_completed_issue_comment_is_saved_only_for_matching_claim_and_closed(self):
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        iso = lambda value: value.isoformat().replace("+00:00", "Z")
        payload = {
            "schema_version": 1,
            "job_id": "job-1",
            "link_hash": "hash-1",
            "config_link": "vless://fixture@example.com:443",
            "protocol": "vless",
            "required_tests": ["HEALTH", "SPEED"],
        }
        issue_body = "<!-- GMVPN_PROBE_JOB " + json.dumps(payload) + " -->"
        result = {
            "schema_version": 1,
            "job_id": "job-1",
            "link_hash": "hash-1",
            "probe_id": "phone-1",
            "status": "PASS",
            "health_status": "PASS",
            "speed_status": "FAIL",
            "network": {"transport": "CELLULAR", "plmn": "43235", "process_bound": True},
            "submitted_at": iso(now),
        }
        claim = {
            "probe_id": "phone-1",
            "claimed_at": iso(now - timedelta(minutes=1)),
            "lease_until": iso(now + timedelta(minutes=14)),
        }
        calls = []
        database = SimpleNamespace(
            hash_link=lambda value: "hash-1",
            save_probe_job=lambda *args: None,
            save_probe_result=lambda *args: True,
            update_probe_job=lambda *args: None,
        )
        queue = ProbeGitHubQueue(
            database=database,
            repository="gmvpn/gmvpn-backend",
            token="test-token",
        )

        def fake_request(method, path, **kwargs):
            calls.append((method, path, kwargs))
            if method == "GET" and path == "/labels":
                return [
                    {"name": QUEUE_LABEL}, {"name": CLAIMED_LABEL},
                    {"name": COMPLETED_LABEL}, {"name": JOB_LABEL},
                ]
            if method == "GET" and path == "/issues":
                if kwargs.get("params", {}).get("labels") == CLAIMED_LABEL:
                    return [{"number": 55, "body": issue_body, "updated_at": iso(now)}]
                return []
            if method == "GET" and path == "/issues/55/comments":
                return [
                    {"body": CLAIM_MARKER + json.dumps(claim), "created_at": iso(now - timedelta(minutes=1))},
                    {"body": RESULT_MARKER + json.dumps(result)},
                ]
            return None

        with patch.object(queue, "_request", side_effect=fake_request):
            self.assertEqual(queue.sync_claims_and_results(), 1)

        self.assertTrue(any(
            method == "PATCH" and path == "/issues/55" and
            kwargs["json"]["state"] == "closed"
            for method, path, kwargs in calls
        ))
        completed_scan = next(
            kwargs["params"] for method, path, kwargs in calls
            if method == "GET" and path == "/issues"
            and kwargs["params"].get("labels") == COMPLETED_LABEL
        )
        self.assertEqual(completed_scan["state"], "open")


    def test_enqueue_groups_21_configs_into_two_issues_and_only_one_issue_number_is_persisted_per_batch(self):
        candidates = [
            {"link": f"vless://fixture{i}@example.com:443", "link_hash": f"hash-{i}", "protocol": "vless"}
            for i in range(21)
        ]
        saved = []
        database = SimpleNamespace(
            get_probe_candidates=lambda limit: candidates[:limit],
            save_probe_job=lambda *args: saved.append(args),
        )
        queue = ProbeGitHubQueue(database, repository="gmvpn/gmvpn-backend", token="test")
        created = []
        def fake_request(method, path, **kwargs):
            if method == "GET" and path == "/labels":
                return [{"name": QUEUE_LABEL}, {"name": CLAIMED_LABEL},
                        {"name": COMPLETED_LABEL}, {"name": JOB_LABEL}]
            if method == "GET" and path == "/issues":
                return []
            if method == "POST" and path == "/issues":
                number = 500 + len(created)
                created.append(kwargs["json"])
                return {"number": number}
            return None
        with patch.object(queue, "_request", side_effect=fake_request):
            self.assertEqual(queue.enqueue(limit=50), 2)
        self.assertEqual(len(created), 2)
        self.assertEqual(len(queue._issue_payload(created[0]["body"])["items"]), 20)
        self.assertEqual(len(queue._issue_payload(created[1]["body"])["items"]), 1)
        # Every job is persisted before its Issue is posted, then updated
        # once with the Issue number (only the first job owns it).
        self.assertEqual(len(saved), 42)
        self.assertEqual([x[2] for x in saved].count(500), 1)
        self.assertEqual([x[2] for x in saved].count(501), 1)
        self.assertEqual(sum(x[2] is None for x in saved), 40)

    def test_batch_payload_validation_persists_each_config_without_repeating_issue_number(self):
        hashes = {"vless://one": "hash-one", "vless://two": "hash-two"}
        saved = []
        database = SimpleNamespace(
            hash_link=lambda link: hashes[link],
            save_probe_job=lambda *args: saved.append(args),
        )
        queue = ProbeGitHubQueue(database, repository="gmvpn/gmvpn-backend", token="test")
        payload = {
            "schema_version": 2, "batch_id": "batch-1", "execution_order": "sequential",
            "items": [
                {"job_id": "job-one", "link_hash": "hash-one", "config_link": "vless://one",
                 "protocol": "vless", "required_tests": ["HEALTH", "SPEED"]},
                {"job_id": "job-two", "link_hash": "hash-two", "config_link": "vless://two",
                 "protocol": "vless", "required_tests": ["HEALTH", "SPEED"]},
            ],
        }
        issue = {
            "number": 88,
            "created_at": "2026-12-06T08:00:00Z",
            "body": "<!-- GMVPN_PROBE_JOB " + json.dumps(payload) + " -->",
        }
        self.assertEqual(queue._validated_issue_payload(issue), payload)
        self.assertEqual(saved, [
            ("job-one", "hash-one", 88, queue._parse_iso(issue["created_at"])),
            ("job-two", "hash-two", None, queue._parse_iso(issue["created_at"])),
        ])


    def test_partial_batch_is_closed_rejected_and_only_missing_jobs_are_released(self):
        now = datetime.now(timezone.utc)
        iso = lambda value: value.isoformat().replace("+00:00", "Z")
        items = [
            {"job_id": "job-a", "link_hash": "hash-a"},
            {"job_id": "job-b", "link_hash": "hash-b"},
        ]
        payload = {"schema_version": 2, "batch_id": "batch-partial", "items": items}
        claim = {"probe_id": "phone-1", "claimed_at": iso(now - timedelta(minutes=2)),
                 "lease_until": iso(now + timedelta(minutes=50))}
        results = [
            {"job_id": "job-a", "link_hash": "hash-a", "probe_id": "phone-1",
             "status": "PASS", "submitted_at": iso(now)},
            {"job_id": "job-b", "link_hash": "hash-b", "probe_id": "phone-1",
             "status": "PASS", "submitted_at": iso(now)},
        ]
        comments = [
            {"body": CLAIM_MARKER + json.dumps(claim), "created_at": iso(now - timedelta(minutes=2))},
            {"body": "GMVPN_PROBE_BATCH_RESULT " + json.dumps(
                {"batch_id": "batch-partial", "results": results}
            )},
        ]
        updates = []
        calls = []
        database = SimpleNamespace(
            update_probe_job=lambda *args: updates.append(args),
            save_probe_result=lambda job_id, *_: job_id == "job-a",
            has_probe_result=lambda *_: False,
        )
        queue = ProbeGitHubQueue(database, repository="gmvpn/gmvpn-backend", token="test")
        with patch.object(queue, "_request", side_effect=lambda *args, **kwargs: calls.append((args, kwargs))):
            self.assertTrue(queue._sync_issue_result({"number": 78}, payload, comments))

        # The accepted result is retained; only the missing result is released.
        self.assertIn(("job-b", "error"), updates)
        self.assertNotIn(("job-a", "error"), updates)
        patch_call = next(item for item in calls if item[0][0] == "PATCH")
        self.assertEqual(patch_call[1]["json"]["state"], "closed")
        self.assertIn(REJECTED_LABEL, patch_call[1]["json"]["labels"])
        self.assertNotIn(COMPLETED_LABEL, patch_call[1]["json"]["labels"])

    def test_existing_identical_probe_result_is_idempotently_accepted(self):
        now = datetime.now(timezone.utc)
        iso = lambda value: value.isoformat().replace("+00:00", "Z")
        items = [{"job_id": "job-a", "link_hash": "hash-a"}]
        payload = {"schema_version": 2, "batch_id": "batch-retry", "items": items}
        claim = {"probe_id": "phone-1", "claimed_at": iso(now - timedelta(minutes=2)),
                 "lease_until": iso(now + timedelta(minutes=50))}
        result = {"job_id": "job-a", "link_hash": "hash-a", "probe_id": "phone-1",
                  "status": "PASS", "submitted_at": iso(now)}
        comments = [
            {"body": CLAIM_MARKER + json.dumps(claim), "created_at": iso(now - timedelta(minutes=2))},
            {"body": "GMVPN_PROBE_BATCH_RESULT " + json.dumps(
                {"batch_id": "batch-retry", "results": [result]}
            )},
        ]
        database = SimpleNamespace(
            update_probe_job=lambda *args: None,
            save_probe_result=lambda *args: False,
            has_probe_result=lambda *args: True,
        )
        queue = ProbeGitHubQueue(database, repository="gmvpn/gmvpn-backend", token="test")
        calls = []
        with patch.object(queue, "_request", side_effect=lambda *args, **kwargs: calls.append((args, kwargs))):
            self.assertTrue(queue._sync_issue_result({"number": 79}, payload, comments))
        patch_call = next(item for item in calls if item[0][0] == "PATCH")
        self.assertIn(COMPLETED_LABEL, patch_call[1]["json"]["labels"])

    def test_batch_result_comment_syncs_each_config_and_closes_issue_once_complete(self):
        now = datetime.now(timezone.utc)
        iso = lambda value: value.isoformat().replace("+00:00", "Z")
        items = [
            {"job_id": "job-a", "link_hash": "hash-a", "config_link": "vless://a"},
            {"job_id": "job-b", "link_hash": "hash-b", "config_link": "vless://b"},
        ]
        payload = {"schema_version": 2, "batch_id": "batch-1", "items": items}
        claim = {"probe_id": "phone-1", "claimed_at": iso(now - timedelta(minutes=2)),
                 "lease_until": iso(now + timedelta(minutes=50))}
        results = []
        for item in items:
            results.append({
                "schema_version": 1, "job_id": item["job_id"], "link_hash": item["link_hash"],
                "probe_id": "phone-1", "status": "PASS", "health_status": "PASS",
                "speed_status": "PASS", "submitted_at": iso(now),
            })
        comments = [
            {"body": CLAIM_MARKER + json.dumps(claim), "created_at": iso(now - timedelta(minutes=2))},
            {"body": "GMVPN_PROBE_BATCH_RESULT " + json.dumps({"batch_id": "batch-1", "results": results})},
        ]
        saved = []
        updated = []
        database = SimpleNamespace(
            update_probe_job=lambda *args: updated.append(args),
            save_probe_result=lambda *args: saved.append(args) or True,
        )
        queue = ProbeGitHubQueue(database, repository="gmvpn/gmvpn-backend", token="test")
        calls = []
        with patch.object(queue, "_request", side_effect=lambda *args, **kwargs: calls.append((args, kwargs))):
            self.assertTrue(queue._sync_issue_result({"number": 77}, payload, comments))
        self.assertEqual([x[0] for x in saved], ["job-a", "job-b"])
        self.assertEqual([x[0] for x in updated], ["job-a", "job-b"])
        self.assertTrue(any(args[0][0] == "PATCH" and args[0][1] == "/issues/77" for args in calls))

    def test_legacy_issue_created_at_is_used_to_repair_late_persisted_job_timestamp(self):
        link_hash = self.add_pass_config("vless://legacy@example.com:443")
        original = datetime.now(timezone.utc)
        late = (original + timedelta(minutes=3)).isoformat().replace("+00:00", "Z")
        issue_created = original.isoformat().replace("+00:00", "Z")
        self.database.save_probe_job("legacy-job", link_hash, None, late)
        self.database.save_probe_job("legacy-job", link_hash, 901, issue_created)
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT created_at,issue_number FROM probe_jobs WHERE job_id='legacy-job'"
            ).fetchone()
        self.assertEqual(row["issue_number"], 901)
        self.assertLessEqual(
            datetime.fromisoformat(row["created_at"].replace("Z", "+00:00")),
            original + timedelta(seconds=1),
        )

    def test_open_queued_issue_repairs_stale_sqlite_claim(self):
        link = "vless://queue-reconcile@example.com:443"
        link_hash = self.add_pass_config(link)
        self.database.save_probe_job("queue-reconcile-job", link_hash, 903)
        self.database.update_probe_job("queue-reconcile-job", "claimed", "stale-phone")
        payload = {
            "schema_version": 1,
            "job_id": "queue-reconcile-job",
            "link_hash": link_hash,
            "config_link": link,
            "protocol": "vless",
            "required_tests": ["HEALTH", "SPEED"],
        }
        issue = {
            "number": 903,
            "state": "open",
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "labels": [{"name": JOB_LABEL}, {"name": QUEUE_LABEL}],
            "body": "<!-- GMVPN_PROBE_JOB " + json.dumps(payload) + " -->",
        }
        queue = ProbeGitHubQueue(
            self.database, repository="gmvpn/gmvpn-backend", token="test-token"
        )

        def fake_request(method, path, **kwargs):
            if method == "GET" and path == "/labels":
                return [{"name": QUEUE_LABEL}, {"name": CLAIMED_LABEL},
                        {"name": COMPLETED_LABEL}, {"name": JOB_LABEL}]
            if method == "GET" and path == "/issues":
                labels = kwargs.get("params", {}).get("labels")
                if labels == QUEUE_LABEL:
                    return [issue]
                return []
            return []

        with patch.object(queue, "_request", side_effect=fake_request):
            queue.sync_claims_and_results()

        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT status,probe_id FROM probe_jobs WHERE job_id='queue-reconcile-job'"
            ).fetchone()
        self.assertEqual((row["status"], row["probe_id"]), ("queued", None))

    def test_probe_issue_create_retries_transient_500_after_batch_id_lookup(self):
        queue = ProbeGitHubQueue(
            SimpleNamespace(), repository="gmvpn/gmvpn-backend", token="test-token"
        )
        calls = []
        response = SimpleNamespace(status_code=500, headers={})
        issue_payload = {
            "title": "GMVPN Probe Batch | retry-123 | 1 configs",
            "body": "<!-- GMVPN_PROBE_JOB " + json.dumps({
                "schema_version": 3, "batch_id": "retry-123", "items": []
            }) + " -->",
            "labels": [JOB_LABEL, QUEUE_LABEL],
        }

        def fake_request(method, path, **kwargs):
            calls.append((method, path))
            if method == "POST" and path == "/issues":
                if sum(1 for m, p in calls if m == "POST" and p == "/issues") == 1:
                    raise requests.HTTPError("HTTP 500", response=response)
                return {"number": 901}
            if method == "GET" and path == "/issues":
                return []
            raise AssertionError((method, path))

        with patch.object(queue, "_request", side_effect=fake_request), patch(
            "app.probe_queue.time.sleep"
        ):
            issue = queue._create_issue_with_retry("retry-123", issue_payload)

        self.assertEqual(issue["number"], 901)
        self.assertEqual(
            [call for call in calls if call == ("POST", "/issues")],
            [("POST", "/issues"), ("POST", "/issues")],
        )
        self.assertGreaterEqual(calls.index(("GET", "/issues")), 1)

    def test_probe_issue_create_recovers_existing_batch_after_ambiguous_500_without_duplicate(self):
        queue = ProbeGitHubQueue(
            SimpleNamespace(), repository="gmvpn/gmvpn-backend", token="test-token"
        )
        response = SimpleNamespace(status_code=500, headers={})
        payload = {
            "schema_version": 3, "batch_id": "already-created",
            "execution_order": "sequential", "items": [],
        }
        existing = {
            "number": 902,
            "body": "<!-- GMVPN_PROBE_JOB " + json.dumps(payload) + " -->",
        }
        calls = []

        def fake_request(method, path, **kwargs):
            calls.append((method, path))
            if method == "POST" and path == "/issues":
                raise requests.HTTPError("HTTP 500 after create", response=response)
            if method == "GET" and path == "/issues":
                return [existing]
            raise AssertionError((method, path))

        with patch.object(queue, "_request", side_effect=fake_request):
            issue = queue._create_issue_with_retry("already-created", {"body": "unused"})

        self.assertEqual(issue["number"], 902)
        self.assertEqual(calls.count(("POST", "/issues")), 1)
        self.assertEqual(calls.count(("GET", "/issues")), 1)

    def test_enqueue_persists_job_before_posting_issue(self):
        link = "vless://race@example.com:443"
        link_hash = self.add_pass_config(link)
        queue = ProbeGitHubQueue(
            self.database, repository="gmvpn/gmvpn-backend", token="test-token"
        )
        calls = []

        def fake_request(method, path, **kwargs):
            calls.append((method, path))
            if method == "GET" and path == "/labels":
                return [{"name": QUEUE_LABEL}, {"name": CLAIMED_LABEL},
                        {"name": COMPLETED_LABEL}, {"name": JOB_LABEL}]
            if method == "GET" and path == "/issues":
                return []
            if method == "POST" and path == "/issues":
                with self.database.connect() as conn:
                    row = conn.execute(
                        "SELECT link_hash,status,created_at FROM probe_jobs WHERE link_hash=?",
                        (link_hash,),
                    ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["status"], "pending_publish")
                self.assertIsNotNone(row["created_at"])
                return {"number": 902}
            return None

        with patch.object(queue, "_request", side_effect=fake_request):
            self.assertEqual(queue.enqueue(limit=1), 1)
        self.assertLess(calls.index(("GET", "/issues")), calls.index(("POST", "/issues")))
        with self.database.connect() as conn:
            row = conn.execute(
                "SELECT issue_number,status FROM probe_jobs WHERE link_hash=?", (link_hash,)
            ).fetchone()
        self.assertEqual((row["issue_number"], row["status"]), (902, "queued"))

    def test_multiple_config_jobs_can_share_one_issue_number_with_null_siblings(self):
        temp = tempfile.TemporaryDirectory()
        try:
            database = Database(SimpleNamespace(
                sqlite_path=str(Path(temp.name) / "batch.sqlite3"), max_fail_streak=3
            ))
            database.init_schema()
            first = database.insert_or_update_config(
                "vless://batch-one@example.com:443", "vless", "fixture", 1, None
            )
            second = database.insert_or_update_config(
                "vless://batch-two@example.com:443", "vless", "fixture", 2, None
            )
            database.save_probe_job("batch-job-one", first, 777)
            database.save_probe_job("batch-job-two", second, None)
            with database.connect() as conn:
                rows = conn.execute(
                    "SELECT job_id,issue_number FROM probe_jobs WHERE job_id LIKE 'batch-job-%' ORDER BY job_id"
                ).fetchall()
            self.assertEqual([(row["job_id"], row["issue_number"]) for row in rows],
                             [("batch-job-one", 777), ("batch-job-two", None)])
        finally:
            temp.cleanup()


    def test_enqueue_stops_at_conservative_default_capacity(self):
        database = SimpleNamespace(
            get_active_probe_jobs=lambda: [
                {"job_id": f"job-{i}", "status": "queued",
                 "created_at": "2026-12-20T00:00:00Z"}
                for i in range(5000)
            ],
            get_probe_candidates=lambda limit: self.fail(
                "candidate query must not run when the default backlog cap is full"
            ),
        )
        queue = ProbeGitHubQueue(
            database=database,
            repository="gmvpn/gmvpn-backend",
            token="test-token",
        )

        def fake_request(method, path, **kwargs):
            if method == "GET" and path == "/labels":
                return [
                    {"name": QUEUE_LABEL}, {"name": CLAIMED_LABEL},
                    {"name": COMPLETED_LABEL}, {"name": JOB_LABEL},
                ]
            if method == "GET" and path == "/issues":
                return []
            return None

        with patch("app.probe_queue.os.getenv", side_effect=lambda _key, default=None: default):
            with patch.object(queue, "_request", side_effect=fake_request):
                self.assertEqual(queue.enqueue(limit=50), 0)

    def test_enqueue_stops_when_active_probe_backlog_reaches_capacity(self):
        database = SimpleNamespace(
            get_active_probe_jobs=lambda: [{"job_id": f"job-{i}"} for i in range(5000)],
            get_probe_candidates=lambda limit: self.fail(
                "candidate query must not run when the active backlog is full"
            ),
        )
        queue = ProbeGitHubQueue(
            database=database,
            repository="gmvpn/gmvpn-backend",
            token="test-token",
        )

        def fake_request(method, path, **kwargs):
            if method == "GET" and path == "/labels":
                return [
                    {"name": QUEUE_LABEL}, {"name": CLAIMED_LABEL},
                    {"name": COMPLETED_LABEL}, {"name": JOB_LABEL},
                ]
            if method == "GET" and path == "/issues":
                return []
            return None

        with patch.object(queue, "_request", side_effect=fake_request):
            self.assertEqual(queue.enqueue(limit=50), 0)


if __name__ == "__main__":
    unittest.main()
