import unittest
from unittest.mock import patch

from app.tester import ConfigTester


class SingBoxShadowTests(unittest.TestCase):
    def make_tester(self, *, enabled=True, sample_rate=1.0, binary="/tmp/sing-box"):
        tester = ConfigTester.__new__(ConfigTester)
        tester.singbox_shadow_enabled = enabled
        tester.singbox_shadow_sample_rate = sample_rate
        tester.singbox_bin = binary
        tester.debug_enabled = False
        return tester

    def test_shadow_failure_never_overrides_xray_pass(self):
        tester = self.make_tester()
        primary = {
            "status": "pass",
            "probe_latency_ms": 120,
            "download_speed_kbps": 850.0,
            "details": "Xray PASS",
        }
        shadow = {
            "status": "fail",
            "probe_latency_ms": None,
            "download_speed_kbps": 0.0,
            "test_duration_ms": 3000,
            "details": "sing-box outbound failed",
        }
        with patch("app.tester.os.path.isfile", return_value=True), \
             patch.object(tester, "_ensure_direct_online"), \
             patch.object(tester, "_probe_through_singbox", return_value=shadow):
            result = tester._with_singbox_shadow(
                "vless://redacted@example.com:443", "test-1", primary
            )
        self.assertEqual(result["status"], "pass")
        self.assertIn("SINGBOX_SHADOW status=fail", result["details"])
        self.assertIn("Xray PASS", result["details"])

    def test_shadow_is_skipped_when_sample_rate_is_zero(self):
        tester = self.make_tester(sample_rate=0.0)
        primary = {"status": "fail", "details": "Xray FAIL"}
        with patch.object(tester, "_probe_through_singbox") as run_shadow:
            result = tester._with_singbox_shadow(
                "vless://redacted@example.com:443", "test-2", primary
            )
        run_shadow.assert_not_called()
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["details"], "Xray FAIL")

    def test_shadow_diagnostics_do_not_run_for_inconclusive_primary(self):
        tester = self.make_tester()
        primary = {"status": "inconclusive", "details": "Xray unavailable"}
        with patch.object(tester, "_probe_through_singbox") as run_shadow:
            result = tester._with_singbox_shadow(
                "vless://redacted@example.com:443", "test-3", primary
            )
        run_shadow.assert_not_called()
        self.assertEqual(result["status"], "inconclusive")

    def test_missing_shadow_binary_is_diagnostic_only(self):
        tester = self.make_tester()
        primary = {"status": "pass", "details": "Xray PASS"}
        with patch("app.tester.os.path.isfile", return_value=False):
            result = tester._with_singbox_shadow(
                "vless://redacted@example.com:443", "test-4", primary
            )
        self.assertEqual(result["status"], "pass")
        self.assertIn("SINGBOX_SHADOW status=inconclusive", result["details"])


if __name__ == "__main__":
    unittest.main()
