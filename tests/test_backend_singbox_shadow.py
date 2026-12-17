import unittest
from unittest.mock import patch

from app.tester import ConfigTester, UnsupportedCoreProtocolError


class MultiCoreBackendTests(unittest.TestCase):
    def make_tester(self, binary="/tmp/sing-box", xray="/tmp/xray"):
        tester = ConfigTester.__new__(ConfigTester)
        tester.singbox_bin = binary
        tester.xray_bin = xray
        tester.debug_enabled = False
        return tester

    def test_singbox_remains_primary_for_supported_configs(self):
        tester = self.make_tester()
        expected = {
            "status": "pass", "probe_latency_ms": 120,
            "download_speed_kbps": 850.0, "details": "sing-box PASS",
        }
        with patch("app.tester.os.path.isfile", return_value=True), patch.object(
            tester, "_probe_through_singbox", return_value=expected
        ) as primary, patch.object(tester, "_probe_through_xray") as fallback:
            result = tester._probe_through_proxy("vless://redacted@example.com:443", "test-1")
        primary.assert_called_once_with("vless://redacted@example.com:443", "test-1", stage="all")
        fallback.assert_not_called()
        self.assertIs(result, expected)

    def test_missing_singbox_binary_fails_closed(self):
        tester = self.make_tester()
        with patch("app.tester.os.path.isfile", return_value=False), patch.object(
            tester, "_probe_through_singbox"
        ) as primary:
            with self.assertRaisesRegex(FileNotFoundError, "sing-box"):
                tester._probe_through_proxy("vless://redacted@example.com:443", "test-2")
        primary.assert_not_called()

    def test_xray_is_used_only_after_singbox_capability_rejection(self):
        tester = self.make_tester()
        expected = {"status": "pass", "details": "xray PASS"}
        with patch("app.tester.os.path.isfile", return_value=True), patch.object(
            tester, "_probe_through_singbox",
            side_effect=UnsupportedCoreProtocolError("UNSUPPORTED_FEATURE: xhttp"),
        ) as primary, patch.object(
            tester, "_probe_through_xray", return_value=expected
        ) as fallback:
            result = tester._probe_through_proxy("vless://redacted@example.com:443", "test-3")
        primary.assert_called_once()
        fallback.assert_called_once_with("vless://redacted@example.com:443", "test-3", stage="all")
        self.assertIs(result, expected)

    def test_unsupported_by_both_cores_remains_inconclusive(self):
        tester = self.make_tester()
        with patch("app.tester.os.path.isfile", return_value=True), patch.object(
            tester, "_probe_through_singbox",
            side_effect=UnsupportedCoreProtocolError("unsupported by sing-box"),
        ), patch.object(
            tester, "_probe_through_xray",
            side_effect=UnsupportedCoreProtocolError("unsupported by Xray"),
        ):
            with self.assertRaisesRegex(UnsupportedCoreProtocolError, "Xray"):
                tester._probe_through_proxy("ssr://redacted", "test-4")

    def test_no_xray_binary_does_not_claim_fallback_success(self):
        tester = self.make_tester(xray="")
        with patch("app.tester.os.path.isfile", return_value=True), patch.object(
            tester, "_probe_through_singbox",
            side_effect=UnsupportedCoreProtocolError("unsupported by sing-box"),
        ), patch.object(tester, "_probe_through_xray") as fallback:
            with self.assertRaisesRegex(UnsupportedCoreProtocolError, "Xray fallback"):
                tester._probe_through_proxy("vless://redacted@example.com:443", "test-5")
        fallback.assert_called_once()


if __name__ == "__main__":
    unittest.main()
