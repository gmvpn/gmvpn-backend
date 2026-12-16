import unittest
from unittest.mock import patch

from app.tester import ConfigTester, UnsupportedCoreProtocolError


class SingBoxOnlyBackendTests(unittest.TestCase):
    def make_tester(self, binary="/tmp/sing-box"):
        tester = ConfigTester.__new__(ConfigTester)
        tester.singbox_bin = binary
        tester.debug_enabled = False
        return tester

    def test_singbox_is_called_for_every_supported_config_without_sampling(self):
        tester = self.make_tester()
        expected = {
            "status": "pass",
            "probe_latency_ms": 120,
            "download_speed_kbps": 850.0,
            "details": "sing-box PASS",
        }
        with patch("app.tester.os.path.isfile", return_value=True), patch.object(
            tester, "_probe_through_singbox", return_value=expected
        ) as run:
            result = tester._probe_through_proxy(
                "vless://redacted@example.com:443", "test-1"
            )
        run.assert_called_once_with(
            "vless://redacted@example.com:443", "test-1", stage="all"
        )
        self.assertIs(result, expected)

    def test_missing_singbox_binary_fails_closed_without_fallback(self):
        tester = self.make_tester()
        with patch("app.tester.os.path.isfile", return_value=False), patch.object(
            tester, "_probe_through_singbox"
        ) as run:
            with self.assertRaisesRegex(FileNotFoundError, "sing-box"):
                tester._probe_through_proxy(
                    "vless://redacted@example.com:443", "test-2"
                )
        run.assert_not_called()

    def test_ssr_is_explicitly_unsupported_and_never_falls_back(self):
        tester = self.make_tester()
        with patch("app.tester.os.path.isfile", return_value=True), patch.object(
            tester, "_probe_through_singbox"
        ) as run:
            with self.assertRaisesRegex(
                UnsupportedCoreProtocolError, "not supported by sing-box"
            ):
                tester._probe_through_proxy("ssr://redacted", "test-3")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
