import unittest
from unittest.mock import patch

from app.tester import ConfigTester, UnsupportedCoreProtocolError


class MultiCoreBackendTests(unittest.TestCase):
    def make_tester(self, binary="/tmp/sing-box", xray="/tmp/xray", hiddify=""):
        tester = ConfigTester.__new__(ConfigTester)
        tester.singbox_bin = binary
        tester.xray_bin = xray
        tester.hiddify_bridge_bin = hiddify
        tester.debug_enabled = False
        return tester

    def test_resolver_rejects_known_carrier_dns_injection_answers(self):
        tester = self.make_tester()

        class Response:
            status_code = 200
            headers = {"Content-Type": "application/dns-json"}

            def __init__(self, record_type):
                self.record_type = record_type

            def raise_for_status(self):
                return None

            def json(self):
                if self.record_type == "A":
                    return {
                        "Status": 0,
                        "Answer": [
                            {"type": 1, "data": "10.10.34.36"},
                            {"type": 1, "data": "203.0.113.53"},
                        ],
                    }
                return {"Status": 0, "Answer": []}

        with patch("app.tester.requests.get", side_effect=lambda _url, params, **_kwargs: Response(params["type"])):
            self.assertEqual("203.0.113.53", tester._resolve_server("proxy.example"))

    def test_singbox_static_host_pin_preserves_original_server_hostname(self):
        config = {"dns": {"servers": []}}
        outbound = {"type": "vless", "server": "proxy.example"}
        ConfigTester._pin_singbox_hostname(config, "proxy.example", "203.0.113.53", outbound)

        self.assertEqual("proxy.example", outbound["server"])
        self.assertEqual("gm-backend-bootstrap-hosts", outbound["domain_resolver"]["server"])
        hosts = next(server for server in config["dns"]["servers"] if server["type"] == "hosts")
        self.assertEqual(["203.0.113.53"], hosts["predefined"]["proxy.example"])
        self.assertEqual("gm-backend-local-dns", config["dns"]["final"])

    def test_singbox_static_host_pin_preserves_existing_dns_final(self):
        config = {
            "dns": {
                "servers": [{"type": "https", "tag": "user-remote", "server": "dns.example.com"}]
            }
        }
        outbound = {"type": "vless", "server": "proxy.example"}
        ConfigTester._pin_singbox_hostname(config, "proxy.example", "203.0.113.53", outbound)
        self.assertEqual("user-remote", config["dns"]["final"])
        self.assertEqual("proxy.example", outbound["server"])

    def test_xray_static_host_pin_preserves_original_server_hostname(self):
        config = {}
        ConfigTester._pin_xray_hostname(config, "proxy.example", "203.0.113.53")
        self.assertEqual("203.0.113.53", config["dns"]["hosts"]["proxy.example"])


    def test_hiddify_core_is_primary_even_for_native_xray_configs(self):
        tester = self.make_tester(hiddify="/tmp/hiddify-bridge")
        expected = {"status": "pass", "test_core": "hiddify-core"}
        with patch.object(tester, "_probe_through_hiddify", return_value=expected) as primary, patch.object(
            tester, "_probe_through_singbox"
        ) as singbox, patch.object(tester, "_probe_through_xray") as xray:
            result = tester._probe_through_proxy("vless://redacted@example.com:443", "test-h1")
        primary.assert_called_once_with("vless://redacted@example.com:443", "test-h1", stage="all")
        singbox.assert_not_called()
        xray.assert_not_called()
        self.assertIs(result, expected)

    def test_hiddify_capability_rejection_falls_back_to_singbox(self):
        tester = self.make_tester(hiddify="/tmp/hiddify-bridge")
        expected = {"status": "pass", "test_core": "sing-box"}
        with patch.object(
            tester, "_probe_through_hiddify",
            side_effect=UnsupportedCoreProtocolError("Hiddify does not support protocol"),
        ), patch.object(tester, "_probe_through_singbox", return_value=expected) as singbox, patch.object(
            tester, "_probe_through_xray"
        ) as xray:
            result = tester._probe_through_proxy("vless://redacted@example.com:443", "test-h2")
        singbox.assert_called_once_with("vless://redacted@example.com:443", "test-h2", stage="all")
        xray.assert_not_called()
        self.assertIs(result, expected)

    def test_hiddify_runtime_failure_does_not_trigger_engine_fallback(self):
        tester = self.make_tester(hiddify="/tmp/hiddify-bridge")
        expected = {"status": "inconclusive", "test_core": "hiddify-core", "details": "outbound timeout"}
        with patch.object(tester, "_probe_through_hiddify", return_value=expected), patch.object(
            tester, "_probe_through_singbox"
        ) as singbox, patch.object(tester, "_probe_through_xray") as xray:
            result = tester._probe_through_proxy("vless://redacted@example.com:443", "test-h3")
        self.assertIs(result, expected)
        singbox.assert_not_called()
        xray.assert_not_called()

    def test_hiddify_then_singbox_then_xray_fallback_order(self):
        tester = self.make_tester(hiddify="/tmp/hiddify-bridge")
        expected = {"status": "pass", "test_core": "xray"}
        with patch.object(
            tester, "_probe_through_hiddify",
            side_effect=UnsupportedCoreProtocolError("Hiddify unsupported"),
        ), patch.object(
            tester, "_probe_through_singbox",
            side_effect=UnsupportedCoreProtocolError("sing-box unsupported"),
        ) as singbox, patch.object(tester, "_probe_through_xray", return_value=expected) as xray:
            result = tester._probe_through_proxy("ssr://redacted", "test-h4")
        singbox.assert_called_once()
        xray.assert_called_once_with("ssr://redacted", "test-h4", stage="all")
        self.assertIs(result, expected)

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
        ):
            with self.assertRaisesRegex(UnsupportedCoreProtocolError, "Xray fallback"):
                tester._probe_through_proxy("vless://redacted@example.com:443", "test-5")


if __name__ == "__main__":
    unittest.main()
