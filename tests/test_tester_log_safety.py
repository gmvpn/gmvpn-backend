import unittest
from unittest.mock import patch

from app.tester import ConfigTester, _safe_link_label, _config_result_reason


class TesterLogSafetyTests(unittest.TestCase):
    def test_safe_link_label_never_exposes_credentials_or_query(self):
        link = "vless://user-secret@example.com:443?security=reality&pbk=private-key#label"
        label = _safe_link_label(link)
        self.assertIn("vless://example.com:443", label)
        self.assertNotIn("user-secret", label)
        self.assertNotIn("private-key", label)
        self.assertNotIn("pbk", label)
        self.assertNotIn("label", label)

    def test_health_failure_reasons_are_actionable_and_specific(self):
        self.assertEqual(
            _config_result_reason("INCONCLUSIVE: DNS resolver infrastructure failed"),
            "DNS_RESOLVER",
        )
        self.assertEqual(
            _config_result_reason("INVALID_CONFIG: Invalid Base64/UTF-8 data"),
            "INVALID_BASE64",
        )
        self.assertEqual(
            _config_result_reason("sing-box rejected config: missing domain resolver"),
            "CORE_CONFIG_REJECTED",
        )
        self.assertEqual(
            _config_result_reason("Invalid Hysteria hop_interval duration"),
            "HOP_INTERVAL",
        )

    def test_invalid_link_is_classified_before_network_check(self):
        with patch.dict("os.environ", {"DISABLE_DIRECT_INTERNET_MONITOR": "1"}):
            tester = ConfigTester(None)
            result = tester.test_link("vless://user-secret@example.com:not-a-port", stage="health")
        self.assertEqual(result["status"], "fail")
        self.assertTrue(result["details"].startswith("INVALID_CONFIG:"))
        self.assertNotIn("user-secret", result["details"])


if __name__ == "__main__":
    unittest.main()
