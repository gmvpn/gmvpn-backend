import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.tester import ConfigTester


class HiddifyOnlyBackendTests(unittest.TestCase):
    def make_tester(self, bridge="/tmp/gmvpn-hiddify-bridge"):
        tester = ConfigTester.__new__(ConfigTester)
        tester.hiddify_bridge_bin = bridge
        tester.test_core = "hiddify-core"
        tester.debug_enabled = False
        return tester

    def test_every_config_uses_hiddify_core_only(self):
        tester = self.make_tester()
        expected = {
            "status": "inconclusive",
            "test_core": "hiddify-core",
            "capability_rejection": True,
            "diagnostics": {"parse_rpc": {"response_code": "FAILED"}},
        }
        with patch.object(tester, "_probe_through_hiddify", return_value=expected) as hiddify, \
             patch.object(tester, "_probe_through_singbox") as singbox, \
             patch.object(tester, "_probe_through_xray") as xray:
            result = tester._probe_through_proxy("vless://redacted@example.com:443", "test-h1")
        hiddify.assert_called_once_with("vless://redacted@example.com:443", "test-h1", stage="all")
        singbox.assert_not_called()
        xray.assert_not_called()
        self.assertIs(result, expected)

    def test_hiddify_capability_rejection_is_final_and_never_falls_back(self):
        tester = self.make_tester()
        expected = {
            "status": "inconclusive",
            "test_core": "hiddify-core",
            "capability_rejection": True,
            "details": "Hiddify Core rejected config",
            "diagnostics": {"parse_rpc": {"status": "rejected"}},
        }
        with patch.object(tester, "_probe_through_hiddify", return_value=expected), \
             patch.object(tester, "_probe_through_singbox") as singbox, \
             patch.object(tester, "_probe_through_xray") as xray:
            result = tester._probe_through_proxy("ssr://redacted", "test-h2")
        self.assertIs(result, expected)
        singbox.assert_not_called()
        xray.assert_not_called()

    def test_missing_hiddify_bridge_fails_closed_without_alternate_engine(self):
        tester = self.make_tester(bridge="")
        with patch.object(tester, "_probe_through_hiddify") as hiddify, \
             patch.object(tester, "_probe_through_singbox") as singbox, \
             patch.object(tester, "_probe_through_xray") as xray:
            with self.assertRaisesRegex(FileNotFoundError, "HIDDIFY_CORE_BRIDGE_BIN"):
                tester._probe_through_proxy("vless://redacted@example.com:443", "test-h3")
        hiddify.assert_not_called()
        singbox.assert_not_called()
        xray.assert_not_called()

    def test_bridge_diagnostics_are_preserved_for_capability_rejection(self):
        tester = self.make_tester()
        payload = {
            "status": "inconclusive",
            "test_core": "hiddify-core",
            "core_revision": "aabc19ac44a7137f9f809ca781a1a086116dd999",
            "capability_rejection": True,
            "details": "Hiddify Core rejected config",
            "diagnostics": {
                "parse_rpc": {
                    "rpc": "Parse",
                    "status": "rejected",
                    "response_message": "unsupported protocol",
                    "skipped_links": 0,
                }
            },
        }
        completed = SimpleNamespace(
            returncode=0,
            stdout=json.dumps(payload),
            stderr="",
        )
        with patch("app.tester.os.path.isfile", return_value=True), \
             patch("app.tester.subprocess.run", return_value=completed), \
             patch.object(tester, "_ensure_direct_online"):
            result = tester._probe_through_hiddify("ssr://redacted", "test-h4")
        self.assertTrue(result["capability_rejection"])
        self.assertEqual(result["diagnostics"]["parse_rpc"]["rpc"], "Parse")
        self.assertEqual(result["test_core"], "hiddify-core")


if __name__ == "__main__":
    unittest.main()
