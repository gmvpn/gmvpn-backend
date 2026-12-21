import json
from pathlib import Path
import unittest

from app.extended_protocols import parse_extended_config
from app.config_parser import parse_config
from gm_engine.singbox import ConversionError, normalize_legacy_identity, render_config
from gm_engine.xray import render_config as render_xray_config


class SharedProtocolMatrixTests(unittest.TestCase):
    def test_shared_fixture_matrix_selects_the_expected_core_and_protocol(self):
        fixture_path = Path(__file__).parents[1] / "engine" / "fixtures" / "extended-protocol-matrix.json"
        fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertEqual(24, len(fixtures), "Fixture count changed; update all three consumers together")

        for fixture in fixtures:
            with self.subTest(fixture=fixture["id"]):
                parsed = parse_extended_config(fixture["input"])
                if parsed is None:
                    identity = parse_config(fixture["input"])
                    descriptor = normalize_legacy_identity(identity)
                    try:
                        parsed = {"engine": "sing-box", "config": render_config(descriptor)}
                    except ConversionError as exc:
                        if exc.code not in {"UNSUPPORTED_FEATURE", "UNSUPPORTED_PROTOCOL"}:
                            raise
                        parsed = {"engine": "xray", "config": render_xray_config(descriptor, 2080)}
                self.assertEqual(fixture["engine"], parsed["engine"])
                config = parsed["config"]
                if fixture["id"] == "native-singbox-policy-json":
                    self.assertIn("dns", config)
                    self.assertEqual("proxy", config["route"]["final"])
                    self.assertEqual("example.org", config["route"]["rules"][0]["domain_suffix"][0])
                if fixture["kind"] == "endpoint":
                    endpoints = config.get("endpoints") or []
                    self.assertTrue(endpoints, "WireGuard fixture did not produce an endpoint")
                    self.assertEqual(fixture["type"], endpoints[0]["type"])
                elif fixture["engine"] == "xray":
                    outbounds = config.get("outbounds") or []
                    self.assertTrue(outbounds, "Xray fixture did not produce an outbound")
                    self.assertEqual(fixture["type"], outbounds[0]["protocol"])
                else:
                    outbounds = config.get("outbounds") or []
                    self.assertTrue(outbounds, "sing-box fixture did not produce outbounds")
                    actual_types = [item.get("type") for item in outbounds]
                    self.assertIn(fixture["type"], actual_types)


if __name__ == "__main__":
    unittest.main()
