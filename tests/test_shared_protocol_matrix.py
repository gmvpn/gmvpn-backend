import json
from pathlib import Path
import unittest

from app.extended_protocols import parse_extended_config


class SharedProtocolMatrixTests(unittest.TestCase):
    def test_shared_fixture_matrix_selects_the_expected_core_and_protocol(self):
        fixture_path = Path(__file__).parent / "fixtures" / "extended-protocol-matrix.json"
        fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertEqual(17, len(fixtures), "Fixture count changed; update all three consumers together")

        for fixture in fixtures:
            with self.subTest(fixture=fixture["id"]):
                parsed = parse_extended_config(fixture["input"])
                self.assertEqual(fixture["engine"], parsed["engine"])
                config = parsed["config"]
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
