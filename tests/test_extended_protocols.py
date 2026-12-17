import unittest

from app.extended_protocols import (
    parse_extended_config,
    prepare_singbox_config,
    prepare_xray_config,
)


class ExtendedProtocolAdapterTests(unittest.TestCase):
    def test_extended_singbox_uri_families(self):
        cases = {
            "tuic://00000000-0000-0000-0000-000000000001:secret@example.com:443?congestion_control=bbr": "tuic",
            "anytls://secret@example.com:443?sni=example.com": "anytls",
            "shadowtls://secret@example.com:443?version=3": "shadowtls",
            "hysteria://secret@example.com:443?upmbps=20&downmbps=100": "hysteria",
            "socks5://user:pass@example.com:1080": "socks",
            "socks4://user@example.com:1080": "socks",
            "http://user:pass@example.com:8080": "http",
            "https://user:pass@example.com:443": "http",
            "ssh://user:pass@example.com:22": "ssh",
            "naive://user:pass@example.com:443": "naive",
        }
        for link, expected in cases.items():
            with self.subTest(scheme=link.split(":", 1)[0]):
                parsed = parse_extended_config(link)
                self.assertEqual(parsed["engine"], "sing-box")
                self.assertEqual(parsed["config"]["outbounds"][0]["type"], expected)

    def test_wireguard_uri_becomes_endpoint_config(self):
        link = (
            "wg://private-key@example.com:51820?"
            "publickey=peer-key&local_address=10.0.0.2%2F32&allowed_ips=0.0.0.0%2F0"
        )
        parsed = parse_extended_config(link)
        self.assertEqual(parsed["engine"], "sing-box")
        self.assertEqual(parsed["config"]["endpoints"][0]["type"], "wireguard")
        prepared = prepare_singbox_config(parsed["config"], 2080)
        self.assertEqual(prepared["inbounds"][0]["listen_port"], 2080)
        self.assertEqual(prepared["route"]["final"], "gm-backend-endpoint-selector")
        self.assertEqual(prepared["route"]["rules"][0]["action"], "route")
        self.assertEqual(prepared["outbounds"][-1]["type"], "selector")

    def test_wireguard_quick_config(self):
        raw = """[Interface]
PrivateKey = private-key
Address = 10.0.0.2/32
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = peer-key
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""
        parsed = parse_extended_config(raw)
        self.assertEqual(parsed["config"]["endpoints"][0]["peers"][0]["port"], 51820)
        self.assertEqual(parsed["config"]["endpoints"][0]["mtu"], 1280)

    def test_masque_uri_uses_xray_native_outbound(self):
        parsed = parse_extended_config(
            "masque://private-key@masque.example.com:443?publicKey=peer-key&alpn=h3"
        )
        self.assertEqual(parsed["engine"], "xray")
        self.assertEqual(parsed["config"]["outbounds"][0]["protocol"], "masque")
        prepared = prepare_xray_config(parsed["config"], 2081)
        self.assertEqual(prepared["inbounds"][0]["port"], 2081)
        self.assertEqual(prepared["routing"]["rules"][0]["outboundTag"], "gm-backend-masque")

    def test_native_singbox_and_xray_json_are_classified(self):
        singbox = parse_extended_config('{"outbounds":[{"type":"tuic","tag":"proxy","server":"example.com","server_port":443}]}')
        xray = parse_extended_config('{"outbounds":[{"protocol":"vless","tag":"proxy","settings":{}}]}')
        self.assertEqual(singbox["engine"], "sing-box")
        self.assertEqual(xray["engine"], "xray")
        self.assertEqual(prepare_singbox_config(singbox["config"], 2082)["inbounds"][0]["listen_port"], 2082)
        self.assertEqual(prepare_xray_config(xray["config"], 2083)["inbounds"][0]["port"], 2083)

    def test_clash_yaml_common_proxy_conversion(self):
        raw = """proxies:
  - name: sample-vless
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
"""
        parsed = parse_extended_config(raw)
        self.assertEqual(parsed["engine"], "sing-box")
        outbound = parsed["config"]["outbounds"][0]
        self.assertEqual(outbound["type"], "vless")
        self.assertEqual(outbound["transport"]["type"], "ws")
        self.assertEqual(outbound["tls"]["enabled"], True)

    def test_native_singbox_yaml_is_classified(self):
        raw = """outbounds:
  - type: socks
    tag: proxy
    server: proxy.example.com
    server_port: 1080
route:
  final: proxy
"""
        parsed = parse_extended_config(raw)
        self.assertEqual(parsed["engine"], "sing-box")
        self.assertEqual(parsed["config"]["route"]["final"], "proxy")

    def test_clash_wireguard_becomes_native_endpoint(self):
        raw = """proxies:
  - name: wg-node
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.0.0.2
    private-key: private-key
    public-key: peer-key
    mtu: 1280
"""
        parsed = parse_extended_config(raw)
        endpoint = parsed["config"]["endpoints"][0]
        self.assertEqual(endpoint["type"], "wireguard")
        self.assertEqual(endpoint["private_key"], "private-key")
        self.assertEqual(endpoint["mtu"], 1280)

    def test_unknown_scheme_is_not_claimed(self):
        self.assertIsNone(parse_extended_config("unknown://user@example.com:443"))


if __name__ == "__main__":
    unittest.main()
