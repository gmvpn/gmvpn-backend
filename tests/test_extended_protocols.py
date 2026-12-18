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
            "hysteria2://user:pass@example.com?sni=example.com&obfs=gecko&obfs-password=secret&obfsMinPacketSize=512&obfsMaxPacketSize=1200&serverPorts=443,8443&hopInterval=30s": "hysteria2",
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
                if expected == "hysteria2":
                    self.assertEqual(parsed["config"]["outbounds"][0]["server_ports"], ["443:443", "8443:8443"])

    def test_wireguard_uri_becomes_endpoint_config(self):
        link = (
            "wg://private-key@example.com:51820?"
            "publickey=peer-key&local_address=10.0.0.2%2F32&allowed_ips=0.0.0.0%2F0&reserved=1,2,3"
        )
        parsed = parse_extended_config(link)
        self.assertEqual(parsed["engine"], "sing-box")
        self.assertEqual(parsed["config"]["endpoints"][0]["type"], "wireguard")
        self.assertEqual(parsed["config"]["endpoints"][0]["peers"][0]["reserved"], [1, 2, 3])
        prepared = prepare_singbox_config(parsed["config"], 2080)
        self.assertEqual(prepared["inbounds"][0]["listen_port"], 2080)
        self.assertEqual(prepared["route"]["final"], "gm-backend-endpoint-selector")
        self.assertEqual(prepared["route"]["rules"][0]["action"], "route")
        self.assertEqual(prepared["outbounds"][-1]["type"], "selector")
        self.assertEqual(
            prepared["endpoints"][0]["domain_resolver"]["server"],
            "gm-backend-bootstrap-dns",
        )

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
        self.assertEqual(parsed["config"]["dns"]["servers"][0]["detour"], "gm-backend-endpoint-selector")

    def test_masque_uri_uses_xray_native_outbound(self):
        parsed = parse_extended_config(
            "masque://masque.example.com:443?alpn=h3"
        )
        self.assertEqual(parsed["engine"], "xray")
        self.assertEqual(parsed["config"]["outbounds"][0]["protocol"], "masque")
        prepared = prepare_xray_config(parsed["config"], 2081)
        self.assertEqual(prepared["inbounds"][0]["port"], 2081)
        self.assertEqual(prepared["routing"]["rules"][0]["outboundTag"], "gm-backend-masque")

    def test_prepare_singbox_config_migrates_legacy_dns_and_adds_bootstrap_resolver(self):
        source = {
            "outbounds": [
                {"type": "vless", "tag": "proxy", "server": "node.example.com", "server_port": 443},
                {"type": "trojan", "tag": "legacy-resolver", "server": "alt.example.com",
                 "domain_resolver": "legacy-dns"},
                {"type": "direct", "tag": "direct", "options": {}},
            ],
            "dns": {
                "servers": [{
                    "tag": "legacy-remote",
                    "address": "https://cloudflare-dns.com/dns-query",
                    "detour": "direct",
                }]
            },
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2084)

        remote = prepared["dns"]["servers"][0]
        self.assertEqual(remote["type"], "https")
        self.assertEqual(remote["server"], "cloudflare-dns.com")
        self.assertEqual(remote["path"], "/dns-query")
        self.assertNotIn("address", remote)
        self.assertEqual(remote["detour"], "direct")
        self.assertEqual(remote["domain_resolver"]["server"], "gm-backend-bootstrap-dns")
        self.assertEqual(prepared["dns"]["final"], "legacy-remote")
        self.assertEqual(prepared["route"]["default_domain_resolver"], "gm-backend-bootstrap-dns")
        self.assertEqual(
            prepared["outbounds"][0]["domain_resolver"]["server"],
            "gm-backend-bootstrap-dns",
        )
        self.assertEqual(prepared["outbounds"][0]["server"], "node.example.com")
        self.assertEqual(
            prepared["outbounds"][1]["domain_resolver"]["server"],
            "gm-backend-bootstrap-dns",
        )

    def test_prepare_singbox_config_selector_default_cannot_be_direct(self):
        source = {
            "outbounds": [
                {"type": "selector", "tag": "proxy-group",
                 "outbounds": ["direct", "proxy"], "default": "direct"},
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "proxy", "server": "node.example.com"},
            ],
            "route": {"final": "proxy-group"},
        }

        prepared = prepare_singbox_config(source, 2085)
        selector = next(item for item in prepared["outbounds"] if item["tag"] == "proxy-group")
        self.assertEqual(selector["default"], "proxy")
        self.assertEqual(prepared["route"]["final"], "proxy-group")

    def test_prepare_singbox_config_urltest_never_selects_direct_member(self):
        source = {
            "outbounds": [
                {"type": "urltest", "tag": "auto", "outbounds": ["direct", "proxy"]},
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "proxy", "server": "node.example.com"},
            ],
            "route": {"final": "auto"},
        }

        prepared = prepare_singbox_config(source, 2085)
        urltest = next(item for item in prepared["outbounds"] if item["tag"] == "auto")
        self.assertEqual(urltest["outbounds"], ["proxy"])
        self.assertEqual(prepared["route"]["final"], "auto")

    def test_prepare_singbox_config_rejects_group_with_missing_outbound_member(self):
        source = {
            "outbounds": [
                {"type": "selector", "tag": "auto", "outbounds": ["missing"], "default": "missing"},
                {"type": "vless", "tag": "proxy", "server": "node.example.com"},
            ],
            "route": {"final": "proxy"},
        }

        with self.assertRaisesRegex(ValueError, "references missing outbound"):
            prepare_singbox_config(source, 2085)

    def test_prepare_singbox_config_rejects_urltest_without_proxy_members(self):
        source = {
            "outbounds": [
                {"type": "urltest", "tag": "auto", "outbounds": ["direct"]},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"final": "auto"},
        }

        with self.assertRaisesRegex(ValueError, "no proxy-capable members"):
            prepare_singbox_config(source, 2085)

    def test_prepare_singbox_config_preserves_dns_detour_to_plain_direct_outbound(self):
        source = {
            "outbounds": [
                {"type": "vless", "tag": "proxy", "server": "node.example.com"},
                {"type": "direct", "tag": "direct"},
            ],
            "dns": {"servers": [{
                "type": "https", "tag": "remote",
                "server": "dns.example.com", "detour": "direct",
            }]},
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2085)
        remote = next(item for item in prepared["dns"]["servers"] if item["tag"] == "remote")
        self.assertEqual(remote["detour"], "direct")

    def test_prepare_singbox_config_rejects_duplicate_dns_server_tags(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {
                "servers": [
                    {"type": "udp", "tag": "duplicate", "server": "1.1.1.1"},
                    {"type": "udp", "tag": "duplicate", "server": "8.8.8.8"},
                ]
            },
            "route": {"final": "proxy"},
        }

        with self.assertRaisesRegex(ValueError, "Duplicate sing-box DNS server tag"):
            prepare_singbox_config(source, 2086)

    def test_prepare_singbox_config_rejects_non_list_route_rules(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "route": {"final": "proxy", "rules": {"outbound": "proxy"}},
        }

        with self.assertRaisesRegex(ValueError, "route.rules"):
            prepare_singbox_config(source, 2087)

    def test_prepare_singbox_config_adds_action_to_legacy_dns_rule_without_server(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {"rules": [{"domain_suffix": ["example.com"]}]},
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2086)

        self.assertEqual(prepared["dns"]["rules"][0]["action"], "route")

    def test_prepare_singbox_config_migrates_typed_legacy_dns_address(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {
                "servers": [{
                    "type": "https",
                    "tag": "legacy-https",
                    "address": "https://dns.google/dns-query",
                    "address_resolver": "legacy-bootstrap",
                    "address_strategy": "prefer_ipv6",
                }]
            },
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2086)
        server = prepared["dns"]["servers"][0]
        self.assertEqual(server["type"], "https")
        self.assertEqual(server["server"], "dns.google")
        self.assertEqual(server["path"], "/dns-query")
        self.assertEqual(server["domain_resolver"]["server"], "gm-backend-bootstrap-dns")
        self.assertEqual(server["domain_resolver"]["strategy"], "prefer_ipv6")
        self.assertNotIn("address", server)
        self.assertEqual(prepared["dns"]["final"], "legacy-https")

    def test_prepare_singbox_config_migrates_legacy_dhcp_fakeip_and_rcode(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {
                "fakeip": {
                    "enabled": True,
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "2001:2::/48",
                },
                "final": "blocked",
                "servers": [
                    {"tag": "dhcp", "address": "dhcp://en0"},
                    {"tag": "fake", "address": "fakeip"},
                    {"tag": "blocked", "address": "rcode://refused"},
                ],
                "rules": [
                    {"domain_suffix": ["blocked.example"], "server": "blocked"},
                    {"domain_suffix": ["fake.example"], "server": "fake"},
                ],
            },
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2087)
        dns = prepared["dns"]
        servers = dns["servers"]
        dhcp = next(item for item in servers if item.get("tag") == "dhcp")
        fake = next(item for item in servers if item.get("tag") == "fake")
        self.assertEqual(dhcp["type"], "dhcp")
        self.assertEqual(dhcp["interface"], "en0")
        self.assertEqual(fake["type"], "fakeip")
        self.assertEqual(fake["inet4_range"], "198.18.0.0/15")
        self.assertEqual(fake["inet6_range"], "2001:2::/48")
        self.assertNotIn("fakeip", dns)
        self.assertTrue(all("_gm_legacy_rcode" not in item for item in servers))
        self.assertEqual(dns["rules"][0]["action"], "predefined")
        self.assertEqual(dns["rules"][0]["rcode"], "REFUSED")
        self.assertEqual(dns["rules"][-1], {"action": "predefined", "rcode": "REFUSED"})
        self.assertEqual(dns["final"], "dhcp")

    def test_prepare_singbox_config_preserves_object_default_domain_resolver(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {"servers": [{"type": "udp", "tag": "custom", "server": "1.1.1.1"}]},
            "route": {
                "final": "proxy",
                "default_domain_resolver": {
                    "server": "custom",
                    "rewrite_ttl": 60,
                    "client_subnet": "1.1.1.1",
                },
            },
        }

        prepared = prepare_singbox_config(source, 2088)
        resolver = prepared["route"]["default_domain_resolver"]
        self.assertEqual(resolver["server"], "custom")
        self.assertEqual(resolver["rewrite_ttl"], 60)
        self.assertEqual(resolver["client_subnet"], "1.1.1.1")

    def test_prepare_singbox_config_adds_remote_dns_when_dns_object_has_only_rules(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {"rules": [{"domain_suffix": ["example.org"], "server": "gm-backend-remote-dns"}]},
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2089)
        remote = next(item for item in prepared["dns"]["servers"]
                      if item["tag"] == "gm-backend-remote-dns")
        self.assertEqual(remote["detour"], "proxy")
        self.assertEqual(prepared["dns"]["final"], "gm-backend-remote-dns")

    def test_prepare_singbox_config_parses_bare_ipv6_dns_address(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {"servers": [{"tag": "ipv6", "address": "abcd::1"}]},
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2090)
        ipv6 = next(item for item in prepared["dns"]["servers"] if item.get("tag") == "ipv6")
        self.assertEqual(ipv6["type"], "udp")
        self.assertEqual(ipv6["server"], "abcd::1")

    def test_prepare_singbox_config_preserves_doh_query_string(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "node.example.com"}],
            "dns": {"servers": [{
                "tag": "remote",
                "address": "https://dns.example/dns-query?name=example.org",
            }]},
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2091)
        remote = next(item for item in prepared["dns"]["servers"] if item.get("tag") == "remote")
        self.assertEqual(remote["path"], "/dns-query?name=example.org")

    def test_prepare_singbox_config_injects_new_format_doh_only_when_dns_missing(self):
        source = {
            "outbounds": [{
                "type": "hysteria2", "tag": "proxy",
                "server": "hy2.example.com", "server_port": 443,
            }],
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 2085)

        servers = prepared["dns"]["servers"]
        remote = next(item for item in servers if item["tag"] == "gm-backend-remote-dns")
        self.assertEqual(remote["type"], "https")
        self.assertEqual(remote["server"], "cloudflare-dns.com")
        self.assertEqual(remote["path"], "/dns-query")
        self.assertEqual(remote["detour"], "proxy")
        self.assertEqual(prepared["dns"]["final"], "gm-backend-remote-dns")
        self.assertTrue(any(item["type"] == "local" for item in servers))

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
        self.assertEqual(parsed["config"]["outbounds"][0]["type"], "selector")
        self.assertEqual(parsed["config"]["route"]["final"], "gm-backend-clash-selector")
        outbound = parsed["config"]["outbounds"][1]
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

    def test_yaml_outbound_arrays_and_xray_yaml_are_classified(self):
        singbox = """- type: socks
  tag: proxy
  server: proxy.example.com
  server_port: 1080
"""
        xray = """- protocol: vless
  tag: proxy
  settings:
    vnext: []
"""
        self.assertEqual(parse_extended_config(singbox)["engine"], "sing-box")
        self.assertEqual(parse_extended_config(xray)["engine"], "xray")

    def test_unknown_clash_proxy_type_is_explicitly_unsupported(self):
        from app.extended_protocols import UnsupportedConfigFormatError
        raw = """proxies:
  - name: unsupported
    type: amneziawg
    server: example.com
    port: 443
"""
        with self.assertRaises(UnsupportedConfigFormatError):
            parse_extended_config(raw)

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

    def test_subscription_candidate_extraction_preserves_native_documents(self):
        from app.config_links import extract_config_candidates
        links = "tuic://00000000-0000-0000-0000-000000000001:secret@example.com:443\nanytls://secret@example.com:443"
        self.assertEqual(len(extract_config_candidates(links)), 2)
        clash = "proxies:\n  - name: p\n    type: socks5\n    server: example.com\n    port: 1080\n"
        clash_candidates = extract_config_candidates(clash)
        self.assertEqual(len(clash_candidates), 1)
        self.assertEqual(parse_extended_config(clash_candidates[0])["engine"], "sing-box")
        yaml_array = "- type: socks\n  tag: proxy\n  server: example.com\n  server_port: 1080\n"
        array_candidates = extract_config_candidates(yaml_array)
        self.assertEqual(len(array_candidates), 1)
        self.assertEqual(parse_extended_config(array_candidates[0])["engine"], "sing-box")

        fence = chr(96) * 3
        fenced = "Here is the config:\n" + fence + "yaml\n" + clash + fence + "\nMore notes."
        fenced_candidates = extract_config_candidates(fenced)
        self.assertEqual(len(fenced_candidates), 1)
        self.assertEqual(parse_extended_config(fenced_candidates[0])["engine"], "sing-box")

    @unittest.skipUnless(__import__("os").environ.get("SINGBOX_BIN"), "pinned sing-box binary is not configured")
    def test_extended_singbox_configs_pass_native_schema_validation(self):
        import os
        import json
        import subprocess
        import tempfile
        from pathlib import Path

        links = [
            "tuic://00000000-0000-0000-0000-000000000001:secret@example.com:443?congestion_control=bbr",
            "anytls://secret@example.com:443?sni=example.com",
            "hysteria2://user:pass@example.com?sni=example.com&obfs=gecko&obfs-password=secret&obfsMinPacketSize=512&obfsMaxPacketSize=1200&serverPorts=443,8443&hopInterval=30s",
            "shadowtls://secret@example.com:443?version=3",
            "hysteria://secret@example.com:443?upmbps=20&downmbps=100",
            "socks5://user:pass@example.com:1080",
            "socks4://user@example.com:1080",
            "http://user:pass@example.com:8080",
            "https://user:pass@example.com:443",
            "ssh://user:pass@example.com:22",
            "naive://user:pass@example.com:443",
            "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@example.com:51820?publickey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&local_address=10.0.0.2%2F32",
        ]
        binary = os.environ["SINGBOX_BIN"]
        with tempfile.TemporaryDirectory(prefix="gmvpn-extended-singbox-") as directory:
            for index, link in enumerate(links):
                with self.subTest(link=link.split(":", 1)[0]):
                    parsed = parse_extended_config(link)
                    config = prepare_singbox_config(parsed["config"], 23000 + index)
                    path = Path(directory) / f"{index}.json"
                    path.write_text(json.dumps(config))
                    checked = subprocess.run([binary, "check", "-c", str(path)],
                                             capture_output=True, text=True, timeout=25)
                    if checked.returncode:
                        self.fail(f"sing-box rejected {link.split(':', 1)[0]}: {checked.stdout} {checked.stderr}")

            clash_yaml = """proxies:
  - name: clash-vless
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
            parsed = parse_extended_config(clash_yaml)
            config = prepare_singbox_config(parsed["config"], 23100)
            path = Path(directory) / "clash.json"
            path.write_text(json.dumps(config))
            checked = subprocess.run([binary, "check", "-c", str(path)],
                                     capture_output=True, text=True, timeout=25)
            if checked.returncode:
                self.fail(f"sing-box rejected converted Clash YAML: {checked.stdout} {checked.stderr}")

    @unittest.skipUnless(__import__("os").environ.get("XRAY_BIN"), "pinned Xray binary is not configured")
    def test_masque_config_passes_native_xray_validation(self):
        import os
        import json
        import subprocess
        import tempfile
        from pathlib import Path
        from urllib.parse import quote

        private_pem = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgsfpvoJxMXpOEMxdL
firtoe/hMJVytSSb37Jpw54rJj6hRANCAARRYU5R8XWszSuYSRkkGtjPHuiz6f/U
RFydHPPMszBWghEc1atxE8JZULutfqkh3T454a1qhINT0ekD5YyVhi4o
-----END PRIVATE KEY-----"""
        public_pem = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUWFOUfF1rM0rmEkZJBrYzx7os+n/
1ERcnRzzzLMwVoIRHNWrcRPCWVC7rX6pId0+OeGtaoSDU9HpA+WMlYYuKA==
-----END PUBLIC KEY-----"""
        links = [
            "masque://masque.example.com:443?alpn=h3",
            "masque://masque.example.com:443?alpn=h3&privateKey=" + quote(private_pem, safe="") + "&publicKey=" + quote(public_pem, safe=""),
        ]
        with tempfile.TemporaryDirectory(prefix="gmvpn-masque-xray-") as directory:
            for index, link in enumerate(links):
                with self.subTest(warp=index == 1):
                    parsed = parse_extended_config(link)
                    config = prepare_xray_config(parsed["config"], 23050 + index)
                    path = Path(directory) / f"masque-{index}.json"
                    path.write_text(json.dumps(config))
                    checked = subprocess.run([os.environ["XRAY_BIN"], "run", "-test", "-config", str(path)],
                                             capture_output=True, text=True, timeout=30)
                    if checked.returncode:
                        self.fail(f"Xray rejected MASQUE config: {checked.stdout} {checked.stderr}")

    def test_unknown_scheme_is_not_claimed(self):
        self.assertIsNone(parse_extended_config("unknown://user@example.com:443"))


if __name__ == "__main__":
    unittest.main()
