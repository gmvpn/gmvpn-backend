import unittest

from app.extended_protocols import (
    parse_extended_config,
    UnsupportedConfigFormatError,
    _ensure_probe_singbox_dns,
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

    def test_shared_extended_uri_fixture_matrix_matches_backend_adapter(self):
        import json
        from pathlib import Path

        fixture_path = Path(__file__).parents[1] / "engine" / "fixtures" / "protocol-uris.json"
        fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(fixtures), 8)
        for fixture in fixtures:
            with self.subTest(fixture=fixture["id"]):
                parsed = parse_extended_config(fixture["uri"])
                self.assertEqual(fixture["engine"], parsed["engine"])
                self.assertEqual(
                    fixture["type"],
                    parsed["config"]["outbounds"][0]["type"],
                )

    def test_hysteria2_accepts_neutral_generic_transport_placeholders(self):
        parsed = parse_extended_config(
            "hysteria2://user:pass@example.com:443?type=udp&path=%2F&sni=example.com"
        )
        outbound = parsed["config"]["outbounds"][0]
        self.assertEqual(outbound["type"], "hysteria2")
        self.assertNotIn("path", outbound)

    def test_hysteria2_rejects_non_quic_transport_type(self):
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "transport type must be udp or quic"):
            parse_extended_config(
                "hysteria2://user:pass@example.com:443?type=tcp"
            )

    def test_hysteria2_rejects_non_root_transport_path(self):
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "non-empty transport path"):
            parse_extended_config(
                "hysteria2://user:pass@example.com:443?path=%2Fws"
            )

    def test_hysteria_hop_interval_without_unit_is_normalized_to_seconds(self):
        parsed = parse_extended_config(
            "hysteria2://user:pass@example.com:443?serverPorts=443,8443&hopInterval=10"
        )
        self.assertEqual(
            parsed["config"]["outbounds"][0]["hop_interval"], "10s"
        )

    def test_hysteria_hop_interval_preserves_explicit_duration(self):
        parsed = parse_extended_config(
            "hysteria2://user:pass@example.com:443?serverPorts=443&hopInterval=1m30s"
        )
        self.assertEqual(
            parsed["config"]["outbounds"][0]["hop_interval"], "1m30s"
        )

    def test_hysteria_hop_interval_rejects_invalid_duration(self):
        with self.assertRaisesRegex(ValueError, "hop_interval duration"):
            parse_extended_config(
                "hysteria2://user:pass@example.com:443?serverPorts=443&hopInterval=soon"
            )

    def test_prepare_singbox_config_adds_default_domain_resolver(self):
        source = {
            "outbounds": [{
                "type": "vless", "tag": "proxy",
                "server": "proxy.example.com", "server_port": 443,
            }],
            "route": {"final": "proxy"},
        }
        prepared = prepare_singbox_config(source, 23456)
        resolver = prepared["route"]["default_domain_resolver"]
        self.assertIsInstance(resolver, dict)
        self.assertEqual(resolver["server"], prepared["outbounds"][0]["domain_resolver"])
        self.assertTrue(any(
            server.get("tag") == resolver["server"]
            for server in prepared["dns"]["servers"]
        ))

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

        fixture_path = Path(__file__).parents[1] / "engine" / "fixtures" / "protocol-uris.json"
        fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
        binary = os.environ["SINGBOX_BIN"]
        with tempfile.TemporaryDirectory(prefix="gmvpn-extended-singbox-") as directory:
            for index, fixture in enumerate(fixtures):
                with self.subTest(fixture=fixture["id"]):
                    parsed = parse_extended_config(fixture["uri"])
                    self.assertEqual("sing-box", parsed["engine"])
                    config = prepare_singbox_config(parsed["config"], 23000 + index)
                    path = Path(directory) / f"{index}.json"
                    path.write_text(json.dumps(config))
                    checked = subprocess.run([binary, "check", "-c", str(path)],
                                             capture_output=True, text=True, timeout=25)
                    if checked.returncode:
                        self.fail(f"sing-box rejected {fixture['id']}: {checked.stdout} {checked.stderr}")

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

    def test_prepare_xray_config_rejects_direct_only_outbounds(self):
        source = {
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"},
                {"protocol": "dns", "tag": "dns-out"},
            ]
        }
        with self.assertRaisesRegex(ValueError, "no proxy-capable outbound"):
            prepare_xray_config(source, 23456)

    def test_prepare_xray_config_rejects_duplicate_outbound_tags(self):
        source = {
            "outbounds": [
                {"protocol": "freedom", "tag": "duplicate"},
                {"protocol": "vless", "tag": "duplicate"},
            ]
        }
        with self.assertRaisesRegex(ValueError, "Duplicate Xray outbound tag"):
            prepare_xray_config(source, 23456)

    def test_prepare_singbox_config_adds_proxy_routed_doh_when_dns_is_missing(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "example.com", "server_port": 443}]
        }
        prepared = prepare_singbox_config(source, 23456)
        dns = prepared["dns"]
        self.assertEqual("gm-backend-remote-dns", dns["final"])
        remote = next(server for server in dns["servers"] if server["tag"] == dns["final"])
        self.assertEqual("https", remote["type"])
        self.assertEqual("ipv4_only", dns["strategy"])
        self.assertEqual("1.1.1.1", remote["server"])
        self.assertEqual("proxy", remote["detour"])
        self.assertEqual("cloudflare-dns.com", remote["tls"]["server_name"])
        default_resolver = prepared["route"]["default_domain_resolver"]
        self.assertIsInstance(default_resolver, dict)
        self.assertIn(
            default_resolver["server"],
            {server["tag"] for server in dns["servers"]},
        )
        self.assertEqual("prefer_ipv4", default_resolver["strategy"])

    def test_prepare_singbox_config_migrates_legacy_route_resolver_string(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "example.com"}],
            "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
            "route": {
                "final": "proxy",
                "default_domain_resolver": "local-dns",
            },
        }
        prepared = prepare_singbox_config(source, 23457)
        self.assertEqual(
            {"server": "local-dns", "strategy": "prefer_ipv4"},
            prepared["route"]["default_domain_resolver"],
        )

    def test_prepare_singbox_config_preserves_default_resolver_options(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "example.com"}],
            "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
            "route": {
                "final": "proxy",
                "default_domain_resolver": {
                    "server": "local-dns",
                    "strategy": "prefer_ipv6",
                    "timeout": "2s",
                    "client_subnet": "1.1.1.1",
                },
            },
        }
        prepared = prepare_singbox_config(source, 23458)
        self.assertEqual(
            {
                "server": "local-dns",
                "strategy": "prefer_ipv6",
                "timeout": "2s",
                "client_subnet": "1.1.1.1",
            },
            prepared["route"]["default_domain_resolver"],
        )

    def test_prepare_singbox_config_uses_secure_doh_default_over_plain_udp_dns(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "example.com"}],
            "dns": {"servers": [
                {"type": "udp", "tag": "carrier-dns", "server": "10.0.0.1", "server_port": 53}
            ]},
        }
        prepared = prepare_singbox_config(source, 23456)
        dns = prepared["dns"]
        self.assertNotEqual("carrier-dns", dns["final"])
        primary = next(server for server in dns["servers"] if server["tag"] == dns["final"])
        self.assertEqual("https", primary["type"])
        self.assertEqual("proxy", primary["detour"])
        self.assertTrue(any(server["tag"] == "carrier-dns" for server in dns["servers"]))
        self.assertTrue(any(
            rule.get("action") == "evaluate"
            and rule.get("inbound") == ["gm-backend-socks-in"]
            and rule.get("server") == dns["final"]
            for rule in dns["rules"]
        ))

    def test_prepare_singbox_config_preserves_explicit_dns_final_and_adds_fallback(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "example.com"}],
            "dns": {
                "servers": [{"type": "udp", "tag": "user-dns", "server": "10.0.0.1", "server_port": 53}],
                "final": "user-dns",
            },
        }
        prepared = prepare_singbox_config(source, 23456)
        dns = prepared["dns"]
        self.assertEqual("user-dns", dns["final"])
        fallback = next(server for server in dns["servers"]
                        if server["tag"].startswith("gm-backend-dns-injection-fallback"))
        self.assertEqual("proxy", fallback["detour"])
        self.assertTrue(any(
            rule.get("action") == "evaluate"
            and rule.get("match_response")
            and rule.get("server") == fallback["tag"]
            for rule in dns["rules"]
        ))

    def test_backend_singbox_dns_injection_chain_is_idempotent(self):
        dns = {
            "servers": [{
                "type": "https", "tag": "primary", "server": "1.1.1.1",
                "server_port": 443, "path": "/dns-query", "detour": "proxy",
            }],
            "final": "primary",
        }
        _ensure_probe_singbox_dns(dns, "proxy", "gm-backend-socks-in")
        server_count = len(dns["servers"])
        rule_count = len(dns["rules"])
        _ensure_probe_singbox_dns(dns, "proxy", "gm-backend-socks-in")
        self.assertEqual(server_count, len(dns["servers"]))
        self.assertEqual(rule_count, len(dns["rules"]))

    def test_prepare_xray_config_removes_direct_outbounds_from_balancer_selectors(self):
        source = {
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [
                {"protocol": "vless", "tag": "nodeA"},
                {"protocol": "vmess", "tag": "nodeB"},
                {"protocol": "freedom", "tag": "direct"},
            ],
            "routing": {
                "balancers": [{
                    "tag": "main-policy",
                    "selector": [".*"],
                    "fallbackTag": "direct",
                }],
                "rules": [{
                    "type": "field",
                    "inboundTag": ["tun-in"],
                    "balancerTag": "main-policy",
                }],
            },
        }

        prepared = prepare_xray_config(source, 23456)

        balancer = prepared["routing"]["balancers"][0]
        self.assertEqual(2, len(balancer["selector"]))
        self.assertTrue(all("direct" not in pattern for pattern in balancer["selector"]))
        self.assertEqual("nodeA", balancer["fallbackTag"])
        self.assertEqual("main-policy", prepared["routing"]["rules"][0]["balancerTag"])

    def test_prepare_xray_config_preserves_main_inbound_balancer_for_probe_and_dns(self):
        source = {
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [
                {"protocol": "vless", "tag": "unused-first"},
                {"protocol": "vmess", "tag": "policy-node"},
                {"protocol": "freedom", "tag": "direct"},
            ],
            "routing": {
                "balancers": [{
                    "tag": "main-policy",
                    "selector": ["^policy-node$"],
                    "fallbackTag": "policy-node",
                }],
                "rules": [{
                    "type": "field",
                    "inboundTag": ["tun-in"],
                    "balancerTag": "main-policy",
                }],
            },
        }

        prepared = prepare_xray_config(source, 23456)

        self.assertEqual("main-policy", prepared["routing"]["rules"][0]["balancerTag"])
        self.assertNotIn("outboundTag", prepared["routing"]["rules"][0])
        self.assertTrue(any(
            rule.get("inboundTag") == ["dns-module"] and rule.get("balancerTag") == "main-policy"
            for rule in prepared["routing"]["rules"]
        ))

    def test_prepare_xray_config_adds_proxy_routed_doh_fallback(self):
        source = {"outbounds": [{"protocol": "vless", "tag": "proxy"}]}
        prepared = prepare_xray_config(source, 23456)
        dns = prepared["dns"]
        self.assertEqual("dns-module", dns["tag"])
        self.assertEqual("UseIP", dns["queryStrategy"])
        self.assertEqual("1.1.1.1", dns["hosts"]["cloudflare-dns.com"])
        self.assertEqual("8.8.8.8", dns["hosts"]["dns.google"])
        self.assertEqual(2, len(dns["servers"]))
        self.assertTrue(any(
            rule.get("inboundTag") == ["dns-module"] and rule.get("outboundTag") == "proxy"
            for rule in prepared["routing"]["rules"]
        ))
        self.assertTrue(any(item.get("protocol") == "dns" for item in prepared["outbounds"]))

    def test_prepare_xray_config_adds_proxy_fallback_after_domain_specific_direct_dns_rule(self):
        source = {
            "outbounds": [
                {"protocol": "vless", "tag": "proxy"},
                {"protocol": "freedom", "tag": "direct"},
            ],
            "dns": {"tag": "custom-dns"},
            "routing": {"rules": [
                {
                    "type": "field",
                    "inboundTag": ["custom-dns"],
                    "domain": ["domain:internal.example"],
                    "outboundTag": "direct",
                }
            ]},
        }
        prepared = prepare_xray_config(source, 23456)
        rules = prepared["routing"]["rules"]
        direct_index = next(i for i, rule in enumerate(rules)
                            if rule.get("inboundTag") == ["custom-dns"]
                            and rule.get("outboundTag") == "direct")
        fallback_index = next(i for i, rule in enumerate(rules)
                              if rule.get("inboundTag") == ["custom-dns"]
                              and rule.get("outboundTag") == "proxy"
                              and set(rule).issubset({"type", "inboundTag", "outboundTag", "balancerTag"}))
        self.assertGreater(fallback_index, direct_index)

    def test_prepare_xray_config_preserves_explicit_direct_dns_route(self):
        source = {
            "outbounds": [
                {"protocol": "vless", "tag": "proxy"},
                {"protocol": "freedom", "tag": "direct"},
            ],
            "dns": {"tag": "dns-module"},
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["dns-module"], "outboundTag": "direct"}
            ]},
        }
        prepared = prepare_xray_config(source, 23456)
        self.assertTrue(any(
            rule.get("inboundTag") == ["dns-module"] and rule.get("outboundTag") == "direct"
            for rule in prepared["routing"]["rules"]
        ))

    def test_prepare_xray_config_remaps_stale_dns_alias_to_custom_tag(self):
        source = {
            "outbounds": [
                {"protocol": "vless", "tag": "proxy"},
                {"protocol": "freedom", "tag": "direct"},
            ],
            "dns": {"tag": "custom-dns"},
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["dns-module"], "outboundTag": "direct"}
            ]},
        }
        prepared = prepare_xray_config(source, 23456)
        self.assertTrue(any(
            rule.get("inboundTag") == ["custom-dns"] and rule.get("outboundTag") == "direct"
            for rule in prepared["routing"]["rules"]
        ))

    def test_prepare_xray_config_rejects_dns_tag_collision_with_imported_inbound(self):
        source = {
            "inbounds": [{"tag": "custom-dns", "protocol": "socks"}],
            "outbounds": [{"protocol": "vless", "tag": "proxy"}],
            "dns": {"tag": "custom-dns"},
        }
        with self.assertRaisesRegex(ValueError, "conflicts with imported inbound"):
            prepare_xray_config(source, 23456)

    def test_prepare_xray_config_renames_dns_tag_that_collides_with_socks_inbound(self):
        source = {
            "outbounds": [{"protocol": "vless", "tag": "proxy"}],
            "dns": {"tag": "gm-backend-socks-in"},
        }
        prepared = prepare_xray_config(source, 23456)
        self.assertEqual("gm-backend-dns-module", prepared["dns"]["tag"])

    def test_prepare_xray_config_remaps_old_inbounds_but_preserves_dns_inbound(self):
        source = {
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "vless", "tag": "proxy"},
            ],
            "dns": {"tag": "dns-module"},
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["tun", "dns-module"], "outboundTag": "direct"},
            ]},
            "inbounds": [{"tag": "tun", "protocol": "tun"}],
        }
        prepared = prepare_xray_config(source, 23456)
        rules = prepared["routing"]["rules"]
        self.assertEqual(["gm-backend-socks-in"], rules[0]["inboundTag"])
        self.assertEqual(["gm-backend-socks-in", "dns-module"], rules[1]["inboundTag"])
        self.assertEqual("proxy", rules[0]["outboundTag"])
        self.assertEqual("dns-module", prepared["dns"]["tag"])

    def test_prepare_singbox_config_prefers_declared_route_final(self):
        source = {
            "outbounds": [
                {"type": "vless", "tag": "unused-first", "server": "first.example", "server_port": 443},
                {"type": "urltest", "tag": "selected-group", "outbounds": ["second-node"]},
                {"type": "vless", "tag": "second-node", "server": "second.example", "server_port": 443},
            ],
            "route": {"final": "selected-group"},
        }

        prepared = prepare_singbox_config(source, 23456)

        self.assertEqual("selected-group", prepared["route"]["rules"][0]["outbound"])
        self.assertEqual("selected-group", prepared["route"]["final"])

    def test_prepare_singbox_config_adds_injection_fallback_to_existing_dns_catchall(self):
        source = {
            "inbounds": [{"type": "tun", "tag": "tun-in"}],
            "outbounds": [
                {"type": "vless", "tag": "proxy", "server": "proxy.example.com", "server_port": 443},
            ],
            "dns": {
                "servers": [
                    {"type": "udp", "tag": "user-primary", "server": "9.9.9.9", "server_port": 53},
                    {"type": "https", "tag": "remote", "server": "1.1.1.1", "server_port": 443,
                     "path": "/dns-query", "tls": {"enabled": True}},
                ],
                "final": "remote",
                "rules": [
                    {"domain_suffix": ["internal.example"], "action": "route", "server": "user-primary"},
                    {"inbound": ["tun-in"], "action": "route", "server": "user-primary"},
                ],
            },
            "route": {"final": "proxy"},
        }

        prepared = prepare_singbox_config(source, 23456)
        rules = prepared["dns"]["rules"]
        split_index = next(i for i, rule in enumerate(rules)
                           if rule.get("domain_suffix") == ["internal.example"])
        primary_index = next(i for i, rule in enumerate(rules)
                             if rule.get("action") == "evaluate"
                             and rule.get("server") == "user-primary"
                             and not rule.get("match_response"))
        self.assertLess(split_index, primary_index)
        self.assertTrue(any(
            rule.get("action") == "evaluate"
            and str(rule.get("server", "")).startswith("gm-backend-dns-injection-fallback")
            and rule.get("match_response")
            for rule in rules
        ))

    def test_prepare_singbox_config_avoids_socks_inbound_tag_collision(self):
        source = {
            "outbounds": [
                {"type": "vless", "tag": "proxy", "server": "proxy.example.com", "server_port": 443},
                {"type": "vless", "tag": "gm-backend-socks-in", "server": "other.example.com", "server_port": 443},
            ],
        }

        prepared = prepare_singbox_config(source, 23456)

        self.assertEqual("gm-backend-socks-in-2", prepared["inbounds"][0]["tag"])
        self.assertEqual(
            ["gm-backend-socks-in-2"],
            prepared["route"]["rules"][0]["inbound"],
        )

    def test_prepare_singbox_config_remaps_route_and_dns_inbound_matchers(self):
        source = {
            "inbounds": [{"type": "tun", "tag": "tun-in"}],
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "proxy.example.com", "server_port": 443}],
            "route": {
                "final": "proxy",
                "rules": [{"inbound": ["tun-in"], "action": "route", "outbound": "proxy"}],
            },
            "dns": {
                "servers": [{"type": "https", "tag": "remote", "server": "1.1.1.1", "server_port": 443}],
                "final": "remote",
                "rules": [{"inbound": ["tun-in"], "action": "route", "server": "remote"}],
            },
        }

        prepared = prepare_singbox_config(source, 23456)

        self.assertEqual(["gm-backend-socks-in"], prepared["route"]["rules"][1]["inbound"])
        dns_rule = next(rule for rule in prepared["dns"]["rules"]
                        if rule.get("action") == "evaluate" and rule.get("server") == "remote"
                        and not rule.get("match_response"))
        self.assertEqual(["gm-backend-socks-in"], dns_rule["inbound"])

    def test_prepare_singbox_config_removes_legacy_per_rule_dns_strategy(self):
        source = {
            "outbounds": [{"type": "vless", "tag": "proxy", "server": "proxy.example.com", "server_port": 443}],
            "dns": {
                "servers": [{"type": "https", "tag": "remote", "server": "1.1.1.1", "server_port": 443}],
                "final": "remote",
                "rules": [{"domain_suffix": ["internal.example"], "action": "route",
                           "server": "remote", "strategy": "ipv4_only"}],
            },
        }

        prepared = prepare_singbox_config(source, 23456)

        split_rule = next(rule for rule in prepared["dns"]["rules"]
                          if rule.get("domain_suffix") == ["internal.example"])
        self.assertNotIn("strategy", split_rule)
        self.assertEqual("remote", split_rule["server"])

    def test_prepare_singbox_config_moves_selector_default_off_direct(self):
        source = {
            "outbounds": [
                {"type": "selector", "tag": "auto", "outbounds": ["direct", "proxy"], "default": "direct"},
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "proxy", "server": "example.com", "server_port": 443},
            ],
            "route": {"final": "direct"},
        }
        prepared = prepare_singbox_config(source, 23456)
        group = next(item for item in prepared["outbounds"] if item["tag"] == "auto")
        self.assertEqual("proxy", group["default"])
        self.assertEqual("auto", prepared["route"]["final"])
        self.assertEqual("auto", prepared["route"]["rules"][0]["outbound"])

    def test_prepare_singbox_config_urltest_excludes_direct_members(self):
        source = {
            "outbounds": [
                {"type": "urltest", "tag": "auto", "outbounds": ["direct", "proxy"]},
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "proxy", "server": "example.com", "server_port": 443},
            ]
        }
        prepared = prepare_singbox_config(source, 23456)
        group = next(item for item in prepared["outbounds"] if item["tag"] == "auto")
        self.assertEqual(["proxy"], group["outbounds"])
        self.assertEqual("auto", prepared["route"]["rules"][0]["outbound"])

    def test_prepare_singbox_config_rejects_urltest_without_proxy_member(self):
        source = {
            "outbounds": [
                {"type": "urltest", "tag": "auto", "outbounds": ["direct"]},
                {"type": "direct", "tag": "direct"},
            ]
        }
        with self.assertRaisesRegex(ValueError, "no proxy-capable members"):
            prepare_singbox_config(source, 23456)

    def test_prepare_singbox_config_rejects_duplicate_outbound_tags(self):
        source = {"outbounds": [
            {"type": "direct", "tag": "same"},
            {"type": "vless", "tag": "same"},
        ]}
        with self.assertRaisesRegex(ValueError, "Duplicate sing-box outbound tag"):
            prepare_singbox_config(source, 23456)

    def test_prepare_singbox_config_rejects_endpoint_tag_collision(self):
        source = {
            "outbounds": [{"type": "direct", "tag": "same"}],
            "endpoints": [{"type": "wireguard", "tag": "same", "peers": []}],
        }
        with self.assertRaisesRegex(ValueError, "Duplicate/colliding sing-box endpoint tag"):
            prepare_singbox_config(source, 23456)

    def test_native_json_and_yaml_reject_mixed_engine_outbound_arrays(self):
        import json
        mixed_json = json.dumps({
            "outbounds": [
                {"type": "vless", "tag": "singbox"},
                {"protocol": "vless", "tag": "xray", "settings": {}},
            ]
        })
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "mixes sing-box and Xray"):
            parse_extended_config(mixed_json)

        mixed_yaml = """- type: socks
  tag: singbox
- protocol: vless
  tag: xray
  settings: {}
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "mixes sing-box and Xray"):
            parse_extended_config(mixed_yaml)

        mixed_single = json.dumps({
            "outbounds": [{"type": "vless", "protocol": "vless", "tag": "ambiguous"}]
        })
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "mixes sing-box type and Xray protocol"):
            parse_extended_config(mixed_single)

    def test_unknown_scheme_is_not_claimed(self):
        self.assertIsNone(parse_extended_config("unknown://user@example.com:443"))



    def test_clash_yaml_rejects_unmapped_policy_sections(self):
        base = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
"""
        sections = {
            "dns": "dns:\n  enable: true\n",
            "tun": "tun:\n  enable: true\n",
            "listeners": "listeners:\n  - name: inbound\n    type: socks\n",
            "rule-providers": "rule-providers:\n  ads:\n    type: http\n",
            "proxy-providers": "proxy-providers:\n  nodes:\n    type: http\n",
            "script": "script:\n  shortcuts: {}\n",
            "sub-rules": "sub-rules:\n  ads: []\n",
        }
        for _name, section in sections.items():
            with self.subTest(section=_name):
                with self.assertRaises(UnsupportedConfigFormatError):
                    parse_extended_config(base + section)

    def test_clash_yaml_supports_multiple_nested_selectors_and_common_rules(self):
        multiple = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
proxy-groups:
  - name: base
    type: select
    proxies: [node]
  - name: GLOBAL
    type: select
    proxies: [base, DIRECT]
rules:
  - DOMAIN-SUFFIX,example.com,base
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - MATCH,GLOBAL
"""
        parsed = parse_extended_config(multiple)
        self.assertEqual("sing-box", parsed["engine"])
        config = parsed["config"]
        groups = [item for item in config["outbounds"] if item.get("type") == "selector"]
        self.assertEqual(2, len(groups))
        self.assertEqual(["clash-0"], groups[0]["outbounds"])
        self.assertEqual(["gm-backend-clash-group-0", "gm-backend-clash-direct"], groups[1]["outbounds"])
        self.assertEqual("gm-backend-clash-group-1", config["route"]["final"])
        self.assertEqual("domain_suffix", next(iter(config["route"]["rules"][0].keys() - {"action", "outbound"})))
        self.assertEqual("ip_cidr", next(iter(config["route"]["rules"][1].keys() - {"action", "outbound"})))
        self.assertTrue(any(item.get("type") == "direct" for item in config["outbounds"]))

    def test_clash_yaml_rejects_unsupported_group_types_and_rule_types(self):
        fallback = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
proxy-groups:
  - name: auto
    type: fallback
    proxies: [node]
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "proxy-group type"):
            parse_extended_config(fallback)

        unsupported_rule = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
rules:
  - GEOIP,CN,DIRECT
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "Unsupported Clash rule type"):
            parse_extended_config(unsupported_rule)

        reject_drop = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
rules:
  - MATCH,REJECT-DROP
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "unresolved members"):
            parse_extended_config(reject_drop)

    def test_clash_yaml_rejects_cyclic_or_ambiguous_selector_graphs(self):
        cyclic = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
proxy-groups:
  - name: first
    type: select
    proxies: [second]
  - name: second
    type: select
    proxies: [first]
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "cycle detected"):
            parse_extended_config(cyclic)

        ambiguous = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
proxy-groups:
  - name: first
    type: select
    proxies: [node]
  - name: second
    type: select
    proxies: [node]
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "one rooted selector graph"):
            parse_extended_config(ambiguous)

    def test_clash_yaml_rejects_wrong_empty_container_types(self):
        base = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
"""
        for suffix, message in (
            ("proxy-groups: {}\n", "proxy-groups must be a list"),
            ("rules: {}\n", "rules must be a list"),
        ):
            with self.subTest(suffix=suffix):
                with self.assertRaisesRegex(UnsupportedConfigFormatError, message):
                    parse_extended_config(base + suffix)

    def test_clash_yaml_rejects_unresolved_group_members(self):
        raw = """proxies:
  - name: node
    type: socks5
    server: example.com
    port: 1080
proxy-groups:
  - name: selected
    type: select
    proxies: [node, missing-node]
"""
        with self.assertRaisesRegex(UnsupportedConfigFormatError, "unresolved members"):
            parse_extended_config(raw)

if __name__ == "__main__":
    unittest.main()
