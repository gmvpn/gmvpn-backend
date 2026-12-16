import asyncio
import time
import io
import base64
import json
import unittest
import requests
import warnings
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

from telethon.tl.types import MessageEntityBold, MessageEntityPre

from app.config import DEFAULT_CHANNELS
from app.db import Database
from app.config_links import CONFIG_REGEX, canonical_protocol, normalize_config_link
from app.publisher import PUBLISHED_CONFIG_NAME, TelegramPublisher
from app.tester import (
    ConfigTester,
    DNSResolutionError,
    DirectInternetMonitor,
    UnsupportedCoreProtocolError,
)
from app.config_parser import _decode_base64 as decode_parser_base64, parse_config



class DatabaseCanonicalHashTests(unittest.TestCase):
    def test_semantic_duplicate_returns_canonical_hash(self):
        database = Database(None)
        canonical_hash = "canonical-link-hash"
        cursor = SimpleNamespace(
            execute=lambda *_args, **_kwargs: None,
            fetchone=lambda: (canonical_hash,),
        )

        with patch("app.db.calculate_dedup_hash", return_value="same-semantic-config"):
            result = database._upsert_config_cursor(
                cursor,
                "vless://different-remark@example.com:443?security=tls",
                "vless",
                "fixture",
                1,
                None,
            )

        self.assertEqual(result, canonical_hash)

    def test_exact_insert_returns_input_link_hash(self):
        database = Database(None)
        cursor = SimpleNamespace(execute=lambda *_args, **_kwargs: None)
        link = "vless://uuid@example.com:443?security=tls"

        with patch("app.db.calculate_dedup_hash", return_value=None):
            result = database._upsert_config_cursor(
                cursor, link, "vless", "fixture", 1, None
            )

        self.assertEqual(result, database.hash_link(link))

    def test_insert_or_update_propagates_canonical_hash(self):
        database = Database(None)
        with patch.object(database, "connect") as connect, patch.object(
            database, "_upsert_config_cursor", return_value="canonical-hash"
        ) as upsert:
            result = database.insert_or_update_config(
                "vless://uuid@example.com:443?security=tls",
                "vless",
                "fixture",
                1,
                None,
            )

        self.assertEqual(result, "canonical-hash")
        upsert.assert_called_once()


class ConfigPipelineTests(unittest.TestCase):
    def setUp(self):
        # Unit tests must not depend on the runner machine having public internet.
        with patch.dict("os.environ", {"DISABLE_DIRECT_INTERNET_MONITOR": "1"}):
            self.tester = ConfigTester(None)

    def test_direct_monitor_uses_second_independent_endpoint_as_fallback(self):
        class FakeResponse:
            def __init__(self, status):
                self.status_code = status

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class FakeSession:
            trust_env = True

            def __init__(self):
                self.statuses = [503, 204]
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResponse(self.statuses.pop(0))

            def close(self):
                pass

        monitor = DirectInternetMonitor.__new__(DirectInternetMonitor)
        monitor._stop_event = SimpleNamespace(is_set=lambda: False)
        session = FakeSession()
        with patch("app.tester.requests.Session", return_value=session):
            self.assertTrue(monitor._measure())

        self.assertFalse(session.trust_env)
        self.assertEqual(len(session.calls), 2)
        self.assertEqual(
            [call[0] for call in session.calls],
            list(DirectInternetMonitor.CHECK_URLS),
        )
        self.assertTrue(all(call[1]["timeout"] == (3, 4) for call in session.calls))

    def test_direct_monitor_declares_offline_only_after_both_endpoints_fail(self):
        class FakeResponse:
            status_code = 503

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class FakeSession:
            trust_env = True

            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append(url)
                return FakeResponse()

            def close(self):
                pass

        monitor = DirectInternetMonitor.__new__(DirectInternetMonitor)
        monitor._stop_event = SimpleNamespace(is_set=lambda: False)
        session = FakeSession()
        with patch("app.tester.requests.Session", return_value=session):
            self.assertFalse(monitor._measure())

        self.assertEqual(session.calls, list(DirectInternetMonitor.CHECK_URLS))

    def test_scraper_link_strips_message_punctuation(self):
        text = (
            "(vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=tls&type=ws&path=%252Fws&host=edge.example)."
        )
        match = CONFIG_REGEX.search(text)
        self.assertIsNotNone(match)
        link = normalize_config_link(match.group())
        self.assertTrue(link.endswith("host=edge.example"))

    def test_v2ray_configs_pool_is_disabled_by_default(self):
        self.assertNotIn("v2ray_configs_pool", DEFAULT_CHANNELS)

    def test_hysteria2_without_auth_is_valid_and_builds_xray_outbound(self):
        link = "hysteria2://example.com:443?sni=front.example"
        parsed = parse_config(link)
        self.assertEqual(parsed["protocol"], "hysteria2")
        self.assertEqual(parsed["auth"], "")
        outbound = self.tester._build_xray_outbound(link)
        self.assertEqual(outbound["protocol"], "hysteria")
        self.assertEqual(outbound["settings"]["version"], 2)
        self.assertEqual(outbound["settings"]["address"], "example.com")
        self.assertEqual(outbound["streamSettings"]["network"], "hysteria")
        self.assertEqual(outbound["streamSettings"]["security"], "tls")
        self.assertEqual(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "front.example",
        )

    def test_hysteria2_xray_preserves_tls_extensions(self):
        pcs = "ab" * 32
        link = (
            "hy2://secret@example.com:443?sni=front.example&fp=chrome"
            "&alpn=h3&ech=aGVsbG8%3D&pcs=" + pcs + "&vcn=front.example"
        )
        outbound = self.tester._build_xray_outbound(link)
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["serverName"], "front.example")
        self.assertEqual(tls["fingerprint"], "chrome")
        self.assertEqual(tls["alpn"], ["h3"])
        self.assertEqual(tls["echConfigList"], "aGVsbG8=")
        self.assertEqual(tls["pinnedPeerCertSha256"], pcs)
        self.assertEqual(tls["verifyPeerCertByName"], "front.example")

    def test_hysteria2_insecure_tls_option_is_preserved_by_singbox(self):
        from gm_engine.singbox import normalize_legacy_identity, render_outbound

        identity = parse_config("hy2://secret@example.com:443?insecure=true")
        descriptor = normalize_legacy_identity(identity)
        outbound = render_outbound(descriptor)
        self.assertTrue(outbound["tls"]["insecure"])

    def test_hysteria2_uses_xray_when_xray_is_selected(self):
        self.tester.test_core = "xray"
        link = "hy2://secret@example.com:443?sni=front.example"
        outbound = self.tester._build_xray_outbound(link)
        self.assertEqual(outbound["protocol"], "hysteria")
        self.assertEqual(
            outbound["streamSettings"]["hysteriaSettings"]["auth"],
            "secret",
        )

    def test_trojan_without_security_defaults_to_tls_in_xray(self):
        outbound = self.tester._build_xray_outbound(
            "trojan://secret@example.com:443"
        )
        self.assertEqual(outbound["streamSettings"]["security"], "tls")
        self.assertEqual(
            outbound["streamSettings"]["tlsSettings"]["serverName"],
            "example.com",
        )

    def test_vless_and_trojan_network_alias_is_used_by_xray(self):
        links = (
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=tls&network=ws&path=%2Fvless&host=edge.example",
            "trojan://secret@example.com:443?network=ws&path=%2Ftrojan",
        )
        vless, trojan = [
            self.tester._build_xray_outbound(link) for link in links
        ]
        self.assertEqual(vless["streamSettings"]["network"], "ws")
        self.assertEqual(
            vless["streamSettings"]["wsSettings"]["path"], "/vless"
        )
        self.assertEqual(trojan["streamSettings"]["network"], "ws")
        self.assertEqual(
            trojan["streamSettings"]["wsSettings"]["path"], "/trojan"
        )
        self.assertEqual(trojan["streamSettings"]["security"], "tls")

    @staticmethod
    def _vmess_link_for_xray(**values):
        config = {
            "add": "example.com",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
        }
        config.update(values)
        payload = base64.urlsafe_b64encode(
            json.dumps(config).encode()
        ).decode().rstrip("=")
        return f"vmess://{payload}"

    def test_legacy_vmess_nonzero_alter_id_is_inconclusive_like_android(self):
        link = self._vmess_link_for_xray(aid=1)
        with self.assertRaisesRegex(
            UnsupportedCoreProtocolError,
            "alterId=1",
        ):
            self.tester._build_xray_outbound(link)

        result = self.tester.test_link(link)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("alterid=1", result["details"].lower())

    def test_vmess_grpc_authority_and_mode_reach_xray(self):
        outbound = self.tester._build_xray_outbound(
            self._vmess_link_for_xray(
                net="grpc",
                serviceName="grpc-service",
                authority="authority.example",
                mode="multi",
            )
        )
        grpc = outbound["streamSettings"]["grpcSettings"]
        self.assertEqual(grpc["serviceName"], "grpc-service")
        self.assertEqual(grpc["authority"], "authority.example")
        self.assertTrue(grpc["multiMode"])

    def test_vmess_xhttp_mode_reaches_xray(self):
        outbound = self.tester._build_xray_outbound(
            self._vmess_link_for_xray(
                net="xhttp",
                path="/xhttp",
                mode="stream-up",
            )
        )
        xhttp = outbound["streamSettings"]["xhttpSettings"]
        self.assertEqual(xhttp["path"], "/xhttp")
        self.assertEqual(xhttp["mode"], "stream-up")

    def test_vmess_kcp_seed_and_header_type_reach_xray(self):
        outbound = self.tester._build_xray_outbound(
            self._vmess_link_for_xray(
                net="kcp",
                seed="kcp-seed",
                headerType="wechat-video",
            )
        )
        kcp = outbound["streamSettings"]["kcpSettings"]
        self.assertEqual(kcp["seed"], "kcp-seed")
        self.assertEqual(kcp["header"]["type"], "wechat-video")

    def test_vmess_tcp_http_header_type_reaches_xray_raw_settings(self):
        outbound = self.tester._build_xray_outbound(
            self._vmess_link_for_xray(net="tcp", headerType="http")
        )
        self.assertEqual(
            outbound["streamSettings"]["rawSettings"],
            {"header": {"type": "http"}},
        )

    def test_vless_reality_spider_x_and_current_password_field(self):
        outbound = self.tester._build_xray_outbound(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=reality&pbk=public-key&sid=abcd&spx=%2Fprobe%3Fp%3D1"
        )
        reality = outbound["streamSettings"]["realitySettings"]
        self.assertEqual(reality["password"], "public-key")
        self.assertEqual(reality["spiderX"], "/probe?p=1")
        self.assertEqual(reality["shortId"], "abcd")
        self.assertNotIn("publicKey", reality)

    def test_xray_rejects_removed_legacy_http2_transport(self):
        with self.assertRaisesRegex(
            UnsupportedCoreProtocolError, "Legacy HTTP/2 transport"
        ):
            self.tester._build_xray_outbound(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443"
                "?security=tls&type=h2"
            )

    def test_hysteria2_salamander_uses_xray_finalmask_field(self):
        outbound = self.tester._build_xray_outbound(
            "hy2://secret@example.com:443?obfs=salamander&obfs-password=strong-password"
        )
        finalmask = outbound["streamSettings"]["finalmask"]
        self.assertEqual(
            finalmask["udp"][0]["type"], "salamander"
        )
        self.assertEqual(
            finalmask["udp"][0]["settings"]["password"], "strong-password"
        )
        self.assertNotIn("finalMask", outbound["streamSettings"])

    def test_hysteria2_preserves_congestion_and_bandwidth_options(self):
        outbound = self.tester._build_xray_outbound(
            "hy2://secret@example.com:443?congestion=force-brutal"
            "&up=80%20mbps&down=120%20mbps"
        )
        quic = outbound["streamSettings"]["finalmask"]["quicParams"]
        self.assertEqual(quic["congestion"], "force-brutal")
        self.assertEqual(quic["brutalUp"], "80 mbps")
        self.assertEqual(quic["brutalDown"], "120 mbps")

    def test_hysteria2_without_auth_is_valid(self):
        parsed = parse_config("hysteria2://example.com:443?sni=example.com")
        self.assertEqual(parsed["protocol"], "hysteria2")
        self.assertEqual(parsed["auth"], "")

    def test_unsupported_singbox_transport_is_inconclusive(self):
        self.tester.test_core = "xray"
        result = self.tester.test_link(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=tls&type=quic"
        )
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("unsupported_feature: transport", result["details"].lower())

    def test_unsupported_ssr_is_inconclusive_not_fail(self):
        result = self.tester.test_link(
            "ssr://" + base64.b64encode(
                b"example.com:443:origin:aes-128-gcm:plain:cGFzcw=="
            ).decode()
        )
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("not supported", result["details"].lower())

    def test_hysteria2_short_scheme_is_collected_canonically(self):
        link = "hy2://secret@example.com:443?sni=example.com"
        match = CONFIG_REGEX.search(link)
        self.assertIsNotNone(match)
        self.assertEqual(canonical_protocol(match.group()), "hysteria2")
        outbound = self.tester._build_xray_outbound(match.group())
        self.assertEqual(outbound["protocol"], "hysteria")
        self.assertEqual(outbound["settings"]["version"], 2)

    def test_vless_ws_path_is_not_decoded_twice(self):
        outbound = self.tester._build_xray_outbound(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=none&type=ws&path=%252Fws&host=edge.example"
        )
        transport = outbound["streamSettings"]["wsSettings"]
        self.assertEqual(transport["path"], "%2Fws")
        self.assertEqual(transport["headers"]["Host"], "edge.example")

    def test_vmess_tls_options_are_preserved(self):
        config = {
            "add": "example.com",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "tls": "tls",
            "fp": "Chrome",
            "alpn": "h2,http/1.1",
            "allowInsecure": "1",
            "net": "ws",
            "path": "%2Fws",
            "host": "edge.example",
            "sni": "sni.example",
        }
        payload = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        outbound = self.tester._build_xray_outbound(f"vmess://{payload}")
        tls = outbound["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["serverName"], "sni.example")
        self.assertEqual(tls["fingerprint"], "chrome")
        self.assertEqual(tls["alpn"], ["h2", "http/1.1"])
        self.assertNotIn("allowInsecure", tls)
        self.assertEqual(outbound["streamSettings"]["wsSettings"]["path"], "%2Fws")

    def test_publisher_changes_share_link_remark_only(self):
        original = "vless://uuid@example.com:443?security=tls&type=ws&path=%2Fws#old"
        named = TelegramPublisher.named_link(original)
        self.assertIn("uuid@example.com:443?security=tls&type=ws&path=%2Fws", named)
        self.assertTrue(named.endswith("#%40Gmconfig%20%DA%A9%D8%A7%D9%86%D9%81%DB%8C%DA%AF%20%D8%B1%D8%A7%DB%8C%DA%AF%D8%A7%D9%86"))
        self.assertEqual(original, "vless://uuid@example.com:443?security=tls&type=ws&path=%2Fws#old")

    def test_publisher_sets_vmess_ps_without_changing_endpoint(self):
        config = {
            "add": "example.com",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "ps": "old",
        }
        payload = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        named = TelegramPublisher.named_link(f"vmess://{payload}")
        encoded = named.split("://", 1)[1]
        decoded = json.loads(base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4)))
        self.assertEqual(decoded["ps"], PUBLISHED_CONFIG_NAME)
        self.assertEqual(decoded["add"], "example.com")
        self.assertEqual(decoded["port"], "443")

    def test_publisher_formats_readable_protocol_sections(self):
        links = [
            "vless://uuid@example.com:443?security=tls",
            "trojan://password@example.com:443?sni=example.com",
        ]
        chunks = TelegramPublisher(None, None, None)._format_chunks(links)
        self.assertEqual(len(chunks), 1)
        message, entities = TelegramPublisher._format_post_entities(chunks[0])
        self.assertIn("✅ کانفیگ‌های سالم و تست‌شده", message)
        self.assertIn("📦 تعداد: 2", message)
        pre_entities = [entity for entity in entities if isinstance(entity, MessageEntityPre)]
        self.assertEqual(len(pre_entities), 1)
        self.assertTrue(any(isinstance(entity, MessageEntityBold) for entity in entities))
        utf16_message = message.encode("utf-16-le")
        config_block = utf16_message[
            pre_entities[0].offset * 2:(pre_entities[0].offset + pre_entities[0].length) * 2
        ].decode("utf-16-le")
        self.assertIn("vless://uuid@example.com:443?security=tls", config_block)
        self.assertIn("trojan://password@example.com:443?sni=example.com", config_block)
        self.assertIn("📡 @Gmconfig", message)
        self.assertNotIn("📣 @Gmconfig | کانفیگ رایگان", message)
        self.assertEqual(TelegramPublisher._telegram_text_length(message), len(message.encode("utf-16-le")) // 2)

    def test_publisher_sends_pre_entity_without_modifying_urls(self):
        links = [
            "vless://uuid@example.com:443?security=tls&type=ws&path=%2Fws",
            "trojan://password@example.com:443?sni=example.com",
        ]
        sent = []
        marked = []

        class FakeClient:
            async def start(self):
                pass

            async def send_message(self, entity, message, **kwargs):
                sent.append((message, kwargs))

            async def disconnect(self):
                pass

        class FakeDatabase:
            def mark_configs_published(self, originals):
                marked.extend(originals)

        publisher = TelegramPublisher(
            SimpleNamespace(
                telegram_session="fixture",
                telegram_api_id=1,
                telegram_api_hash="fixture",
                publish_channel="@fixture",
            ),
            FakeDatabase(),
            None,
        )
        with patch.object(publisher, "_client", return_value=FakeClient()):
            self.assertEqual(asyncio.run(publisher.publish_batch(links)), 2)

        message, kwargs = sent[0]
        pre_entities = [entity for entity in kwargs["formatting_entities"] if isinstance(entity, MessageEntityPre)]
        self.assertEqual(len(pre_entities), 1)
        start = pre_entities[0].offset * 2
        end = (pre_entities[0].offset + pre_entities[0].length) * 2
        config_block = message.encode("utf-16-le")[start:end].decode("utf-16-le")
        for link in links:
            self.assertIn(link, config_block)
        self.assertIsNone(kwargs["parse_mode"])
        self.assertEqual(marked, links)

    def test_publisher_chunks_below_telegram_utf16_limit(self):
        publisher = TelegramPublisher(None, None, None)
        publisher.max_message_chars = 500
        links = [f"vless://uuid-{index}@example.com:443?security=tls" for index in range(20)]
        chunks = publisher._format_chunks(links)
        self.assertGreater(len(chunks), 1)
        self.assertEqual(sum(len(chunk) for chunk in chunks), len(links))
        for chunk in chunks:
            message = publisher._format_post(chunk)
            self.assertLessEqual(publisher._telegram_text_length(message), publisher.max_message_chars)

    def test_config_test_logs_include_full_link_and_diagnostic_fields(self):
        link = "vless://test-uuid@example.com:443?security=tls&sni=example.com"
        output = io.StringIO()

        with patch.object(self.tester, "_probe_through_proxy", return_value={
            "status": "pass",
            "latency_ms": 100,
            "details": "fixture",
        }), redirect_stdout(output):
            self.tester.test_link(link)

        self.assertEqual(
            output.getvalue().strip(),
            (
                f"CONFIG TEST | {link} | STAGE=ALL | RESULT=PASS "
                "| PROBE_LATENCY=None | SPEED=None | DETAILS=fixture"
            ),
        )

    def test_invalid_configs_and_tester_errors_are_distinguished(self):
        with patch.object(self.tester, "_probe_through_proxy", side_effect=ValueError("unsupported fixture")):
            self.assertEqual(self.tester.test_link("vless://uuid@example.com:443?security=tls")["status"], "fail")
        with patch.object(self.tester, "_probe_through_proxy", side_effect=FileNotFoundError("Xray binary missing")):
            self.assertEqual(self.tester.test_link("vless://uuid@example.com:443?security=tls")["status"], "inconclusive")

    def test_unexpected_http_403_is_preserved_without_protocol_assumption(self):
        with patch.object(
            self.tester,
            "_probe_through_proxy",
            side_effect=RuntimeError("ERROR unexpected HTTP response status: 403"),
        ):
            result = self.tester.test_link(
                "vless://uuid@example.com:443?security=tls&type=ws"
            )

        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("HTTP response status: 403", result["details"])
        self.assertNotIn("VLESS", result["details"])

    def test_singbox_config_rejection_is_inconclusive_before_dns_resolution(self):
        callback = Mock()
        config = {
            "inbounds": [{"port": 1080}],
            "outbounds": [{"protocol": "vless"}],
        }
        rejected = SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="invalid sing-box outbound",
        )

        with patch("app.tester.os.path.isfile", return_value=True), patch(
            "app.tester.subprocess.run", return_value=rejected
        ) as run, patch("app.tester.subprocess.Popen") as popen:
            result = self.tester._run_core_probe(
                "sing-box",
                "sing-box",
                config,
                time.perf_counter(),
                "xray-reject-before-dns",
                after_config_check=callback,
            )

        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("rejected config", result["details"].lower())
        self.assertEqual(run.call_args.args[0][:2], ["sing-box", "check"])
        callback.assert_not_called()
        popen.assert_not_called()

    def test_dns_resolution_callback_runs_only_after_singbox_accepts_config(self):
        callback = Mock(
            side_effect=RuntimeError("DNS stage reached after sing-box validation")
        )
        config = {
            "inbounds": [{"port": 1080}],
            "outbounds": [{"protocol": "vless"}],
        }
        accepted = SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch("app.tester.os.path.isfile", return_value=True), patch(
            "app.tester.subprocess.run", return_value=accepted
        ) as run, patch("app.tester.subprocess.Popen") as popen:
            with self.assertRaisesRegex(RuntimeError, "DNS stage reached"):
                self.tester._run_core_probe(
                    "sing-box",
                    "sing-box",
                    config,
                    time.perf_counter(),
                    "xray-accepted-before-dns",
                    after_config_check=callback,
                )

        self.assertEqual(run.call_args.args[0][:2], ["sing-box", "check"])
        callback.assert_called_once()
        popen.assert_not_called()

    def test_core_timeouts_are_configurable(self):
        with patch.dict("os.environ", {
            "CORE_CHECK_TIMEOUT": "45",
            "CORE_STARTUP_TIMEOUT": "40",
        }):
            tester = ConfigTester(None)

        self.assertEqual(tester.check_timeout, 45)
        self.assertEqual(tester.startup_timeout, 40)


    def test_download_connect_timeout_does_not_inherit_probe_timeout(self):
        with patch.dict("os.environ", {
            "PROXY_TEST_TIMEOUT": "12",
        }, clear=True):
            tester = ConfigTester(None)

        self.assertEqual(tester.timeout, 12)
        self.assertEqual(tester.download_connect_timeout, 5)
        self.assertEqual(tester.download_ttfb_timeout, 5)
        self.assertEqual(tester.download_read_timeout, 5)

    def test_proxy_download_timeouts_are_independently_configurable(self):
        with patch.dict("os.environ", {
            "PROXY_TEST_TIMEOUT": "11",
            "PROXY_DOWNLOAD_CONNECT_TIMEOUT": "4",
            "PROXY_DOWNLOAD_TTFB_TIMEOUT": "7",
            "PROXY_DOWNLOAD_READ_TIMEOUT": "19",
        }):
            tester = ConfigTester(None)

        self.assertEqual(tester.download_connect_timeout, 4)
        self.assertEqual(tester.download_ttfb_timeout, 7)
        self.assertEqual(tester.download_read_timeout, 19)

    def test_proxy_download_timeout_error_identifies_ttfb_phase(self):
        with patch(
            "app.tester.requests.get",
            side_effect=requests.exceptions.ReadTimeout("header wait expired"),
        ):
            passed, speed, details = self.tester._download_once_through_proxy(
                1080,
                "https://download.example/test",
            )

        self.assertFalse(passed)
        self.assertIn("during ttfb", details.lower())
        self.assertIn("ReadTimeout", details)
        self.assertIn("TTFB=not-received", details)
        self.assertIn(f"ttfb_timeout={self.tester.download_ttfb_timeout:.2f}s", details)

    def test_proxy_download_timeout_error_identifies_body_phase(self):
        class FakeSocket:
            def settimeout(self, _timeout):
                pass

        class FakeRaw:
            def __init__(self):
                self._fp = SimpleNamespace(
                    fp=SimpleNamespace(
                        raw=SimpleNamespace(_sock=FakeSocket())
                    )
                )

        class FakeResponse:
            raw = FakeRaw()

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def raise_for_status(self):
                return None

            def iter_content(self, chunk_size):
                yield b"x" * 1024
                raise requests.exceptions.ReadTimeout("body stalled")

        with patch("app.tester.requests.get", return_value=FakeResponse()):
            passed, speed, details = self.tester._download_once_through_proxy(
                1080,
                "https://download.example/test",
            )

        self.assertFalse(passed)
        self.assertAlmostEqual(speed, 1024 / 1000 / 5, places=6)
        self.assertIn("during body-read", details.lower())
        self.assertIn("speed_window=5.00s", details)
        self.assertIn("TTFB=", details)
        self.assertIn("body_read_timeout=5.00s", details)

    def test_proxy_health_204_falls_back_to_second_independent_endpoint(self):
        class FakeResponse:
            def __init__(self, status):
                self.status_code = status

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        with patch(
            "app.tester.requests.get",
            side_effect=[FakeResponse(503), FakeResponse(204)],
        ) as get:
            passed, latency_ms, details = self.tester._health_204_through_proxy(1080)

        self.assertTrue(passed)
        self.assertIsInstance(latency_ms, int)
        self.assertIn(DirectInternetMonitor.CHECK_URLS[1], details)
        self.assertEqual(get.call_count, 2)
        self.assertTrue(
            all(
                call.kwargs["proxies"]["https"] == "socks5h://127.0.0.1:1080"
                for call in get.call_args_list
            )
        )

    def test_small_health_transfer_uses_8_kib_and_fallback_endpoint(self):
        with patch.object(
            self.tester,
            "_download_once_through_proxy",
            side_effect=[
                (False, 0.0, "first health destination failed"),
                (True, 20.0, "second health destination passed"),
            ],
        ) as download:
            passed, details = self.tester._health_transfer_through_proxy(1080)

        self.assertTrue(passed)
        self.assertIn("CacheFly", details)
        self.assertEqual(download.call_count, 2)
        self.assertTrue(
            all(
                call.kwargs["expected_bytes"] == 8 * 1024
                for call in download.call_args_list
            )
        )
        self.assertTrue(download.call_args_list[1].kwargs["use_range"])

    def test_speed_download_stops_after_first_success(self):
        with patch.object(
            self.tester,
            "_download_once_through_proxy",
            return_value=(True, 250.0, "first endpoint passed"),
        ) as download:
            passed, speed, details = self.tester._download_speed_through_proxy(1080)

        self.assertTrue(passed)
        self.assertEqual(speed, 250.0)
        self.assertIn("Cloudflare", details)
        download.assert_called_once()
        self.assertEqual(download.call_args.kwargs["expected_bytes"], 256 * 1024)

    def test_speed_download_tries_second_endpoint_after_first_failure(self):
        with patch.object(
            self.tester,
            "_download_once_through_proxy",
            side_effect=[
                (False, 0.0, "first endpoint failed"),
                (True, 180.0, "second endpoint passed"),
            ],
        ) as download:
            passed, speed, details = self.tester._download_speed_through_proxy(1080)

        self.assertTrue(passed)
        self.assertEqual(speed, 180.0)
        self.assertIn("CacheFly", details)
        self.assertEqual(download.call_count, 2)
        self.assertEqual(
            download.call_args_list[0].kwargs["expected_bytes"],
            256 * 1024,
        )
        self.assertEqual(
            download.call_args_list[1].kwargs["expected_bytes"],
            256 * 1024,
        )

    def test_slow_but_complete_speed_sample_is_not_rejected(self):
        with patch.object(
            self.tester,
            "_download_once_through_proxy",
            return_value=(True, 1.5, "complete but slow"),
        ):
            passed, speed, _details = self.tester._download_speed_through_proxy(1080)
        self.assertTrue(passed)
        self.assertEqual(speed, 1.5)

    def test_health_pass_then_speed_pass_returns_pass(self):
        with patch.object(
            self.tester,
            "_health_204_through_proxy",
            return_value=(True, 42, "HTTP 204 from endpoint one"),
        ), patch.object(
            self.tester,
            "_health_transfer_through_proxy",
            return_value=(True, "8 KiB transfer passed"),
        ), patch.object(
            self.tester,
            "_download_speed_through_proxy",
            return_value=(True, 220.0, "256 KiB speed sample passed"),
        ) as speed:
            result = self.tester._probe_requests(
                1080, time.perf_counter(), "sing-box", None, "health-pass"
            )

        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["probe_latency_ms"], 42)
        self.assertEqual(result["download_speed_kbps"], 220.0)
        speed.assert_called_once_with(1080)

    def test_health_204_failure_is_inconclusive_and_skips_speed_test(self):
        with patch.object(
            self.tester,
            "_health_204_through_proxy",
            return_value=(False, None, "both HTTPS endpoints failed"),
        ), patch.object(
            self.tester,
            "_download_speed_through_proxy",
        ) as speed:
            result = self.tester._probe_requests(
                1080, time.perf_counter(), "xray", None, "health-failed"
            )

        self.assertEqual(result["status"], "inconclusive")
        speed.assert_not_called()

    def test_small_health_transfer_failure_is_inconclusive_and_skips_speed(self):
        with patch.object(
            self.tester,
            "_health_204_through_proxy",
            return_value=(True, 35, "HTTP 204 passed"),
        ), patch.object(
            self.tester,
            "_health_transfer_through_proxy",
            return_value=(False, "both small transfer endpoints failed"),
        ), patch.object(
            self.tester,
            "_download_speed_through_proxy",
        ) as speed:
            result = self.tester._probe_requests(
                1080, time.perf_counter(), "xray", None, "small-transfer-failed"
            )

        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["probe_latency_ms"], 35)
        speed.assert_not_called()

    def test_speed_failure_does_not_change_health_pass(self):
        with patch.object(
            self.tester,
            "_health_204_through_proxy",
            return_value=(True, 35, "HTTP 204 passed"),
        ), patch.object(
            self.tester,
            "_health_transfer_through_proxy",
            return_value=(True, "8 KiB transfer passed"),
        ), patch.object(
            self.tester,
            "_download_speed_through_proxy",
            return_value=(False, 0.0, "both 256 KiB endpoints failed"),
        ):
            result = self.tester._probe_requests(
                1080, time.perf_counter(), "xray", None, "speed-failed"
            )

        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["download_speed_kbps"], 0.0)
        self.assertIn("SPEED=FAIL", result["details"])

    def test_speed_stage_reports_fail_when_no_proxy_target_completes(self):
        with patch.object(
            self.tester,
            "_download_speed_through_proxy",
            return_value=(False, 18.0, "partial transfer only"),
        ):
            result = self.tester._probe_requests(
                1080, time.perf_counter(), "xray", None, "speed-failed",
                stage="speed",
            )
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["download_speed_kbps"], 18.0)
        self.assertIn("SPEED=FAIL", result["details"])

    def test_test_link_cancels_without_persistable_result_when_direct_internet_is_offline(self):
        self.tester.internet_monitor.confirm_online = lambda: False
        result = self.tester.test_link(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls"
        )
        self.assertEqual(result["status"], "cancel")
        self.assertIn("not persisted", result["details"])

    def test_proxy_server_uses_pinned_doh_and_keeps_tls_server_name(self):
        outbound = self.tester._build_xray_outbound(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=tls&sni=front.example"
        )
        response = SimpleNamespace(
            json=lambda: {
                "Status": 0,
                "Answer": [{"type": 1, "data": "203.0.113.10"}],
            },
            raise_for_status=lambda: None,
        )

        with patch("app.tester.requests.get", return_value=response) as get:
            resolved = self.tester._resolve_xray_outbound_server(outbound)

        self.assertEqual(
            resolved["settings"]["vnext"][0]["address"], "203.0.113.10"
        )
        self.assertEqual(
            resolved["streamSettings"]["tlsSettings"]["serverName"], "front.example"
        )
        self.assertEqual(get.call_count, 2)
        self.assertEqual(
            {call.kwargs["params"]["type"] for call in get.call_args_list},
            {"A", "AAAA"},
        )
        for call in get.call_args_list:
            self.assertEqual(call.args[0], self.tester.DOH_URL)
            self.assertEqual(call.kwargs["params"]["name"], "example.com")
            self.assertEqual(call.kwargs["headers"]["Host"], self.tester.DOH_HOST)
            self.assertEqual(call.kwargs["timeout"], (2, 3))

    def test_base64_decoders_accept_standard_and_urlsafe_without_padding(self):
        payload = '{"add":"example.com","port":"443","id":"11111111-1111-4111-8111-111111111111"}'
        variants = (
            base64.b64encode(payload.encode()).decode(),
            base64.b64encode(payload.encode()).decode().rstrip("="),
            base64.urlsafe_b64encode(payload.encode()).decode().rstrip("="),
        )
        for encoded in variants:
            self.assertEqual(self.tester._decode_base64(encoded), payload)
            self.assertEqual(decode_parser_base64(encoded), payload)

    def test_base64_decoders_reject_invalid_characters_and_utf8_without_warnings(self):
        for decoder in (self.tester._decode_base64, decode_parser_base64):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with self.assertRaises(ValueError):
                    decoder("YWJj$%")
                with self.assertRaises(ValueError):
                    decoder("/w==")
            self.assertFalse(
                [warning for warning in caught if issubclass(warning.category, DeprecationWarning)],
                f"Unexpected Base64 deprecation warning: {caught}",
            )

    def test_base64_decoders_accept_both_alphabets_without_altchars_warning(self):
        standard = base64.b64encode("؟".encode()).decode()
        urlsafe = base64.urlsafe_b64encode("؟".encode()).decode().rstrip("=")
        for decoder in (self.tester._decode_base64, decode_parser_base64):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                self.assertEqual(decoder(standard), "؟")
                self.assertEqual(decoder(urlsafe), "؟")
            self.assertFalse(
                [warning for warning in caught if issubclass(warning.category, DeprecationWarning)],
                f"Unexpected Base64 deprecation warning: {caught}",
            )

    def test_vmess_websocket_host_is_not_used_as_tls_sni(self):
        config = {
            "add": "origin.example", "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "tls": "tls", "net": "ws", "host": "cdn.example",
        }
        payload = base64.b64encode(json.dumps(config).encode()).decode().rstrip("=")
        outbound = self.tester._build_xray_outbound(f"vmess://{payload}")
        self.assertEqual(outbound["streamSettings"]["tlsSettings"]["serverName"], "origin.example")
        self.assertEqual(outbound["streamSettings"]["wsSettings"]["headers"]["Host"], "cdn.example")

    def test_vmess_explicit_sni_and_required_fields(self):
        config = {
            "add": "origin.example", "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "tls": "tls", "sni": "tls.example",
        }
        payload = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        link = f"vmess://{payload}"
        self.assertEqual(self.tester._build_xray_outbound(link)["streamSettings"]["tlsSettings"]["serverName"], "tls.example")
        self.assertEqual(parse_config(link)["sni"], "tls.example")
        config.pop("id")
        broken = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        with self.assertRaisesRegex(ValueError, "uuid"):
            parse_config(f"vmess://{broken}")

    def test_doh_failure_during_direct_outage_is_cancelled_not_persisted(self):
        self.tester.internet_monitor.confirm_online = lambda: False
        with patch.object(
            self.tester,
            "_probe_through_proxy",
            side_effect=DNSResolutionError("DoH request timed out"),
        ):
            result = self.tester.test_link(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls"
            )
        self.assertEqual(result["status"], "cancel")
        self.assertIn("not persisted", result["details"])

    def test_doh_infrastructure_failure_is_inconclusive(self):
        with patch.object(self.tester, "_probe_through_proxy",
                          side_effect=DNSResolutionError("DoH endpoint unavailable")):
            result = self.tester.test_link(
                "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=example.com"
            )
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("DNS resolver infrastructure", result["details"])

    def test_doh_nxdomain_remains_a_config_failure(self):
        response = SimpleNamespace(
            json=lambda: {"Status": 3, "Answer": []},
            raise_for_status=lambda: None,
        )
        with patch("app.tester.requests.get", return_value=response):
            with self.assertRaisesRegex(ValueError, "no usable A or AAAA"):
                self.tester._resolve_server("missing.example.invalid")


    def test_doh_servfail_is_inconclusive_instead_of_config_fail(self):
        response = SimpleNamespace(
            json=lambda: {"Status": 2, "Answer": []},
            raise_for_status=lambda: None,
        )
        with patch("app.tester.requests.get", return_value=response):
            with self.assertRaises(DNSResolutionError):
                self.tester._resolve_server("temporary-dns-failure.example")

    def test_xray_hysteria_outbound_resolves_its_address_field(self):
        outbound = {
            "protocol": "hysteria",
            "settings": {"address": "proxy.example", "port": 443, "version": 2},
            "streamSettings": {"network": "hysteria", "security": "tls"},
        }
        with patch.object(
            self.tester,
            "_resolve_server",
            return_value="203.0.113.8",
        ) as resolve:
            result = self.tester._resolve_xray_outbound_server(outbound)
        self.assertEqual(result["settings"]["address"], "203.0.113.8")
        resolve.assert_called_once_with("proxy.example")

    def test_xray_server_list_outbounds_still_resolve_server_address(self):
        for protocol in ("trojan", "shadowsocks"):
            outbound = {
                "protocol": protocol,
                "settings": {"servers": [{"address": "proxy.example", "port": 443}]},
            }
            with patch.object(
                self.tester,
                "_resolve_server",
                return_value="203.0.113.9",
            ):
                result = self.tester._resolve_xray_outbound_server(outbound)
            self.assertEqual(
                result["settings"]["servers"][0]["address"],
                "203.0.113.9",
            )

    def test_xray_ip_server_keeps_explicit_tls_sni(self):
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": "203.0.113.7", "port": 443, "users": []}]},
            "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "front.example"}},
        }
        resolved = self.tester._resolve_xray_outbound_server(outbound)
        self.assertEqual(resolved["settings"]["vnext"][0]["address"], "203.0.113.7")
        self.assertEqual(resolved["streamSettings"]["tlsSettings"]["serverName"], "front.example")


if __name__ == "__main__":
    unittest.main()