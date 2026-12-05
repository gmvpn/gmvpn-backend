import base64
import binascii
import ipaddress
import json
import logging
import multiprocessing
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, unquote, urlsplit

import requests

from app.db import Database
from app.config_parser import parse_config


logger = logging.getLogger(__name__)

def _isolated_config_test_worker(link, stage, result_connection):
    """Run one config test in a killable process boundary."""
    tester = None
    try:
        if os.name == "posix":
            # The core process inherits this group so a timeout can kill the
            # tester and its sing-box/Xray child together.
            try:
                os.setsid()
            except OSError:
                pass
        tester = ConfigTester(None)
        result = tester.test_link(link, stage=stage)
        result_connection.send(result)
    except BaseException as exc:
        try:
            result_connection.send({
                "status": "error",
                "latency_ms": None,
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "test_duration_ms": None,
                "details": f"Isolated tester worker failed: {type(exc).__name__}: {exc}",
            })
        except Exception:
            pass
    finally:
        if tester is not None:
            try:
                tester.internet_monitor.stop()
            except Exception:
                pass
        result_connection.close()


def _terminate_isolated_process(process):
    """Terminate a timed-out worker and its complete child process tree."""
    if not process.is_alive():
        process.join(timeout=0)
        return

    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            process.terminate()
        process.join(timeout=3)
        if process.is_alive():
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                process.kill()
            process.join(timeout=3)
    else:
        # Windows runners/local execution: taskkill /T includes the core child.
        try:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except Exception:
            process.terminate()
        process.join(timeout=3)
        if process.is_alive():
            process.kill()
            process.join(timeout=3)



def _tester_debug(event, **fields):
    """Verbose opt-in diagnostics; callers must never pass config credentials."""
    if os.getenv("TESTER_DEBUG", "").strip().lower() not in {"1", "true", "yes", "on"}:
        return
    try:
        payload = json.dumps(fields, ensure_ascii=False, default=str, sort_keys=True)
    except Exception:
        payload = repr(fields)
    logger.info("TESTER_DEBUG | %s | %s", event, payload)


def _diagnostic_core_summary(core_name, config):
    """Return useful core settings without exposing UUIDs, passwords or keys."""
    try:
        if core_name == "xray":
            outbound = (config.get("outbounds") or [{}])[0]
            settings = outbound.get("settings") or {}
            if outbound.get("protocol") in {"vmess", "vless"}:
                server = (settings.get("vnext") or [{}])[0]
                server = server.get("address"), server.get("port")
            elif outbound.get("protocol") in {"trojan", "shadowsocks"}:
                server = (settings.get("servers") or [{}])[0]
                server = server.get("address"), server.get("port")
            else:
                server = settings.get("address"), settings.get("port")
            stream = outbound.get("streamSettings") or {}
            return {
                "protocol": outbound.get("protocol"),
                "server": server[0],
                "port": server[1],
                "network": stream.get("network"),
                "security": stream.get("security"),
                "tls_server_name": (stream.get("tlsSettings") or {}).get("serverName")
                    or (stream.get("realitySettings") or {}).get("serverName"),
                "transport_settings": {
                    key: value for key, value in stream.items()
                    if key.endswith("Settings") and key not in {"tlsSettings", "realitySettings"}
                },
            }
        outbound = (config.get("outbounds") or [{}])[0]
        return {
            "protocol": outbound.get("type"),
            "server": outbound.get("server"),
            "port": outbound.get("server_port"),
            "network": (outbound.get("transport") or {}).get("type", "tcp"),
            "tls_enabled": (outbound.get("tls") or {}).get("enabled", False),
            "tls_server_name": (outbound.get("tls") or {}).get("server_name"),
            "transport_settings": outbound.get("transport") or {},
        }
    except Exception as exc:
        return {"summary_error": f"{type(exc).__name__}: {exc}"}


def _diagnose_tcp_reachability(server, port, timeout=2.5):
    """Best-effort TCP diagnostic only; never changes the test decision."""
    started = time.perf_counter()
    try:
        with socket.create_connection((server, int(port)), timeout=timeout):
            return {
                "reachable": True,
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
            }
    except Exception as exc:
        return {
            "reachable": False,
            "exception": type(exc).__name__,
            "message": str(exc),
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        }


class DNSResolutionError(RuntimeError):
    """DoH infrastructure failure; must not count as a bad proxy config."""


class UnsupportedCoreProtocolError(RuntimeError):
    """The selected proxy core cannot handle this valid protocol."""


class DirectInternetUnavailable(RuntimeError):
    """Raised when the server's direct internet connection is unavailable."""


class DirectInternetMonitor:
    CHECK_URLS = (
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
    )

    def __init__(self):
        self.check_interval = 5
        self._last_check_at = 0.0
        self._online = False
        self._state_lock = threading.Lock()
        self._check_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None

        if os.getenv("DISABLE_DIRECT_INTERNET_MONITOR", "").strip().lower() in {
            "1", "true", "yes"
        }:
            # Deterministic test mode only. Production must not set this.
            self._online = True
            self._last_check_at = time.monotonic()
            return

        self._thread = threading.Thread(
            target=self._monitor_loop,
            daemon=True,
            name="DirectInternetMonitor",
        )
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if (
            self._thread is not None
            and self._thread.is_alive()
            and threading.current_thread() is not self._thread
        ):
            self._thread.join(timeout=10)

    def _measure(self):
        session = requests.Session()
        session.trust_env = False
        failures = []

        try:
            # One reachable independent endpoint proves direct connectivity.
            # Offline is declared only after BOTH endpoints fail.
            for url in self.CHECK_URLS:
                if self._stop_event.is_set():
                    return False
                probe_started = time.perf_counter()
                _tester_debug("DIRECT_PROBE_START", url=url, timeout_connect_s=3, timeout_read_s=4)
                try:
                    with session.get(
                        url,
                        headers={"Cache-Control": "no-cache"},
                        timeout=(3, 4),
                        allow_redirects=False,
                    ) as response:
                        elapsed_ms = round((time.perf_counter() - probe_started) * 1000, 1)
                        _tester_debug("DIRECT_PROBE_RESULT", url=url, http_status=response.status_code, elapsed_ms=elapsed_ms, online=(response.status_code == 204))
                        if response.status_code == 204:
                            return True
                        failures.append(f"{url}: HTTP {response.status_code}")
                except requests.RequestException as exc:
                    elapsed_ms = round((time.perf_counter() - probe_started) * 1000, 1)
                    _tester_debug("DIRECT_PROBE_ERROR", url=url, exception=type(exc).__name__, message=str(exc), elapsed_ms=elapsed_ms)
                    failures.append(f"{url}: {type(exc).__name__}: {exc}")
            logger.debug("Direct internet check failed: %s", "; ".join(failures))
            return False
        finally:
            session.close()

    def check_now(self):
        with self._check_lock:
            online = self._measure()
            with self._state_lock:
                previous_state = self._online
                self._online = online
                self._last_check_at = time.monotonic()

            if online != previous_state and not self._stop_event.is_set():
                _tester_debug("DIRECT_STATE_CHANGE", previous=previous_state, current=online)
                print(
                    "🌐 Direct internet restored" if online
                    else "⚠️ Direct internet unavailable (both probes failed)",
                    flush=True,
                )
            return online

    def is_online(self):
        with self._state_lock:
            return self._online

    def _monitor_loop(self):
        while not self._stop_event.is_set():
            self.check_now()
            self._stop_event.wait(self.check_interval)

    def confirm_online(self, max_age=3):
        if self._thread is None:
            return True
        with self._state_lock:
            last_check = self._last_check_at
            online = self._online
        if time.monotonic() - last_check >= max_age:
            return self.check_now()
        return online

class ConfigTester:
    DOH_URL = "https://1.1.1.1/dns-query"
    DOH_HOST = "cloudflare-dns.com"

    # 256 KiB speed sample; health validation uses a separate 8 KiB transfer.
    DOWNLOAD_TEST_BYTES = 256 * 1024
    HEALTH_SAMPLE_BYTES = 8 * 1024
    PARTIAL_DOWNLOAD_SPEED_WINDOW_SECONDS = 5.0

    def __init__(self, database: Database):
        self.database = database
        self.internet_monitor = DirectInternetMonitor()
        self.debug_enabled = os.getenv("TESTER_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}

        self.sing_box_bin = os.getenv(
            "SING_BOX_BIN",
            r"C:\Users\mahdi\Desktop\v2rayproject\codespaces-blank\sing-box-1.14.4-windows-amd64\sing-box.exe"
        ).strip().strip('"')

        self.xray_bin = os.getenv(
            "XRAY_BIN",
            r"C:\Users\mahdi\Desktop\v2rayproject\codespaces-blank\xray\xray.exe"
        ).strip().strip('"')

        self.test_core = os.getenv(
            "TEST_CORE",
            "xray"
        ).strip().lower()

        if self.test_core != "xray":
            raise ValueError(
                f"GMVPN is standardized on Xray Core only; unsupported TEST_CORE: {self.test_core}"
            )

        # Xray diagnostic log level.
        # Default to WARNING to reduce logging overhead during config tests.
        self.xray_log_level = (
            "debug" if self.debug_enabled else
            os.getenv("XRAY_LOG_LEVEL", "warning").strip().lower()
        )

        # PROXY_TEST_WORKERS overrides the shared TEST_WORKERS setting.
        try:
            configured_workers = int(
                os.getenv("PROXY_TEST_WORKERS") or os.getenv("TEST_WORKERS", "1")
            )
        except (TypeError, ValueError):
            configured_workers = 1

        self.test_workers = max(
            1,
            min(configured_workers, 32)
        )

        # Unique test ID counter.
        self._test_counter = 0
        self._test_counter_lock = threading.Lock()

        logger.debug(
            "ConfigTester initialized | core=%s | workers=%s | Xray log level=%s",
            self.test_core, self.test_workers, self.xray_log_level,
        )
        _tester_debug(
            "TESTER_INITIALIZED", core=self.test_core, workers=self.test_workers,
            xray_log_level=self.xray_log_level, download_bytes=self.DOWNLOAD_TEST_BYTES,
            health_sample_bytes=self.HEALTH_SAMPLE_BYTES,
        )

        self.timeout = float(
            os.getenv("PROXY_TEST_TIMEOUT", "12")
        )

        # Download path 1: Cloudflare
        self.download_url = os.getenv(
            "PROXY_DOWNLOAD_URL",
            (
                "https://speed.cloudflare.com/"
                "__down?bytes=262144"
            )
        )

        # Download path 2: CacheFly
        self.second_download_url = os.getenv(
            "PROXY_DOWNLOAD_URL_SECOND",
            "https://cachefly.cachefly.net/1mb.test"
        )

        self.download_bytes = self.DOWNLOAD_TEST_BYTES

        # Separate response-header (TTFB) and response-body inactivity timeouts.
        self.download_connect_timeout = float(
            os.getenv("PROXY_DOWNLOAD_CONNECT_TIMEOUT", "5")
        )
        self.download_ttfb_timeout = float(
            os.getenv("PROXY_DOWNLOAD_TTFB_TIMEOUT", "5")
        )
        self.download_read_timeout = float(
            os.getenv(
                "PROXY_DOWNLOAD_READ_TIMEOUT",
                os.getenv("PROXY_DOWNLOAD_TIMEOUT", "5")
            )
        )
        # Backwards-compatible alias.
        self.download_timeout = self.download_read_timeout

        self.health_urls = (
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
        )
        self.health_download_url = os.getenv(
            "PROXY_HEALTH_DOWNLOAD_URL",
            "https://speed.cloudflare.com/__down?bytes=8192",
        )
        self.health_second_download_url = os.getenv(
            "PROXY_HEALTH_DOWNLOAD_URL_SECOND",
            "https://cachefly.cachefly.net/1mb.test",
        )
        self.health_connect_timeout = (3, 5)
        self.check_timeout = max(
            10.0,
            float(os.getenv("XRAY_CHECK_TIMEOUT", os.getenv("SING_BOX_CHECK_TIMEOUT", "30")))
        )

        self.startup_timeout = max(
            5.0,
            float(os.getenv("XRAY_STARTUP_TIMEOUT", os.getenv("SING_BOX_STARTUP_TIMEOUT", "30")))
        )

    # =========================================================
    # DIAGNOSTIC HELPERS
    # =========================================================

    def _next_test_id(self):
        with self._test_counter_lock:
            self._test_counter += 1

            return (
                f"{int(time.time())}-"
                f"{self._test_counter:04d}"
            )

    # =========================================================
    # COMMON HELPERS
    # =========================================================

    @staticmethod
    def _decode_base64(data):
        normalized = data.strip()
        if not normalized:
            raise ValueError("Base64 payload must be non-empty text")
        try:
            # Translate URL-safe symbols explicitly. This keeps strict validation
            # while avoiding b64decode(altchars=...), which warns on standard
            # '+'/'/' characters on newer Python versions.
            has_urlsafe = any(char in normalized for char in "-_")
            has_standard = any(char in normalized for char in "+/")
            if has_urlsafe and has_standard:
                raise ValueError("Mixed standard and URL-safe Base64 alphabets")
            if has_urlsafe:
                normalized = normalized.translate(str.maketrans("-_", "+/"))
            padded = normalized + "=" * (-len(normalized) % 4)
            decoded = base64.b64decode(padded.encode("ascii"), validate=True)
            return decoded.decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError, binascii.Error, ValueError) as exc:
            raise ValueError("Invalid Base64/UTF-8 payload") from exc

    @staticmethod
    def _first(query, *keys, default=""):
        for key in keys:
            value = query.get(key)

            if value and value[0]:
                return value[0]

        return default

    @staticmethod
    def _unused_port():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    @staticmethod
    def _read_core_log(core_log, limit=20000):
        """Return a bounded tail of core diagnostics after the child has stopped."""
        try:
            core_log.flush()
            core_log.seek(0)

            content = core_log.read()
            summary = "\n".join(content.splitlines()[-200:])
            return summary[-min(limit, 20000):].strip()

        except Exception as exc:
            return (
                f"Unable to read Core log: "
                f"{type(exc).__name__}: {exc}"
            )

    # =========================================================
    # VMESS PARSER
    # =========================================================

    @staticmethod
    def _parse_vmess(link):
        # VMess is normalized by the same parser used by deduplication.
        normalized = parse_config(link)
        if normalized.get("protocol") != "vmess":
            raise ValueError("Expected a VMess config")
        query = {
            "security": [normalized.get("tls") or "none"],
            "sni": [normalized.get("sni") or normalized["server"]],
            "fp": [normalized.get("fp") or ""],
            "alpn": [",".join(normalized.get("alpn") or [])],
            "pbk": [""],
            "sid": [""],
            "path": [normalized.get("path") or ""],
            "host": [normalized.get("host") or ""],
            "serviceName": [
                normalized.get("serviceName")
                or normalized.get("path")
                or ""
            ],
            "authority": [normalized.get("authority") or ""],
            "mode": [normalized.get("mode") or ""],
            "headerType": [normalized.get("headerType") or ""],
            "seed": [normalized.get("seed") or ""],
        }
        alter_id = int(normalized.get("aid") or 0)
        if alter_id != 0:
            raise UnsupportedCoreProtocolError(
                f"Legacy VMess alterId={alter_id} is not supported by the Android libXray share-link parser"
            )

        return {
            "host": normalized["server"],
            "port": normalized["port"],
            "uuid": normalized["uuid"],
            "alter_id": alter_id,
            "security": normalized.get("cipher") or "auto",
            "network": normalized.get("network") or "tcp",
            "query": query,
        }

    @staticmethod
    def _parse_link(link):
        scheme, separator, _ = link.partition("://")

        if not separator:
            raise ValueError("Malformed config URL")

        scheme = scheme.lower()

        if scheme == "vmess":
            return {
                "scheme": scheme,
                "vmess": ConfigTester._parse_vmess(link),
            }

        parsed = urlsplit(link)

        query = parse_qs(
            parsed.query,
            keep_blank_values=True
        )

        return {
            "scheme": scheme,
            "parsed": parsed,
            "query": query,
        }

    # =========================================================
    # SING-BOX TLS
    # =========================================================

    @staticmethod
    def _tls(server_name, query, enabled=True):
        if not enabled:
            return None

        reality_enabled = (
            ConfigTester._first(
                query,
                "security"
            ).lower() == "reality"
        )

        tls = {
            "enabled": True,
            "server_name": server_name,
        }

        alpn = ConfigTester._first(query, "alpn")

        if alpn:
            tls["alpn"] = [
                value.strip()
                for value in alpn.split(",")
                if value.strip()
            ]

        fingerprint = ConfigTester._first(query, "fp")

        if reality_enabled and not fingerprint:
            fingerprint = "chrome"

        if fingerprint:
            supported_fingerprints = {
                "chrome",
                "firefox",
                "edge",
                "safari",
                "360",
                "qq",
                "ios",
                "android",
                "random",
                "randomized",
            }

            if fingerprint.lower() not in supported_fingerprints:
                raise ValueError(
                    f"Unsupported uTLS fingerprint: {fingerprint}"
                )

            tls["utls"] = {
                "enabled": True,
                "fingerprint": fingerprint.lower(),
            }

        if reality_enabled:
            public_key = ConfigTester._first(
                query,
                "pbk",
                "publicKey"
            )

            if not public_key:
                raise ValueError(
                    "Reality config is missing its public key (pbk)"
                )

            tls["reality"] = {
                "enabled": True,
                "public_key": public_key,
                "short_id": ConfigTester._first(
                    query,
                    "sid",
                    "shortId"
                ),
            }

        return tls

    # =========================================================
    # SING-BOX TRANSPORT
    # =========================================================

    @staticmethod
    def _transport(network, query):
        network = (network or "tcp").lower()

        path = ConfigTester._first(
            query,
            "path",
            "serviceName"
        )

        host = ConfigTester._first(query, "host")

        if network in {"tcp", "raw", ""}:
            return None

        if network in {"ws", "websocket"}:
            transport = {
                "type": "ws",
                "path": path or "/",
            }

            if host:
                transport["headers"] = {
                    "Host": host.rstrip(".")
                }

            return transport

        if network == "grpc":
            return {
                "type": "grpc",
                "service_name": path.lstrip("/"),
            }

        if network in {"http", "h2"}:
            transport = {
                "type": "http",
                "path": path or "/",
            }

            if host:
                transport["host"] = [host]

            return transport

        if network == "httpupgrade":
            transport = {
                "type": "httpupgrade",
                "path": path or "/",
            }

            if host:
                transport["host"] = host

            return transport

        raise UnsupportedCoreProtocolError(
            f"Unsupported sing-box transport: {network}"
        )

    # =========================================================
    # SING-BOX OUTBOUND BUILDER
    # =========================================================

    def _build_outbound(self, link):
        scheme, separator, body = link.partition("://")

        if not separator:
            raise ValueError("Malformed config URL")

        scheme = scheme.lower()
        normalized = parse_config(link)

        if scheme == "vmess":
            vmess = self._parse_vmess(link)

            host = vmess["host"]
            query = vmess["query"]

            outbound = {
                "type": "vmess",
                "tag": "proxy-out",
                "server": host,
                "server_port": vmess["port"],
                "uuid": vmess["uuid"],
                "security": vmess["security"],
                "alter_id": vmess["alter_id"],
            }

            security = ConfigTester._first(
                query,
                "security"
            ).lower()

            tls = self._tls(
                ConfigTester._first(
                    query,
                    "sni",
                    default=host
                ),
                query,
                security in {"tls", "reality"},
            )

            if tls:
                outbound["tls"] = tls

            transport = self._transport(
                vmess["network"],
                query
            )

            if transport:
                outbound["transport"] = transport

            return outbound

        parsed = urlsplit(link)

        query = parse_qs(
            parsed.query,
            keep_blank_values=True
        )

        if scheme in {
            "vless",
            "trojan",
            "hysteria2",
            "hy2",
        }:
            host = normalized["server"]
            port = normalized["port"]

            if scheme == "vless":
                outbound = {
                    "type": "vless",
                    "tag": "proxy-out",
                    "server": host,
                    "server_port": port,
                    "uuid": normalized["uuid"],
                }

                flow = self._first(query, "flow")

                if flow:
                    if flow != "xtls-rprx-vision":
                        raise UnsupportedCoreProtocolError(
                            f"Unsupported VLESS flow: {flow}"
                        )

                    outbound["flow"] = flow

                security = self._first(
                    query,
                    "security"
                ).lower()

                tls = self._tls(
                    self._first(
                        query,
                        "sni",
                        "serverName",
                        default=host
                    ),
                    query,
                    security in {"tls", "reality"},
                )

                if tls:
                    outbound["tls"] = tls

                transport = self._transport(
                    self._first(
                        query,
                        "type",
                        default="tcp"
                    ),
                    query
                )

                if transport:
                    outbound["transport"] = transport

                return outbound

            if scheme == "trojan":
                outbound = {
                    "type": "trojan",
                    "tag": "proxy-out",
                    "server": host,
                    "server_port": port,
                    "password": normalized["password"],
                    "tls": self._tls(
                        self._first(
                            query,
                            "sni",
                            "peer",
                            "serverName",
                            default=host
                        ),
                        query
                    ),
                }

                transport = self._transport(
                    self._first(
                        query,
                        "type",
                        default="tcp"
                    ),
                    query
                )

                if transport:
                    outbound["transport"] = transport

                return outbound

            outbound = {
                "type": "hysteria2",
                "tag": "proxy-out",
                "server": host,
                "server_port": port,
                "password": normalized["auth"],
                "tls": self._tls(
                    self._first(
                        query,
                        "sni",
                        "peer",
                        default=host
                    ),
                    query
                ),
            }

            obfs = self._first(query, "obfs")

            if obfs:
                outbound["obfs"] = {
                    "type": obfs,
                    "password": self._first(
                        query,
                        "obfs-password",
                        "obfsPassword"
                    ),
                }

            return outbound

        if scheme == "ss":
            if normalized.get("plugin"):
                raise UnsupportedCoreProtocolError("Shadowsocks plugins are not supported by sing-box tester")
            return {
                "type": "shadowsocks", "tag": "proxy-out",
                "server": normalized["server"], "server_port": normalized["port"],
                "method": normalized["method"], "password": normalized["password"],
            }

        if scheme == "ssr":
            raise ValueError(
                "ShadowsocksR is not supported by sing-box"
            )

        raise UnsupportedCoreProtocolError(
            f"Unsupported sing-box protocol: {scheme}"
        )

    # =========================================================
    # XRAY TLS / REALITY
    # =========================================================

    def _build_xray_tls(
        self,
        server_name,
        query,
        enabled=True
    ):
        if not enabled:
            return None

        security = self._first(
            query,
            "security"
        ).lower()

        reality_enabled = security == "reality"

        alpn = self._first(query, "alpn")
        fingerprint = self._first(query, "fp")

        if reality_enabled:
            fingerprint = fingerprint or "chrome"

            public_key = self._first(
                query,
                "pbk",
                "publicKey"
            )

            if not public_key:
                raise ValueError(
                    "Reality config is missing its public key (pbk)"
                )

            return {
                "security": "reality",
                "realitySettings": {
                    "serverName": server_name,
                    "fingerprint": fingerprint,
                    "password": public_key,
                    "shortId": self._first(
                        query,
                        "sid",
                        "shortId"
                    ),
                    "spiderX": self._first(query, "spx", "spiderX") or "",
                },
            }

        tls_settings = {
            "serverName": server_name,
        }

        pcs = self._first(
            query,
            "pcs",
            "pinnedPeerCertSha256"
        )

        if pcs:
            tls_settings["pinnedPeerCertSha256"] = pcs

        if alpn:
            tls_settings["alpn"] = [
                item.strip()
                for item in alpn.split(",")
                if item.strip()
            ]

        if fingerprint:
            tls_settings["fingerprint"] = fingerprint.lower()

        ech = self._first(query, "ech")
        if ech:
            tls_settings["echConfigList"] = ech

        if pcs:
            tls_settings["pinnedPeerCertSha256"] = pcs

        verify_peer_name = self._first(query, "vcn", "verifyPeerCertByName")
        if verify_peer_name:
            tls_settings["verifyPeerCertByName"] = verify_peer_name

        return {
            "security": "tls",
            "tlsSettings": tls_settings,
        }

    # =========================================================
    # XRAY TRANSPORT
    # =========================================================

    def _build_xray_stream_settings(
        self,
        network,
        query,
        host,
        flow=""
    ):
        network = (network or "tcp").lower()

        aliases = {
            "tcp": "raw",
            "none": "raw",
            "websocket": "ws",
            "httpupgrade": "httpupgrade",
            "xhttp": "xhttp",
            "splithttp": "xhttp",
            "kcp": "kcp",
            "mkcp": "kcp",
        }

        network = aliases.get(network, network)

        allowed = {
            "raw",
            "ws",
            "grpc",
            "httpupgrade",
            "xhttp",
            "kcp",
            "hysteria",
        }

        if network in {"h2", "http"}:
            raise UnsupportedCoreProtocolError(
                "Legacy HTTP/2 transport is not supported by this Xray Core; "
                "the server must explicitly support XHTTP before using type=xhttp"
            )

        if network not in allowed:
            raise UnsupportedCoreProtocolError(
                f"Unsupported Xray transport: {network}"
            )

        if flow == "xtls-rprx-vision" and network != "raw":
            raise ValueError(
                "VLESS Vision flow requires TCP/RAW transport"
            )

        settings = {
            "network": network,
            "security": "none",
        }

        security = self._first(
            query,
            "security"
        ).lower()

        if security in {"tls", "reality"}:
            tls = self._build_xray_tls(
                self._first(
                    query,
                    "sni",
                    "serverName",
                    "peer",
                    default=host
                ),
                query
            )

            settings.update(tls)

        if network == "ws":
            path = self._first(
                query,
                "path",
                default="/"
            )

            ws_host = self._first(
                query,
                "host"
            )

            ws_settings = {
                "path": path,
            }

            if ws_host:
                ws_settings["headers"] = {
                    "Host": ws_host
                }

            settings["wsSettings"] = ws_settings

        elif network == "grpc":
            service_name = self._first(
                query,
                "serviceName",
                "service_name",
                "path"
            ).lstrip("/")

            if not service_name:
                raise ValueError(
                    "gRPC config is missing serviceName"
                )

            grpc_settings = {
                "serviceName": service_name,
            }

            authority = self._first(
                query,
                "authority"
            )

            if authority:
                grpc_settings["authority"] = authority

            mode = self._first(
                query,
                "mode"
            )

            if mode:
                grpc_settings["multiMode"] = (
                    mode.lower() == "multi"
                )

            settings["grpcSettings"] = grpc_settings

        elif network == "http":
            path = self._first(
                query,
                "path",
                default="/"
            )

            http_host = self._first(
                query,
                "host"
            )

            http_settings = {
                "path": path,
            }

            if http_host:
                http_settings["host"] = [
                    item.strip()
                    for item in http_host.split(",")
                    if item.strip()
                ]

            settings["httpSettings"] = http_settings

        elif network == "httpupgrade":
            path = self._first(
                query,
                "path",
                default="/"
            )

            upgrade_host = self._first(
                query,
                "host"
            )

            upgrade_settings = {
                "path": path,
            }

            if upgrade_host:
                upgrade_settings["host"] = upgrade_host

            settings["httpupgradeSettings"] = upgrade_settings

        elif network == "xhttp":
            path = self._first(
                query,
                "path",
                default="/"
            )

            xhttp_settings = {
                "path": path,
            }

            xhttp_host = self._first(
                query,
                "host"
            )

            if xhttp_host:
                xhttp_settings["host"] = xhttp_host

            mode = self._first(
                query,
                "mode"
            )

            if mode:
                xhttp_settings["mode"] = mode

            settings["xhttpSettings"] = xhttp_settings

        elif network == "raw":
            header_type = self._first(query, "headerType")
            if header_type:
                header_type = header_type.lower()
                if header_type not in {"none", "http"}:
                    raise UnsupportedCoreProtocolError(
                        f"Unsupported RAW header type: {header_type}"
                    )
                if header_type == "http":
                    settings["rawSettings"] = {"header": {"type": "http"}}

        elif network == "kcp":
            kcp_settings = {
                "mtu": 1350,
                "tti": 20,
                "uplinkCapacity": 5,
                "downlinkCapacity": 20,
                "congestion": False,
                "readBufferSize": 2,
                "writeBufferSize": 2,
            }

            seed = self._first(
                query,
                "seed"
            )

            if seed:
                kcp_settings["seed"] = seed

            header_type = self._first(
                query,
                "headerType"
            )

            if header_type:
                kcp_settings["header"] = {
                    "type": header_type
                }

            settings["kcpSettings"] = kcp_settings

        elif network == "hysteria":
            auth = self._first(
                query,
                "auth",
                "password"
            )

            hysteria_settings = {
                "version": 2,
            }

            if auth:
                hysteria_settings["auth"] = auth

            settings["hysteriaSettings"] = hysteria_settings

        return settings

    # =========================================================
    # XRAY OUTBOUND BUILDER
    # =========================================================

    def _build_xray_outbound(self, link):
        scheme, separator, body = link.partition("://")

        if not separator:
            raise ValueError("Malformed config URL")

        scheme = scheme.lower()
        normalized = parse_config(link)

        if scheme == "ssr":
            raise UnsupportedCoreProtocolError(
                "ShadowsocksR is not supported by the configured test cores"
            )

        if scheme == "vmess":
            vmess = self._parse_vmess(link)

            host = vmess["host"]
            port = vmess["port"]
            user_id = vmess["uuid"]
            network = vmess["network"]
            query = vmess["query"]

            outbound = {
                "protocol": "vmess",
                "tag": "proxy-out",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": user_id,
                            "alterId": vmess["alter_id"],
                            "security": vmess["security"],
                        }],
                    }],
                },
            }

            outbound["streamSettings"] = (
                self._build_xray_stream_settings(
                    network,
                    query,
                    host
                )
            )

            return outbound

        parsed = urlsplit(link)

        query = parse_qs(
            parsed.query,
            keep_blank_values=True
        )

        host = normalized["server"]
        port = normalized["port"]

        if scheme in {"hysteria2", "hy2"}:
            if normalized.get("insecure") is True or normalized.get("pinSHA256"):
                raise UnsupportedCoreProtocolError(
                    "This Hysteria2 TLS option cannot be represented by the pinned Xray Core"
                )
            # Xray 26.10.31 (the pinned libXray/Core line) supports Hysteria2
            # as a native "hysteria" outbound with version=2.
            auth = normalized["auth"]
            hysteria_query = {key: list(values) for key, values in query.items()}
            hysteria_query["security"] = ["tls"]
            hysteria_query["auth"] = [auth]
            stream_settings = self._build_xray_stream_settings(
                "hysteria", hysteria_query,
                self._first(query, "sni", default=host)
            )
            outbound = {
                "protocol": "hysteria",
                "tag": "proxy-out",
                "settings": {
                    "version": 2,
                    "address": host,
                    "port": port,
                },
                "streamSettings": stream_settings,
            }
            finalmask = {}

            obfs = normalized.get("obfs")
            if obfs and obfs != "none":
                if obfs != "salamander":
                    raise UnsupportedCoreProtocolError(
                        f"Unsupported Hysteria2 obfuscation: {obfs}"
                    )
                obfs_password = normalized.get("obfs-password")
                if not obfs_password or len(obfs_password) < 4:
                    raise ValueError(
                        "Hysteria2 Salamander requires obfs-password of at least 4 characters"
                    )
                finalmask["udp"] = [{
                    "type": "salamander",
                    "settings": {"password": obfs_password},
                }]

            quic_params = {}
            congestion = normalized.get("congestion")
            if congestion:
                quic_params["congestion"] = congestion.lower()

            upload_rate = normalized.get("up")
            if upload_rate:
                quic_params["brutalUp"] = upload_rate

            download_rate = normalized.get("down")
            if download_rate:
                quic_params["brutalDown"] = download_rate

            if quic_params:
                finalmask["quicParams"] = quic_params

            if finalmask:
                outbound["streamSettings"]["finalmask"] = finalmask

            return outbound

        if scheme == "vless":
            user_id = normalized["uuid"]

            if not user_id:
                raise ValueError(
                    "VLESS config is missing UUID"
                )

            user = {
                "id": user_id,
                "encryption": "none",
            }

            flow = self._first(query, "flow")

            if flow:
                if flow != "xtls-rprx-vision":
                    raise UnsupportedCoreProtocolError(
                        f"Unsupported VLESS flow: {flow}"
                    )

                user["flow"] = flow

            outbound = {
                "protocol": "vless",
                "tag": "proxy-out",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [user],
                    }],
                },
            }

            query["security"] = [normalized.get("security") or "none"]
            query["type"] = [normalized.get("type") or "tcp"]
            network = normalized.get("type") or "tcp"

            outbound["streamSettings"] = (
                self._build_xray_stream_settings(
                    network,
                    query,
                    host,
                    flow
                )
            )

            return outbound

        if scheme == "trojan":
            password = normalized["password"]

            if not password:
                raise ValueError(
                    "Trojan config is missing password"
                )

            outbound = {
                "protocol": "trojan",
                "tag": "proxy-out",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "password": password,
                    }],
                },
            }

            query["security"] = [normalized.get("security") or "tls"]
            query["type"] = [normalized.get("type") or "tcp"]
            network = normalized.get("type") or "tcp"

            outbound["streamSettings"] = (
                self._build_xray_stream_settings(
                    network,
                    query,
                    host
                )
            )

            return outbound

        if scheme == "ss":
            if normalized.get("plugin"):
                raise UnsupportedCoreProtocolError("Shadowsocks plugins are not supported by Xray tester")
            return {
                "protocol": "shadowsocks", "tag": "proxy-out",
                "settings": {"servers": [{
                    "address": normalized["server"], "port": normalized["port"],
                    "method": normalized["method"], "password": normalized["password"],
                }]},
            }

        raise UnsupportedCoreProtocolError(
            f"Unsupported Xray protocol: {scheme}"
        )

    # =========================================================
    # DNS RESOLUTION
    # =========================================================

    def _resolve_server(self, server):
        try:
            ipaddress.ip_address(server)
            return server

        except ValueError:
            pass

        headers = {
            "Accept": "application/dns-json",
            "Host": self.DOH_HOST,
        }

        def query_record(record_type):
            lookup_started = time.perf_counter()
            _tester_debug("DNS_QUERY_START", hostname=server, record_type=record_type,
                          doh_host=self.DOH_HOST, timeout_connect_s=2, timeout_read_s=3)
            response = requests.get(
                self.DOH_URL,
                params={"name": server, "type": record_type},
                headers=headers,
                timeout=(2, 3),
            )
            response_headers = getattr(response, "headers", {}) or {}
            _tester_debug("DNS_HTTP_RESPONSE", hostname=server, record_type=record_type,
                          http_status=getattr(response, "status_code", None),
                          elapsed_ms=round((time.perf_counter() - lookup_started) * 1000, 1),
                          content_type=response_headers.get("Content-Type"))
            response.raise_for_status()
            try:
                payload = response.json()
            except (ValueError, TypeError) as exc:
                raise DNSResolutionError(
                    f"Invalid DoH response for {server} ({record_type})"
                ) from exc
            if not isinstance(payload, dict) or "Status" not in payload:
                raise DNSResolutionError(
                    f"Malformed DoH response for {server} ({record_type})"
                )
            status = payload.get("Status")
            if status == 3:  # NXDOMAIN: the configured hostname does not exist.
                return []
            if status != 0:
                raise DNSResolutionError(
                    f"DoH returned DNS status {status} for {server} ({record_type})"
                )

            expected_type = 1 if record_type == "A" else 28
            version = 4 if record_type == "A" else 6
            addresses = []
            for answer in payload.get("Answer", []):
                if answer.get("type") != expected_type:
                    continue
                try:
                    address = ipaddress.ip_address(answer.get("data", ""))
                except ValueError:
                    continue
                if address.version == version:
                    addresses.append(str(address))
            _tester_debug("DNS_QUERY_RESULT", hostname=server, record_type=record_type,
                          dns_status=status, addresses=addresses,
                          answer_count=len(payload.get("Answer", [])),
                          elapsed_ms=round((time.perf_counter() - lookup_started) * 1000, 1))
            return addresses

        # Resolve A and AAAA concurrently; prefer IPv4 when available.
        results = {}
        lookup_errors = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {
                pool.submit(query_record, record_type): record_type
                for record_type in ("A", "AAAA")
            }
            for future in as_completed(futures):
                record_type = futures[future]
                try:
                    results[record_type] = future.result()
                except (requests.RequestException, DNSResolutionError) as exc:
                    results[record_type] = []
                    lookup_errors.append(f"{record_type}: {type(exc).__name__}: {exc}")
                    _tester_debug("DNS_QUERY_ERROR", hostname=server, record_type=record_type,
                                  exception=type(exc).__name__, message=str(exc))
                    logger.debug(
                        "DNS %s lookup failed for %s: %s: %s",
                        record_type, server, type(exc).__name__, exc,
                    )

        for record_type in ("A", "AAAA"):
            addresses = results.get(record_type, [])
            if addresses:
                _tester_debug("DNS_RESOLUTION_SELECTED", hostname=server,
                              selected_record_type=record_type, selected_ip=addresses[0],
                              all_results=results)
                return addresses[0]

        _tester_debug("DNS_RESOLUTION_EMPTY", hostname=server,
                      all_results=results, errors=lookup_errors)
        if lookup_errors:
            raise DNSResolutionError(
                f"DNS-over-HTTPS infrastructure failure for {server}: "
                + "; ".join(lookup_errors)
            )
        raise ValueError(f"DNS name has no usable A or AAAA records: {server}")
    def _resolve_outbound_server(self, outbound):
        server = outbound["server"]

        outbound["server"] = self._resolve_server(server)

        return outbound

    def _resolve_xray_outbound_server(self, outbound):
        protocol = outbound["protocol"]

        if protocol in {"vmess", "vless"}:
            server = outbound["settings"]["vnext"][0]["address"]
            outbound["settings"]["vnext"][0]["address"] = (
                self._resolve_server(server)
            )

        elif protocol in {"trojan", "shadowsocks"}:
            server = outbound["settings"]["servers"][0]["address"]
            outbound["settings"]["servers"][0]["address"] = (
                self._resolve_server(server)
            )

        elif protocol == "hysteria":
            server = outbound["settings"]["address"]
            outbound["settings"]["address"] = self._resolve_server(server)

        return outbound

    # =========================================================
    # DOWNLOAD TEST
    # =========================================================

    def _ensure_direct_online(self):
        if not self.internet_monitor.confirm_online():
            raise DirectInternetUnavailable(
                "Direct internet is unavailable; current config test cancelled"
            )

    def _health_204_through_proxy(self, local_port):
        proxies = {
            "http": f"socks5h://127.0.0.1:{local_port}",
            "https": f"socks5h://127.0.0.1:{local_port}",
        }
        failures = []
        for attempt, url in enumerate(self.health_urls, start=1):
            self._ensure_direct_online()
            started = time.perf_counter()
            _tester_debug("HEALTH_HTTPS_ATTEMPT_START", attempt=attempt, url=url, local_port=local_port)
            try:
                with requests.get(
                    url,
                    proxies=proxies,
                    headers={"Cache-Control": "no-cache"},
                    timeout=self.health_connect_timeout,
                    allow_redirects=False,
                ) as response:
                    elapsed_ms = int((time.perf_counter() - started) * 1000)
                    self._ensure_direct_online()
                    _tester_debug("HEALTH_HTTPS_ATTEMPT_RESULT", attempt=attempt, url=url, http_status=response.status_code, elapsed_ms=elapsed_ms)
                    if response.status_code == 204:
                        return True, elapsed_ms, f"HTTP 204 from {url}"
                    failures.append(f"{url}: HTTP {response.status_code}")
            except DirectInternetUnavailable:
                raise
            except requests.RequestException as exc:
                self._ensure_direct_online()
                elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
                _tester_debug("HEALTH_HTTPS_ATTEMPT_ERROR", attempt=attempt, url=url, exception=type(exc).__name__, message=str(exc), elapsed_ms=elapsed_ms)
                failures.append(f"{url}: {type(exc).__name__}: {exc}")
        _tester_debug("HEALTH_HTTPS_FAILED", failures=failures)
        return False, None, "Both proxied HTTPS health endpoints failed: " + " | ".join(failures)

    def _download_once_through_proxy(
        self,
        local_port,
        download_url,
        use_range=False,
        expected_bytes=None,
    ):
        expected_bytes = int(expected_bytes or self.download_bytes)
        proxies = {
            "http": f"socks5h://127.0.0.1:{local_port}",
            "https": f"socks5h://127.0.0.1:{local_port}",
        }
        headers = {
            "Cache-Control": "no-cache",
            "Accept-Encoding": "identity",
        }
        if use_range:
            headers["Range"] = f"bytes=0-{expected_bytes - 1}"

        self._ensure_direct_online()
        started = time.perf_counter()
        downloaded = 0
        _tester_debug(
            "DOWNLOAD_ATTEMPT_START", url=download_url, local_port=local_port,
            expected_bytes=expected_bytes, range_header=headers.get("Range"),
            connect_timeout_s=self.download_connect_timeout,
            ttfb_timeout_s=self.download_ttfb_timeout,
            body_read_timeout_s=self.download_read_timeout,
        )
        headers_received = False
        ttfb_seconds = None

        try:
            with requests.get(
                download_url,
                proxies=proxies,
                headers=headers,
                timeout=(
                    self.download_connect_timeout,
                    self.download_ttfb_timeout
                ),
                stream=True,
                allow_redirects=True,
            ) as response:
                headers_received = True
                ttfb_seconds = time.perf_counter() - started
                response_headers = getattr(response, "headers", {}) or {}
                _tester_debug(
                    "DOWNLOAD_RESPONSE_HEADERS", url=download_url,
                    http_status=getattr(response, "status_code", None), ttfb_ms=round(ttfb_seconds * 1000, 1),
                    content_length=response_headers.get("Content-Length"),
                    content_range=response_headers.get("Content-Range"),
                    content_encoding=response_headers.get("Content-Encoding"),
                    accept_ranges=response_headers.get("Accept-Ranges"),
                )
                response.raise_for_status()
                try:
                    response.raw._fp.fp.raw._sock.settimeout(
                        self.download_read_timeout
                    )
                except (AttributeError, OSError, TypeError):
                    logger.debug(
                        "Could not set independent body read timeout",
                        exc_info=True,
                    )

                body_started = time.perf_counter()
                for chunk in response.iter_content(chunk_size=4096):
                    self._ensure_direct_online()
                    if not chunk:
                        continue
                    remaining = expected_bytes - downloaded
                    if remaining <= 0:
                        break
                    downloaded += min(len(chunk), remaining)
                    if downloaded >= expected_bytes:
                        break

            self._ensure_direct_online()
            body_elapsed = max(time.perf_counter() - body_started, 0.001)
            speed_kbps = downloaded / 1000 / body_elapsed
            if downloaded < expected_bytes:
                _tester_debug(
                    "DOWNLOAD_INCOMPLETE", url=download_url, downloaded_bytes=downloaded,
                    expected_bytes=expected_bytes, speed_kbps=round(speed_kbps, 2),
                    ttfb_ms=round(ttfb_seconds * 1000, 1) if ttfb_seconds is not None else None,
                    body_elapsed_s=round(body_elapsed, 3),
                )
                return (
                    False,
                    speed_kbps,
                    f"Incomplete download: {downloaded}/{expected_bytes} bytes "
                    f"(TTFB={ttfb_seconds:.3f}s, body={body_elapsed:.3f}s)",
                )
            # Speed is a ranking metric only. Slow but complete downloads PASS.
            _tester_debug(
                "DOWNLOAD_COMPLETE", url=download_url, downloaded_bytes=downloaded,
                expected_bytes=expected_bytes, speed_kbps=round(speed_kbps, 2),
                ttfb_ms=round(ttfb_seconds * 1000, 1) if ttfb_seconds is not None else None,
                body_elapsed_s=round(body_elapsed, 3),
            )
            return (
                True,
                speed_kbps,
                f"Downloaded {downloaded} bytes; speed={speed_kbps:.2f} KB/s; "
                f"TTFB={ttfb_seconds:.3f}s; body={body_elapsed:.3f}s",
            )

        except DirectInternetUnavailable:
            raise
        except requests.RequestException as exc:
            self._ensure_direct_online()
            # Measure only the response-body transfer window. TTFB is reported
            # separately and must not dilute the throughput of received bytes.
            body_elapsed = (
                max(time.perf_counter() - body_started, 0.001)
                if headers_received and "body_started" in locals()
                else None
            )
            # Timed-out partial downloads use a fixed 5-second measurement
            # window so their reported speed is comparable across configs.
            partial_speed_window = (
                self.PARTIAL_DOWNLOAD_SPEED_WINDOW_SECONDS
                if downloaded > 0 and isinstance(exc, requests.exceptions.Timeout)
                and headers_received
                else body_elapsed
            )
            speed_kbps = (
                downloaded / 1000 / partial_speed_window
                if downloaded > 0 and partial_speed_window is not None
                else None
            )
            elapsed = max(time.perf_counter() - started, 0.001)
            if isinstance(exc, requests.exceptions.ConnectTimeout):
                phase = "connect"
            elif isinstance(exc, requests.exceptions.ReadTimeout):
                phase = "body-read" if headers_received else "ttfb"
            elif headers_received:
                phase = "body-transfer"
            else:
                phase = "connect-or-ttfb"
            ttfb_text = (
                f"{ttfb_seconds:.3f}s" if ttfb_seconds is not None
                else "not-received"
            )
            _tester_debug(
                "DOWNLOAD_ERROR", url=download_url, phase=phase,
                exception=type(exc).__name__, message=str(exc),
                downloaded_bytes=downloaded, expected_bytes=expected_bytes,
                elapsed_s=round(elapsed, 3),
                body_elapsed_s=round(body_elapsed, 3) if body_elapsed is not None else None,
                partial_speed_window_s=(
                    round(partial_speed_window, 3)
                    if partial_speed_window is not None else None
                ),
                partial_speed_kbps=round(speed_kbps, 2) if speed_kbps is not None else None,
                ttfb_s=ttfb_seconds,
            )
            body_elapsed_text = (
                f"{body_elapsed:.2f}s" if body_elapsed is not None else "unavailable"
            )
            partial_speed_text = (
                f"{speed_kbps:.2f} KB/s" if speed_kbps is not None else "unavailable"
            )
            partial_speed_window_text = (
                f"{partial_speed_window:.2f}s"
                if downloaded > 0 and isinstance(exc, requests.exceptions.Timeout)
                and headers_received
                else body_elapsed_text
            )
            details = (
                f"Download failed during {phase}: {type(exc).__name__}: {exc}; "
                f"received={downloaded}/{expected_bytes}; elapsed={elapsed:.2f}s; "
                f"body_elapsed={body_elapsed_text}; speed_window={partial_speed_window_text}; "
                f"partial_speed={partial_speed_text}; "
                f"TTFB={ttfb_text}; connect_timeout={self.download_connect_timeout:.2f}s; "
                f"ttfb_timeout={self.download_ttfb_timeout:.2f}s; "
                f"body_read_timeout={self.download_read_timeout:.2f}s"
            )
            return False, speed_kbps, details

    def _download_speed_through_proxy(self, local_port):
        download_targets = (
            ("Cloudflare", self.download_url, False),
            ("CacheFly", self.second_download_url, True),
        )
        failures = []
        partial_speeds = []
        for attempt, (name, url, use_range) in enumerate(download_targets, start=1):
            self._ensure_direct_online()
            _tester_debug("SPEED_TARGET_START", attempt=attempt, target=name, url=url, expected_bytes=self.download_bytes, range_enabled=use_range)
            passed, speed, details = self._download_once_through_proxy(
                local_port,
                url,
                use_range=use_range,
                expected_bytes=self.download_bytes,
            )
            _tester_debug("SPEED_TARGET_RESULT", attempt=attempt, target=name, passed=passed, speed_kbps=round(speed, 2) if speed is not None else None, details=details)
            if passed:
                _tester_debug("SPEED_TEST_FINISHED", selected_target=name, fallback_used=(attempt > 1))
                return (
                    True,
                    speed,
                    f"Speed test passed using {name}; {details}",
                )
            if speed is not None and speed > 0:
                partial_speeds.append((speed, name))
            failures.append(f"{name}: {details}")
            if attempt == 1:
                _tester_debug("SPEED_FALLBACK_TRIGGERED", reason=details, next_target="CacheFly")
        # Never combine bytes or durations from separate endpoints. If neither
        # endpoint completed, retain the best independently measured partial
        # throughput (if any) for diagnostics/ranking; otherwise keep NULL.
        if partial_speeds:
            best_partial_speed, best_partial_target = max(partial_speeds, key=lambda item: item[0])
            _tester_debug(
                "SPEED_TEST_PARTIAL_RESULT", selected_target=best_partial_target,
                speed_kbps=round(best_partial_speed, 2),
            )
            return (
                False,
                best_partial_speed,
                f"Both speed-test endpoints failed; best partial throughput from "
                f"{best_partial_target}={best_partial_speed:.2f} KB/s. "
                + " | ".join(failures),
            )
        _tester_debug("SPEED_TEST_UNAVAILABLE", failures=failures)
        return False, None, "Both speed-test endpoints failed with no received body data: " + " | ".join(failures)

    def _health_transfer_through_proxy(self, local_port):
        targets = (
            ("Cloudflare", self.health_download_url, False),
            ("CacheFly", self.health_second_download_url, True),
        )
        failures = []
        for attempt, (name, url, use_range) in enumerate(targets, start=1):
            self._ensure_direct_online()
            _tester_debug("HEALTH_BODY_TARGET_START", attempt=attempt, target=name, url=url, expected_bytes=self.HEALTH_SAMPLE_BYTES, range_enabled=use_range)
            passed, _speed, details = self._download_once_through_proxy(
                local_port,
                url,
                use_range=use_range,
                expected_bytes=self.HEALTH_SAMPLE_BYTES,
            )
            _tester_debug("HEALTH_BODY_TARGET_RESULT", attempt=attempt, target=name, passed=passed, details=details)
            if passed:
                return True, f"{name}: {details}"
            failures.append(f"{name}: {details}")
            if attempt == 1:
                _tester_debug("HEALTH_BODY_FALLBACK_TRIGGERED", reason=details, next_target="CacheFly")
        _tester_debug("HEALTH_BODY_FAILED", failures=failures)
        return False, "Both small health-transfer endpoints failed: " + " | ".join(failures)

    # =========================================================
    # HEALTH AND SPEED CONFIG TEST
    # =========================================================

    def _probe_requests(
        self, local_port, started, core_name, core_log, test_id, stage="all"
    ):
        self._ensure_direct_online()
        if stage not in {"all", "health", "speed"}:
            raise ValueError(f"Unknown probe stage: {stage}")

        health_details = ""
        small_details = ""
        probe_latency_ms = None

        if stage != "speed":
            _tester_debug("TEST_STAGE_START", test_id=test_id, stage="health_https_204", core=core_name, local_port=local_port)
            health_passed, probe_latency_ms, health_details = self._health_204_through_proxy(local_port)
            _tester_debug("TEST_STAGE_RESULT", test_id=test_id, stage="health_https_204", passed=health_passed, latency_ms=probe_latency_ms, details=health_details)
            self._ensure_direct_online()
            if not health_passed:
                return {
                    "status": "inconclusive",
                    "latency_ms": int((time.perf_counter() - started) * 1000),
                    "probe_latency_ms": None,
                    "download_speed_kbps": None,
                    "details": (
                        "INCONCLUSIVE: proxy HTTPS health could not be confirmed "
                        "against either independent endpoint while direct internet "
                        f"was online. {health_details}"
                    ),
                }

            _tester_debug("TEST_STAGE_START", test_id=test_id, stage="health_body_8k", expected_bytes=self.HEALTH_SAMPLE_BYTES)
            small_passed, small_details = self._health_transfer_through_proxy(local_port)
            _tester_debug("TEST_STAGE_RESULT", test_id=test_id, stage="health_body_8k", passed=small_passed, details=small_details)
            self._ensure_direct_online()
            if not small_passed:
                return {
                    "status": "inconclusive",
                    "latency_ms": int((time.perf_counter() - started) * 1000),
                    "probe_latency_ms": probe_latency_ms,
                    "download_speed_kbps": None,
                    "details": (
                        "INCONCLUSIVE: HTTPS 204 succeeded, but the small "
                        f"8 KiB transfer could not be verified. {small_details}"
                    ),
                }

            if stage == "health":
                return {
                    "status": "pass",
                    "latency_ms": int((time.perf_counter() - started) * 1000),
                    "probe_latency_ms": probe_latency_ms,
                    "download_speed_kbps": None,
                    "details": f"HEALTH=PASS; {health_details}; {small_details}; SPEED=PENDING",
                }

        _tester_debug("TEST_STAGE_START", test_id=test_id, stage="speed_download_256k", expected_bytes=self.download_bytes)
        speed_passed, speed_kbps, speed_details = self._download_speed_through_proxy(local_port)
        _tester_debug("TEST_STAGE_RESULT", test_id=test_id, stage="speed_download_256k", passed=speed_passed, speed_kbps=speed_kbps, details=speed_details)
        self._ensure_direct_online()

        if speed_passed:
            speed_status, speed_value = "pass", round(speed_kbps, 2)
        elif speed_kbps is not None and speed_kbps > 0:
            speed_status, speed_value = "partial", round(speed_kbps, 2)
        else:
            speed_status, speed_value = "unavailable", None

        prefix = "HEALTH=PASS; " if stage == "speed" else f"HEALTH=PASS; {health_details}; {small_details}; "
        return {
            "status": "pass",
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "probe_latency_ms": probe_latency_ms,
            "download_speed_kbps": speed_value,
            "details": f"{prefix}SPEED={speed_status}; {speed_details}",
        }

    # =========================================================
    # CORE PROCESS STARTUP
    # =========================================================

    def _run_core_probe(
        self,
        binary,
        core_name,
        config,
        started,
        test_id,
        stage="all",
    ):
        if not os.path.isfile(binary):
            _tester_debug("CORE_BINARY_MISSING", test_id=test_id, core=core_name, binary=binary)
            return {
                "status": "error",
                "latency_ms": None,
                "details": (
                    f"{core_name} executable not found: {binary}"
                ),
            }

        local_port = config["inbounds"][0][
            "port" if core_name == "xray" else "listen_port"
        ]

        with tempfile.TemporaryDirectory(
            prefix=f"proxy-check-{test_id}-"
        ) as temp_dir:

            config_path = os.path.join(
                temp_dir,
                "config.json"
            )

            with open(
                config_path,
                "w",
                encoding="utf-8"
            ) as config_file:
                json.dump(
                    config,
                    config_file,
                    ensure_ascii=False
                )

            _tester_debug("CORE_CONFIG_SUMMARY", test_id=test_id, core=core_name,
                          binary=binary, config_summary=_diagnostic_core_summary(core_name, config),
                          config_file_bytes=os.path.getsize(config_path),
                          debug_log_level=(config.get("log") or {}).get("loglevel")
                              or (config.get("log") or {}).get("level"))
            if core_name == "sing-box":
                check_command = [
                    binary,
                    "check",
                    "-c",
                    config_path,
                ]

                run_command = [
                    binary,
                    "run",
                    "-c",
                    config_path,
                ]

            else:
                check_command = [
                    binary,
                    "run",
                    "-test",
                    "-c",
                    config_path,
                ]

                run_command = [
                    binary,
                    "run",
                    "-c",
                    config_path,
                ]

            _tester_debug("CORE_CONFIG_CHECK_START", test_id=test_id, core=core_name, binary=binary, timeout_s=self.check_timeout)
            check_started = time.perf_counter()
            check = subprocess.run(
                check_command,
                capture_output=True,
                text=True,
                timeout=self.check_timeout,
            )

            _tester_debug(
                "CORE_CONFIG_CHECK_RESULT", test_id=test_id, core=core_name,
                return_code=check.returncode,
                elapsed_ms=round((time.perf_counter() - check_started) * 1000, 1),
                stdout=(check.stdout or "")[-3000:], stderr=(check.stderr or "")[-3000:],
            )
            if check.returncode:
                detail = (
                    check.stderr or check.stdout
                ).strip()[-3000:]

                return {
                    "status": "error",
                    "latency_ms": None,
                    "details": (
                        f"{core_name} rejected config. "
                        f"TEST_ID={test_id}: {detail}"
                    ),
                }

            with tempfile.TemporaryFile(
                mode="w+t",
                encoding="utf-8"
            ) as core_log:

                logger.debug(
                    "[%s] Starting %s | local_socks_port=%s",
                    test_id, core_name, local_port,
                )
                _tester_debug("CORE_PROCESS_START", test_id=test_id, core=core_name, local_port=local_port)

                # stdout and stderr go to the SAME per-test log.
                # This prevents losing useful Xray diagnostics.
                process = subprocess.Popen(
                    run_command,
                    stdout=core_log,
                    stderr=subprocess.STDOUT,
                )
                _tester_debug("CORE_PROCESS_STARTED", test_id=test_id, core=core_name,
                              pid=process.pid, command=run_command,
                              local_socks_host="127.0.0.1", local_socks_port=local_port)

                try:
                    deadline = (
                        time.monotonic()
                        + self.startup_timeout
                    )

                    listener_ready = False

                    while time.monotonic() < deadline:
                        self._ensure_direct_online()
                        if process.poll() is not None:
                            detail = self._read_core_log(
                                core_log,
                                limit=6000
                            )

                            _tester_debug("CORE_EXITED_BEFORE_SOCKS", test_id=test_id, core=core_name, exit_code=process.poll(), core_log=detail)
                            return {
                                "status": "error",
                                "latency_ms": None,
                                "details": (
                                    f"{core_name} exited before opening "
                                    f"local SOCKS listener. "
                                    f"TEST_ID={test_id}. "
                                    f"Core log: {detail}"
                                ),
                            }

                        try:
                            with socket.create_connection(
                                ("127.0.0.1", local_port),
                                timeout=0.2
                            ):
                                listener_ready = True
                                break

                        except OSError as exc:
                            if not hasattr(self, "_last_socks_startup_error"):
                                self._last_socks_startup_error = {}
                            self._last_socks_startup_error[test_id] = (
                                f"{type(exc).__name__}: {exc}"
                            )
                            time.sleep(0.1)

                    if not listener_ready:
                        detail = self._read_core_log(
                            core_log,
                            limit=6000
                        )

                        last_startup_error = getattr(self, "_last_socks_startup_error", {}).get(test_id)
                        _tester_debug("SOCKS_LISTENER_TIMEOUT", test_id=test_id, core=core_name,
                                      local_port=local_port, timeout_s=self.startup_timeout,
                                      last_socket_error=last_startup_error, core_log=detail)
                        message = (
                            f"{core_name} did not open the local SOCKS "
                            f"listener within {self.startup_timeout:g} seconds. "
                            f"TEST_ID={test_id}"
                        )

                        if detail:
                            message += (
                                f"\nCore log:\n{detail}"
                            )

                        return {
                            "status": "error",
                            "latency_ms": None,
                            "details": message,
                        }

                    startup_elapsed_ms = round((time.monotonic() - (deadline - self.startup_timeout)) * 1000, 1)
                    _tester_debug("SOCKS_LISTENER_READY", test_id=test_id, core=core_name,
                                  local_port=local_port, startup_elapsed_ms=startup_elapsed_ms,
                                  pid=process.pid)
                    # SOCKS5 greeting is diagnostic only; it does not affect PASS/FAIL.
                    socks_diag_started = time.perf_counter()
                    socks_diag = {"success": False}
                    try:
                        with socket.create_connection(("127.0.0.1", local_port), timeout=2) as socks:
                            socks.settimeout(2)
                            socks.sendall(b"\x05\x01\x00")
                            greeting = socks.recv(2)
                            socks_diag = {
                                "success": greeting == b"\x05\x00",
                                "response_hex": greeting.hex(),
                                "elapsed_ms": round((time.perf_counter() - socks_diag_started) * 1000, 1),
                            }
                    except Exception as exc:
                        socks_diag = {
                            "success": False,
                            "exception": type(exc).__name__,
                            "message": str(exc),
                            "elapsed_ms": round((time.perf_counter() - socks_diag_started) * 1000, 1),
                        }
                    _tester_debug("SOCKS5_GREETING_RESULT", test_id=test_id, core=core_name,
                                  local_port=local_port, **socks_diag)
                    logger.debug(
                        "[%s] %s SOCKS listener ready | starting download tests",
                        test_id, core_name,
                    )

                    probe_result = self._probe_requests(
                        local_port,
                        started,
                        core_name,
                        core_log,
                        test_id,
                        stage=stage,
                    )
                    _tester_debug("CORE_PROBE_RESULT", test_id=test_id, core=core_name,
                                  status=probe_result.get("status"),
                                  details=probe_result.get("details"),
                                  process_exit_code_before_cleanup=process.poll())
                    return probe_result

                finally:
                    natural_exit_code = process.poll()
                    _tester_debug("CORE_PROCESS_CLEANUP_START", test_id=test_id, core=core_name,
                                  pid=process.pid, already_exited=natural_exit_code is not None,
                                  natural_exit_code=natural_exit_code)
                    _tester_debug("CORE_PROCESS_STOPPING", test_id=test_id, core=core_name,
                                  exit_code_before_terminate=natural_exit_code,
                                  termination_requested=(natural_exit_code is None))
                    if natural_exit_code is None:
                        process.terminate()

                    try:
                        process.wait(timeout=3)

                    except subprocess.TimeoutExpired:
                        _tester_debug("CORE_PROCESS_TERMINATE_TIMEOUT", test_id=test_id, core=core_name,
                                      pid=process.pid, action="kill")
                        process.kill()
                        process.wait()
                    _tester_debug("CORE_PROCESS_STOPPED", test_id=test_id, core=core_name,
                                  pid=process.pid, exit_code=process.poll(),
                                  was_running_before_cleanup=(natural_exit_code is None),
                                  runtime_log_tail=self._read_core_log(core_log, limit=12000))

    # =========================================================
    # SING-BOX TEST
    # =========================================================

    def _probe_through_sing_box(self, link, test_id, stage="all"):
        started = time.perf_counter()

        outbound = self._build_outbound(link)

        outbound = self._resolve_outbound_server(
            outbound
        )

        if self.debug_enabled and outbound.get("type") != "hysteria2":
            _tester_debug("PROXY_SERVER_TCP_DIAGNOSTIC", test_id=test_id, core="sing-box",
                          server=outbound.get("server"), port=outbound.get("server_port"),
                          **_diagnose_tcp_reachability(outbound.get("server"), outbound.get("server_port")))
        elif self.debug_enabled:
            _tester_debug("PROXY_SERVER_TCP_DIAGNOSTIC_SKIPPED", test_id=test_id, core="sing-box",
                          protocol=outbound.get("type"), reason="UDP-based transport; TCP probe is not applicable")
        local_port = self._unused_port()

        config = {
            "log": {
                "level": "debug" if self.debug_enabled else "warning"
            },
            "inbounds": [{
                "type": "socks",
                "tag": "test-in",
                "listen": "127.0.0.1",
                "listen_port": local_port,
            }],
            "outbounds": [
                outbound
            ],
            "route": {
                "final": "proxy-out"
            },
        }

        return self._run_core_probe(
            self.sing_box_bin,
            "sing-box",
            config,
            started,
            test_id,
            stage=stage,
        )

    # =========================================================
    # XRAY TEST
    # =========================================================

    def _probe_through_xray(self, link, test_id, stage="all"):
        started = time.perf_counter()

        outbound = self._build_xray_outbound(link)

        outbound = self._resolve_xray_outbound_server(
            outbound
        )

        server = outbound["settings"]["vnext"][0]["address"] if outbound["protocol"] in {"vmess", "vless"} else (
            outbound["settings"]["servers"][0]["address"] if outbound["protocol"] in {"trojan", "shadowsocks"}
            else outbound["settings"].get("address")
        )
        port = outbound["settings"]["vnext"][0]["port"] if outbound["protocol"] in {"vmess", "vless"} else (
            outbound["settings"]["servers"][0]["port"] if outbound["protocol"] in {"trojan", "shadowsocks"}
            else outbound["settings"].get("port")
        )
        if self.debug_enabled and outbound["protocol"] != "hysteria":
            _tester_debug("PROXY_SERVER_TCP_DIAGNOSTIC", test_id=test_id, core="xray",
                          server=server, port=port, **_diagnose_tcp_reachability(server, port))
        elif self.debug_enabled:
            _tester_debug("PROXY_SERVER_TCP_DIAGNOSTIC_SKIPPED", test_id=test_id, core="xray",
                          protocol=outbound["protocol"], reason="UDP-based transport; TCP probe is not applicable")

        local_port = self._unused_port()

        config = {
            "log": {
                "loglevel": self.xray_log_level
            },
            "inbounds": [{
                "tag": "test-in",
                "listen": "127.0.0.1",
                "port": local_port,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": True,
                    "userLevel": 0,
                },
            }],
            "outbounds": [
                outbound
            ],
        }

        return self._run_core_probe(
            self.xray_bin,
            "xray",
            config,
            started,
            test_id,
            stage=stage,
        )

    # =========================================================
    # TEST DISPATCH
    # =========================================================

    def _probe_through_proxy(self, link, test_id, stage="all"):
        scheme = link.partition("://")[0].strip().lower()
        # Hysteria2 is converted to Xray's native hysteria outbound (version 2).
        if scheme == "ssr":
            raise UnsupportedCoreProtocolError(
                "ShadowsocksR is not supported by the configured test cores"
            )
        if self.test_core == "sing-box":
            return self._probe_through_sing_box(
                link,
                test_id,
                stage=stage,
            )

        if self.test_core == "xray":
            return self._probe_through_xray(
                link,
                test_id,
                stage=stage,
            )

        raise ValueError(
            f"Unknown test core: {self.test_core}"
        )

    # =========================================================
    # SINGLE CONFIG TEST
    # =========================================================

    def test_link(self, link: str, stage="all"):
        started = time.perf_counter()

        test_id = self._next_test_id()

        scheme = link.partition("://")[0].lower()

        try:
            self._ensure_direct_online()
            parsed_config = parse_config(link)
            _tester_debug(
                "CONFIG_TEST_START", test_id=test_id, protocol=scheme,
                server=parsed_config.get("server"), port=parsed_config.get("port"),
                core=self.test_core,
            )
            result = self._probe_through_proxy(
                link,
                test_id,
                stage=stage,
            )

        except DirectInternetUnavailable as exc:
            result = {
                "status": "cancel",
                "latency_ms": None,
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "details": f"CANCELLED: {exc}; result not persisted",
            }

        except UnsupportedCoreProtocolError as exc:
            result = {
                "status": "inconclusive",
                "latency_ms": None,
                "details": f"INCONCLUSIVE: valid protocol is unsupported by selected core: {exc}",
            }

        except DNSResolutionError as exc:
            if not self.internet_monitor.confirm_online():
                result = {
                    "status": "cancel",
                    "latency_ms": None,
                    "probe_latency_ms": None,
                    "download_speed_kbps": None,
                    "details": (
                        "CANCELLED: direct internet was lost during DNS resolution; "
                        "result not persisted"
                    ),
                }
            else:
                result = {
                    "status": "inconclusive",
                    "latency_ms": None,
                    "details": f"INCONCLUSIVE: DNS resolver infrastructure failed: {exc}",
                }

        except ValueError as exc:
            if not self.internet_monitor.confirm_online():
                result = {
                    "status": "cancel",
                    "latency_ms": None,
                    "probe_latency_ms": None,
                    "download_speed_kbps": None,
                    "details": (
                        "CANCELLED: direct internet was lost during config resolution; "
                        "result not persisted"
                    ),
                }
            else:
                result = {
                    "status": "fail",
                    "latency_ms": None,
                    "details": str(exc),
                }

        except FileNotFoundError as exc:
            result = {
                "status": "error",
                "latency_ms": None,
                "details": str(exc),
            }

        except (
            subprocess.TimeoutExpired,
            requests.RequestException,
            OSError
        ) as exc:
            latency_ms = int(
                (time.perf_counter() - started) * 1000
            )

            result = {
                "status": "error",
                "latency_ms": latency_ms,
                "details": (
                    f"Tester infrastructure failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
            }

        except Exception as exc:
            result = {
                "status": "error",
                "latency_ms": None,
                "details": (
                    f"Tester error: "
                    f"{type(exc).__name__}: {exc}"
                ),
            }

        result.setdefault(
            "probe_latency_ms",
            None
        )

        result.setdefault(
            "download_speed_kbps",
            None
        )

        result["test_id"] = test_id

        result["test_duration_ms"] = int(
            (time.perf_counter() - started) * 1000
        )

        _tester_debug(
            "CONFIG_TEST_FINISHED", test_id=test_id, protocol=scheme,
            status=result["status"], duration_ms=result["test_duration_ms"],
            probe_latency_ms=result.get("probe_latency_ms"),
            download_speed_kbps=result.get("download_speed_kbps"),
            details=result.get("details"),
        )
        stage_name = str(stage or "all").strip().lower()

        if stage_name == "health":
            probe_latency = result.get("probe_latency_ms")
            probe_text = (
                f"{probe_latency} ms" if probe_latency is not None else "N/A"
            )
            duration = result.get("test_duration_ms")
            duration_text = f"{duration} ms" if duration is not None else "N/A"
            print(
                f"CONFIG TEST | {link} | STAGE=HEALTH"
                f" | RESULT={str(result.get('status', 'unknown')).upper()}"
                f" | PROBE_LATENCY={probe_text}"
                f" | DURATION={duration_text}"
                f" | DETAILS={result.get('details', 'N/A')}",
                flush=True,
            )
        elif stage_name == "speed":
            details = str(result.get("details", ""))
            speed_status = "unknown"
            for detail_part in details.split(";"):
                detail_part = detail_part.strip()
                if detail_part.upper().startswith("SPEED="):
                    speed_status = detail_part.split("=", 1)[1].strip().upper()
                    break

            speed = result.get("download_speed_kbps")
            speed_text = f"{speed:.2f} KB/s" if speed is not None else "N/A"
            duration = result.get("test_duration_ms")
            duration_text = f"{duration} ms" if duration is not None else "N/A"
            print(
                f"CONFIG TEST | {link} | STAGE=SPEED"
                f" | HEALTH_RESULT=PASS"
                f" | RESULT={speed_status}"
                f" | SPEED={speed_text}"
                f" | DURATION={duration_text}"
                f" | DETAILS={details or 'N/A'}",
                flush=True,
            )
        else:
            print(
                f"CONFIG TEST | {link} | STAGE=ALL"
                f" | RESULT={str(result.get('status', 'unknown')).upper()}"
                f" | PROBE_LATENCY={result.get('probe_latency_ms', 'N/A')}"
                f" | SPEED={result.get('download_speed_kbps', 'N/A')}"
                f" | DETAILS={result.get('details', 'N/A')}",
                flush=True,
            )

        return result

    # =========================================================
    # PENDING TEST QUEUE
    # =========================================================

    def _run_test_with_hard_timeout(self, link, stage):
        """Run production tests in a process that can be forcibly terminated.

        Tests that deliberately replace test_link (unit tests/custom callers)
        keep their in-process behavior. Production ConfigTester.test_link runs
        in a spawned child, so a stuck resolver, socket call, or core cannot
        strand a ThreadPoolExecutor thread forever.
        """
        bound_method = getattr(self.test_link, "__func__", None)
        if bound_method is not ConfigTester.test_link:
            return self.test_link(link, stage=stage)

        try:
            timeout = float(os.getenv("PROXY_TEST_HARD_TIMEOUT", "120"))
        except (TypeError, ValueError):
            timeout = 120.0
        timeout = max(10.0, timeout)
        started = time.perf_counter()

        context = multiprocessing.get_context("spawn")
        receive_connection, send_connection = context.Pipe(duplex=False)
        process = context.Process(
            target=_isolated_config_test_worker,
            args=(link, stage, send_connection),
            name="ConfigTestWorker",
        )

        try:
            process.start()
            send_connection.close()

            if receive_connection.poll(timeout):
                try:
                    result = receive_connection.recv()
                except EOFError:
                    result = {
                        "status": "error",
                        "latency_ms": None,
                        "probe_latency_ms": None,
                        "download_speed_kbps": None,
                        "test_duration_ms": None,
                        "details": (
                            "Tester worker exited without returning a result "
                            f"(exit_code={process.exitcode})"
                        ),
                    }
                process.join(timeout=2)
                if process.is_alive():
                    _terminate_isolated_process(process)
                return result

            elapsed_ms = int((time.perf_counter() - started) * 1000)
            _terminate_isolated_process(process)
            message = (
                f"INCONCLUSIVE: per-config hard timeout after {timeout:.0f}s; "
                "isolated tester and its core process tree were terminated"
            )
            print(
                f"⏱️ CONFIG TEST TIMEOUT | stage={stage} | "
                f"duration_ms={elapsed_ms} | action=worker_process_tree_terminated",
                flush=True,
            )
            return {
                "status": "inconclusive",
                "latency_ms": None,
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "test_duration_ms": elapsed_ms,
                "details": message,
            }
        finally:
            receive_connection.close()
            try:
                send_connection.close()
            except Exception:
                pass
            if process.pid is not None and process.is_alive():
                _terminate_isolated_process(process)
            if process.pid is not None:
                process.close()

    def run_pending_tests(self, limit: int = 100, cycle_started_at=None):
        limit = max(0, min(limit, 100))
        if limit == 0:
            return 0
        if not self.internet_monitor.confirm_online():
            print("⏸️ Testing paused: direct internet unavailable", flush=True)
            return 0

        pending = self.database.fetch_pending_configs(
            limit=limit, cycle_started_at=cycle_started_at
        )
        if not pending:
            return 0

        tested = 0
        interrupted = False
        group_size = 20

        def persist_result(item, result):
            nonlocal tested
            self.database.mark_config_result(
                item["link_hash"],
                status=result["status"],
                latency_ms=result.get("latency_ms"),
                details=result.get("details", ""),
                probe_latency_ms=result.get("probe_latency_ms"),
                download_speed_kbps=result.get("download_speed_kbps"),
                test_duration_ms=result.get("test_duration_ms"),
                test_core=self.test_core,
            )
            tested += 1

        # Worker.py requests batches of 100. Each batch is split into five
        # health groups; speed tests are drained serially between those groups.
        for batch_start in range(0, len(pending), 100):
            batch = pending[batch_start:batch_start + 100]
            for group_start in range(0, len(batch), group_size):
                group = batch[group_start:group_start + group_size]
                group_number = group_start // group_size + 1
                print(
                    f"🧪 Batch group {group_number}/5: health stage "
                    f"for {len(group)} configs",
                    flush=True,
                )

                health_results = {}
                with ThreadPoolExecutor(max_workers=self.test_workers) as pool:
                    futures = {
                        pool.submit(self._run_test_with_hard_timeout, item["link"], stage="health"): item
                        for item in group
                    }
                    for future in as_completed(futures):
                        item = futures[future]
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = {
                                "status": "error", "latency_ms": None,
                                "probe_latency_ms": None, "download_speed_kbps": None,
                                "test_duration_ms": None, "test_id": None,
                                "details": f"Tester health worker error: {type(exc).__name__}: {exc}",
                            }
                        health_results[item["link_hash"]] = (item, result)

                if not self.internet_monitor.confirm_online():
                    interrupted = True

                speed_queue = [
                    (item, result)
                    for item, result in health_results.values()
                    if result.get("status") == "pass"
                ]
                print(
                    f"📋 Health group complete: {len(speed_queue)}/{len(group)} PASS; "
                    f"speed queue={len(speed_queue)}",
                    flush=True,
                )

                speed_completed = set()
                # Only this loop performs 256 KiB speed tests: strictly one
                # at a time, with no health worker from this group running.
                for queue_index, (item, health_result) in enumerate(speed_queue, start=1):
                    if interrupted or not self.internet_monitor.confirm_online():
                        interrupted = True
                        break
                    print(
                        f"🚀 Speed test {queue_index}/{len(speed_queue)}",
                        flush=True,
                    )
                    try:
                        speed_result = self._run_test_with_hard_timeout(item["link"], stage="speed")
                    except Exception as exc:
                        speed_result = {
                            "status": "error",
                            "download_speed_kbps": None,
                            "test_duration_ms": None,
                            "details": f"Tester speed worker error: {type(exc).__name__}: {exc}",
                        }

                    if speed_result.get("status") == "cancel" or not self.internet_monitor.confirm_online():
                        interrupted = True
                        break

                    speed_completed.add(item["link_hash"])
                    # Speed-stage startup/download errors cannot overturn the
                    # already confirmed health PASS; they only leave its speed
                    # metric unavailable.
                    health_result["download_speed_kbps"] = speed_result.get("download_speed_kbps")
                    health_result["details"] = (
                        f"{health_result.get('details', '')}; "
                        f"{speed_result.get('details', 'SPEED=unavailable')}"
                    )
                    health_result["test_duration_ms"] = (
                        (health_result.get("test_duration_ms") or 0)
                        + (speed_result.get("test_duration_ms") or 0)
                    )

                # Persist each config once, after its health group and eligible
                # speed queue have both finished. Preserve health PASS on an
                # internet interruption, but do not persist explicit CANCELs.
                for item, result in health_results.values():
                    if result.get("status") == "cancel":
                        interrupted = True
                        continue
                    if (
                        result.get("status") == "pass"
                        and item["link_hash"] not in speed_completed
                    ):
                        result["details"] = (
                            f"{result.get('details', '')}; "
                            "SPEED=not_run_due_to_interruption"
                        )
                    persist_result(item, result)

                if interrupted:
                    break
            if interrupted:
                break

        if interrupted or not self.internet_monitor.is_online():
            print("⏸️ Internet interruption detected; archive_failed skipped", flush=True)
        else:
            self.database.archive_failed()
        return tested
