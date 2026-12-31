import base64
import hashlib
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
from urllib.parse import urlsplit

import requests

from app.db import Database
from app.config_parser import PROTOCOL_FIELDS, parse_config
from app.extended_protocols import (
    UnsupportedConfigFormatError,
    parse_extended_config,
    prepare_singbox_config,
    prepare_xray_config,
    _normalize_probe_xray_dns,
)


logger = logging.getLogger(__name__)


class InvalidConfigError(ValueError):
    """A source link is malformed or cannot be normalized into a valid config."""


def _safe_link_label(link):
    """Log protocol and endpoint identity without credentials, paths or query data."""
    raw = str(link or "")
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:12]
    try:
        parsed = urlsplit(raw)
        scheme = (parsed.scheme or "native-config").lower()
        host = parsed.hostname
        port = parsed.port
        endpoint = f"{host}:{port}" if host and port else (host or "endpoint-unavailable")
        return f"{scheme}://{endpoint} [id={digest}]"
    except Exception:
        return f"config [id={digest}]"


def _configured_proxy_test_timeout():
    try:
        value = float(os.getenv("PROXY_TEST_HARD_TIMEOUT", "60"))
    except (TypeError, ValueError):
        value = 60.0
    return min(120.0, max(15.0, value))

def _config_result_reason(details):
    """Collapse verbose failure details into actionable, non-secret categories."""
    value = str(details or "").lower()
    categories = (
        ("DNS_RESOLVER", ("dns resolver infrastructure failed", "unable to pin")),
        ("INVALID_BASE64", ("invalid base64", "invalid utf-8")),
        ("INVALID_ENDPOINT", ("missing server or port", "invalid server endpoint")),
        ("INVALID_PORT", ("port could not be cast", "invalid server port", "port is out of range")),
        ("HOP_INTERVAL", ("hop_interval", "hop interval")),
        ("CORE_CONFIG_REJECTED", ("rejected config", "rejected the final prepared config")),
        ("CORE_STARTUP", ("exited before opening", "process startup", "core binary")),
        ("HEALTH_ENDPOINT", ("both independent endpoint", "either independent endpoint", "https 204", "small 8 kib")),
        ("UNSUPPORTED_FEATURE", ("unsupported", "not supported")),
        ("INVALID_CONFIG", ("invalid_config", "incomplete ", "invalid config")),
    )
    for category, needles in categories:
        if any(needle in value for needle in needles):
            return category
    prefix = value.split(":", 1)[0].strip()
    return prefix.upper()[:48] if prefix else "OTHER"


def _isolated_config_test_worker(link, stage, result_connection):
    """Run one config test in a killable process boundary."""
    tester = None
    try:
        if os.name == "posix":
            # The core process inherits this group so a timeout can kill the
            # tester and its core child together.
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
                "status": "inconclusive",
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

_DIAGNOSTIC_FILE_LOCK = threading.Lock()
_DIAGNOSTIC_SECRET_PATTERNS = (
    __import__("re").compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\\s@]+@"),
    __import__("re").compile(r"(?i)\\b(vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|wireguard)://[^\\s\"'<>]+"),
    __import__("re").compile(r"(?i)\\b(uuid|password|passwd|secret|token|private[_ -]?key)\\b\\s*[:=]\\s*[^,\\s]+"),
    __import__("re").compile(r"(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\b"),
)

def _redact_diagnostic_text(value, limit=65536):
    text = str(value or "")
    for pattern in _DIAGNOSTIC_SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    if len(text) > limit:
        text = text[-limit:] + "\\n[TRUNCATED]"
    return text

def _append_test_diagnostic(result):
    """Persist one complete, secret-redacted result per config for post-run analysis."""
    path = os.getenv("BACKEND_TEST_DIAGNOSTICS_FILE", "").strip()
    if not path:
        return
    try:
        record = dict(result)
        record["details"] = _redact_diagnostic_text(record.get("details"), 12000)
        diagnostics = record.get("diagnostics")
        if isinstance(diagnostics, dict):
            diagnostics = dict(diagnostics)
            stderr = diagnostics.get("bridge_stderr")
            if stderr:
                diagnostics["bridge_stderr"] = _redact_diagnostic_text(stderr, 65536)
            record["diagnostics"] = diagnostics
        encoded = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
        with _DIAGNOSTIC_FILE_LOCK:
            with open(path, "a", encoding="utf-8") as stream:
                stream.write(encoded + "\\n")
                stream.flush()
    except Exception as exc:
        logger.exception("Unable to persist per-config diagnostics: %s", exc)


def _diagnostic_core_summary(core_name, config):
    """Return useful core settings without exposing UUIDs, passwords or keys."""
    try:
        outbound = (config.get("outbounds") or [{}])[0]
        if core_name == "sing-box":
            tls = outbound.get("tls") or {}
            transport = outbound.get("transport") or {}
            return {
                "protocol": outbound.get("type"),
                "server": outbound.get("server"),
                "port": outbound.get("server_port"),
                "network": transport.get("type", "tcp"),
                "security": "tls" if tls.get("enabled") else "none",
                "tls_server_name": tls.get("server_name"),
                "transport_settings": {
                    key: value for key, value in transport.items() if key != "type"
                },
            }
        if core_name == "xray":
            stream = outbound.get("streamSettings") or {}
            settings = outbound.get("settings") or {}
            target = (settings.get("vnext") or settings.get("servers") or [{}])[0]
            tls = stream.get("tlsSettings") or stream.get("realitySettings") or {}
            return {
                "protocol": outbound.get("protocol"),
                "server": target.get("address"),
                "port": target.get("port"),
                "network": stream.get("network", "raw"),
                "security": stream.get("security", "none"),
                "tls_server_name": tls.get("serverName"),
            }
        raise ValueError(f"Unsupported diagnostic core: {core_name}")
    except Exception as exc:
        return {"summary_error": f"{type(exc).__name__}: {exc}"}


def _diagnose_tcp_reachability(host, port, timeout=2.0):
    """Best-effort TCP reachability diagnostic; never raises into the test path."""
    started = time.monotonic()
    try:
        with socket.create_connection((str(host), int(port)), timeout=max(0.2, min(float(timeout), 3.0))):
            return {"tcp_reachable": True, "tcp_error": None,
                    "tcp_elapsed_ms": round((time.monotonic() - started) * 1000, 1)}
    except Exception as exc:
        return {"tcp_reachable": False,
                "tcp_error": f"{type(exc).__name__}: {exc}",
                "tcp_elapsed_ms": round((time.monotonic() - started) * 1000, 1)}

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

    # 512 KiB speed sample; health validation uses a separate 8 KiB transfer.
    DOWNLOAD_TEST_BYTES = 512 * 1024
    HEALTH_SAMPLE_BYTES = 8 * 1024
    PARTIAL_DOWNLOAD_SPEED_WINDOW_SECONDS = 5.0

    def __init__(self, database: Database):
        self.database = database
        self.internet_monitor = DirectInternetMonitor()
        self.debug_enabled = os.getenv("TESTER_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}

        # Backend uses the same pinned Hiddify Core engine as the Android app
        # and Probe. No legacy parser, sing-box, Xray or fallback is permitted.
        self.hiddify_bridge_bin = os.getenv("HIDDIFY_CORE_BRIDGE_BIN", "").strip().strip('"')
        self.test_core = "hiddify-core"
        if not self.hiddify_bridge_bin:
            logger.error("HIDDIFY_CORE_BRIDGE_BIN is not configured; Backend tests cannot run without Hiddify Core")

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

        logger.info(
            "ConfigTester initialized | core=%s | workers=%s",
            self.test_core, self.test_workers,
        )
        _tester_debug(
            "TESTER_INITIALIZED", core=self.test_core, workers=self.test_workers,
            download_bytes=self.DOWNLOAD_TEST_BYTES,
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
                "__down?bytes=524288"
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
            float(os.getenv("CORE_CHECK_TIMEOUT", "30"))
        )

        self.startup_timeout = max(
            5.0,
            float(os.getenv("CORE_STARTUP_TIMEOUT", "30"))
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
        """Decode standard or URL-safe Base64 for compatibility tests/tools."""
        normalized = str(data).strip()
        if not normalized:
            raise ValueError("Base64 payload must be non-empty text")
        try:
            has_urlsafe = any(char in normalized for char in "-_")
            has_standard = any(char in normalized for char in "+/")
            if has_urlsafe and has_standard:
                raise ValueError("Mixed standard and URL-safe Base64 alphabets")
            if has_urlsafe:
                normalized = normalized.translate(str.maketrans("-_", "+/"))
            padded = normalized + "=" * (-len(normalized) % 4)
            return base64.b64decode(
                padded.encode("ascii"), validate=True
            ).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError, binascii.Error, ValueError) as exc:
            raise ValueError("Invalid Base64/UTF-8 payload") from exc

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
    # DNS RESOLUTION
    # =========================================================

    @staticmethod
    def _is_unusable_dns_answer(address):
        if (
            address.is_unspecified or address.is_loopback
            or address.is_link_local or address.is_multicast
        ):
            return True
        if address.version == 4:
            return address in ipaddress.ip_network("10.10.34.0/24")
        return address in ipaddress.ip_network("2001:4188:2:600:10:10:34:0/120")

    @staticmethod
    def _extract_endpoint_host(value):
        value = str(value or "").strip()
        if value.startswith("["):
            close = value.find("]")
            return value[1:close] if close > 1 else value
        if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit():
            return value.rsplit(":", 1)[0]
        return value

    @staticmethod
    def _pin_xray_hostname(config, hostname, resolved_ip):
        try:
            ipaddress.ip_address(hostname)
            return
        except ValueError:
            pass
        dns = config.setdefault("dns", {})
        if not isinstance(dns, dict):
            raise ValueError("Invalid Xray dns object while pinning proxy hostname")
        hosts = dns.setdefault("hosts", {})
        if not isinstance(hosts, dict):
            raise ValueError("Invalid Xray dns.hosts object while pinning proxy hostname")
        # Keep the original hostname in outbound.address so TLS SNI and
        # certificate verification continue to use the provider's domain.
        hosts.setdefault(hostname, resolved_ip)

    @staticmethod
    def _pin_singbox_hostname(config, hostname, resolved_ip, resolver_target):
        try:
            ipaddress.ip_address(hostname)
            return
        except ValueError:
            pass
        dns = config.setdefault("dns", {})
        if not isinstance(dns, dict):
            raise ValueError("Invalid sing-box dns object while pinning proxy hostname")
        servers = dns.setdefault("servers", [])
        if not isinstance(servers, list):
            raise ValueError("Invalid sing-box dns.servers while pinning proxy hostname")
        if not dns.get("final"):
            usable_default = next((
                server for server in servers
                if isinstance(server, dict) and server.get("type") != "hosts"
                and isinstance(server.get("tag"), str) and server.get("tag")
            ), None)
            if usable_default is not None:
                dns["final"] = usable_default["tag"]
            else:
                used_tags = {
                    server.get("tag") for server in servers
                    if isinstance(server, dict) and isinstance(server.get("tag"), str)
                }
                local_tag = "gm-backend-local-dns"
                suffix = 2
                while local_tag in used_tags:
                    local_tag = f"gm-backend-local-dns-{suffix}"
                    suffix += 1
                servers.append({"type": "local", "tag": local_tag, "prefer_go": True})
                dns["final"] = local_tag

        hosts_server = next((
            server for server in servers
            if isinstance(server, dict) and server.get("type") == "hosts"
            and isinstance(server.get("predefined"), dict)
            and isinstance(server.get("tag"), str) and server.get("tag")
        ), None)
        if hosts_server is None:
            used_tags = {
                server.get("tag") for server in servers
                if isinstance(server, dict) and isinstance(server.get("tag"), str)
            }
            tag = "gm-backend-bootstrap-hosts"
            suffix = 2
            while tag in used_tags:
                tag = f"gm-backend-bootstrap-hosts-{suffix}"
                suffix += 1
            hosts_server = {"type": "hosts", "tag": tag, "predefined": {}}
            servers.insert(0, hosts_server)
        hosts_server["predefined"].setdefault(hostname, [resolved_ip])
        if isinstance(resolver_target, dict) and not resolver_target.get("domain_resolver"):
            resolver_target["domain_resolver"] = {
                "server": hosts_server["tag"],
                "strategy": "prefer_ipv4",
            }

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
                if address.version != version:
                    continue
                if self._is_unusable_dns_answer(address):
                    _tester_debug(
                        "DNS_UNUSABLE_ANSWER_REJECTED",
                        hostname=server,
                        record_type=record_type,
                        address=str(address),
                    )
                    continue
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

        _tester_debug("TEST_STAGE_START", test_id=test_id, stage="speed_download_512k", expected_bytes=self.download_bytes)
        speed_passed, speed_kbps, speed_details = self._download_speed_through_proxy(local_port)
        _tester_debug("TEST_STAGE_RESULT", test_id=test_id, stage="speed_download_512k", passed=speed_passed, speed_kbps=speed_kbps, details=speed_details)
        self._ensure_direct_online()

        if speed_passed:
            speed_status, speed_value = "PASS", round(speed_kbps, 2)
        else:
            # No minimum throughput threshold: only full transfer is PASS.
            speed_status = "FAIL"
            speed_value = round(speed_kbps, 2) if speed_kbps is not None else None

        prefix = "HEALTH=PASS; " if stage == "speed" else f"HEALTH=PASS; {health_details}; {small_details}; "
        return {
            "status": "pass" if speed_passed or stage != "speed" else "fail",
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "probe_latency_ms": probe_latency_ms,
            "download_speed_kbps": speed_value,
            "details": f"{prefix}SPEED={speed_status}; {speed_details}",
        }

    # =========================================================
    # CORE PROCESS STARTUP
    # =========================================================

    def _run_singbox_probe(
        self,
        binary,
        core_name,
        config,
        started,
        test_id,
        stage="all",
        after_config_check=None,
    ):
        if not os.path.isfile(binary):
            _tester_debug("CORE_BINARY_MISSING", test_id=test_id, core=core_name, binary=binary)
            return {
                "status": "inconclusive",
                "latency_ms": None,
                "details": (
                    f"{core_name} executable not found: {binary}"
                ),
            }

        inbound = config["inbounds"][0]
        local_port = int(inbound.get("listen_port") or inbound.get("port"))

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
                check_command = [binary, "check", "-c", config_path]
                run_command = [binary, "run", "-c", config_path]
            elif core_name == "xray":
                check_command = [binary, "run", "-test", "-config", config_path]
                run_command = [binary, "run", "-config", config_path]
            else:
                raise ValueError(f"Unsupported Backend core: {core_name}")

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
                    "status": "inconclusive",
                    "latency_ms": None,
                    "details": (
                        f"{core_name} rejected config. "
                        f"TEST_ID={test_id}: {detail}"
                    ),
                }

            # The selected core's config validator must accept the generated
            # config before external DNS resolution is attempted.
            if after_config_check is not None:
                config = after_config_check(config)
                with open(config_path, "w", encoding="utf-8") as config_file:
                    json.dump(config, config_file, ensure_ascii=False)
                _tester_debug(
                    "CORE_CONFIG_POST_VALIDATION_PREPARED",
                    test_id=test_id,
                    core=core_name,
                    config_file_bytes=os.path.getsize(config_path),
                )
                # DNS bootstrap pinning and static-host injection happen after
                # the first validation. Validate the exact final document too;
                # otherwise a resolver callback can introduce a malformed
                # domain_resolver/hosts section that is never checked.
                _tester_debug("CORE_CONFIG_FINAL_CHECK_START", test_id=test_id, core=core_name)
                final_check = subprocess.run(
                    check_command,
                    capture_output=True,
                    text=True,
                    timeout=self.check_timeout,
                )
                _tester_debug(
                    "CORE_CONFIG_FINAL_CHECK_RESULT",
                    test_id=test_id,
                    core=core_name,
                    return_code=final_check.returncode,
                    stdout=(final_check.stdout or "")[-3000:],
                    stderr=(final_check.stderr or "")[-3000:],
                )
                if final_check.returncode:
                    detail = (final_check.stderr or final_check.stdout).strip()[-3000:]
                    return {
                        "status": "inconclusive",
                        "latency_ms": None,
                        "details": (
                            f"{core_name} rejected the final prepared config. "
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

                # stdout and stderr go to the same per-test log.
                # This preserves useful sing-box diagnostics.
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
                                "status": "inconclusive",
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
                            "status": "inconclusive",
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

    def _probe_through_singbox(self, link, test_id, stage="all"):
        """Run the authoritative Backend config test using sing-box."""
        from gm_engine.singbox import (
            ConversionError,
            normalize_legacy_identity,
            render_config,
        )

        started = time.perf_counter()
        extended = parse_extended_config(link)
        if extended is not None:
            if extended.get("engine") != "sing-box":
                raise UnsupportedCoreProtocolError("Native Xray configuration requires the Xray auxiliary core")
            local_port = self._unused_port()
            config = prepare_singbox_config(extended["config"], local_port)

            def resolve_native_targets(validated_config):
                for outbound in validated_config.get("outbounds", []):
                    server = outbound.get("server")
                    if server and outbound.get("type") not in {"direct", "block", "dns"}:
                        hostname = self._extract_endpoint_host(server)
                        resolved = self._resolve_server(hostname)
                        self._pin_singbox_hostname(validated_config, hostname, resolved, outbound)
                for endpoint in validated_config.get("endpoints", []):
                    for peer in endpoint.get("peers", []):
                        server = peer.get("address")
                        if server:
                            hostname = self._extract_endpoint_host(server)
                            resolved = self._resolve_server(hostname)
                            self._pin_singbox_hostname(validated_config, hostname, resolved, endpoint)
                return validated_config

            result = self._run_singbox_probe(
                self.singbox_bin, "sing-box", config, started, test_id,
                stage=stage, after_config_check=resolve_native_targets,
            )
            result["test_core"] = "sing-box"
            return result

        identity = parse_config(link)
        try:
            descriptor = normalize_legacy_identity(identity)
            config = render_config(descriptor)
        except ConversionError as exc:
            if exc.code in {"UNSUPPORTED_FEATURE", "UNSUPPORTED_PROTOCOL"}:
                raise UnsupportedCoreProtocolError(str(exc)) from exc
            raise ValueError(str(exc)) from exc
        local_port = self._unused_port()
        config["inbounds"][0]["listen_port"] = local_port

        def resolve_after_singbox_validation(validated_config):
            outbounds = validated_config.get("outbounds") or []
            endpoints = validated_config.get("endpoints") or []
            outbound_by_tag = {
                item.get("tag"): item for item in outbounds
                if isinstance(item, dict) and item.get("tag")
            }
            endpoint_by_tag = {
                item.get("tag"): item for item in endpoints
                if isinstance(item, dict) and item.get("tag")
            }
            selected_tag = (validated_config.get("route") or {}).get("final")
            visited = set()
            targets = []

            def visit(tag):
                if not isinstance(tag, str) or not tag or tag in visited:
                    return
                visited.add(tag)
                item = outbound_by_tag.get(tag) or endpoint_by_tag.get(tag)
                if not isinstance(item, dict):
                    return
                kind = str(item.get("type") or "").lower()
                if kind in {"selector", "urltest"}:
                    for member in item.get("outbounds") or []:
                        visit(member)
                    return
                if kind in {"direct", "block", "dns", "loopback"}:
                    return
                server = item.get("server")
                if isinstance(server, str) and server.strip():
                    targets.append((self._extract_endpoint_host(server), item))
                for peer in item.get("peers") or []:
                    if not isinstance(peer, dict):
                        continue
                    endpoint = peer.get("server") or peer.get("endpoint") or peer.get("address")
                    if isinstance(endpoint, str) and endpoint.strip():
                        targets.append((self._extract_endpoint_host(endpoint), item))

            visit(selected_tag)
            route_rules = (validated_config.get("route") or {}).get("rules") or []
            for rule in route_rules:
                if not isinstance(rule, dict):
                    continue
                raw = rule.get("outbound")
                if isinstance(raw, str):
                    visit(raw)
                elif isinstance(raw, list):
                    for member in raw:
                        visit(member)
            for server in (validated_config.get("dns") or {}).get("servers") or []:
                if isinstance(server, dict):
                    visit(server.get("detour"))

            resolved_count = 0
            literal_ip_count = 0
            hostname_count = 0
            unresolved = []
            seen_hosts = set()
            for hostname, resolver_target in targets:
                if not hostname or hostname in seen_hosts:
                    continue
                seen_hosts.add(hostname)
                try:
                    ipaddress.ip_address(hostname)
                    literal_ip_count += 1
                    continue
                except ValueError:
                    hostname_count += 1
                try:
                    resolved = self._resolve_server(hostname)
                except DNSResolutionError as exc:
                    unresolved.append(hostname)
                    _tester_debug(
                        "PROXY_SERVER_DNS_PIN_FAILED",
                        test_id=test_id,
                        core="sing-box",
                        hostname=hostname,
                        error=str(exc),
                    )
                    continue
                self._pin_singbox_hostname(validated_config, hostname, resolved, resolver_target)
                resolved_count += 1
                if self.debug_enabled:
                    port = resolver_target.get("server_port") or resolver_target.get("port")
                    diagnostic = {}
                    if port:
                        try:
                            diagnostic = _diagnose_tcp_reachability(resolved, port)
                        except Exception as exc:  # diagnostics must not affect verdicts
                            diagnostic = {"tcp_diagnostic_error": f"{type(exc).__name__}: {exc}"}
                    _tester_debug(
                        "PROXY_SERVER_TCP_DIAGNOSTIC",
                        test_id=test_id,
                        core="sing-box",
                        hostname=hostname,
                        server=resolved,
                        port=port,
                        **diagnostic,
                    )
            if targets and literal_ip_count + resolved_count == 0:
                raise DNSResolutionError(
                    "Unable to resolve any selected sing-box proxy endpoint; unresolved="
                    + (",".join(unresolved) if unresolved else "<none recorded>")
                )
            _tester_debug(
                "SINGBOX_PROXY_HOSTS_PINNED",
                test_id=test_id,
                selected_tag=selected_tag,
                target_count=len(targets),
                resolved_count=resolved_count,
                literal_ip_count=literal_ip_count,
                hostname_count=hostname_count,
                unresolved_count=len(unresolved),
            )
            return validated_config

        result = self._run_singbox_probe(
            self.singbox_bin,
            "sing-box",
            config,
            started,
            test_id,
            stage=stage,
            after_config_check=resolve_after_singbox_validation,
        )
        result["test_core"] = "sing-box"
        return result

    def _probe_through_xray(self, link, test_id, stage="all"):
        """Fallback only for descriptors rejected by the strict sing-box renderer."""
        from gm_engine.singbox import normalize_legacy_identity
        from gm_engine.xray import XrayConversionError, render_config

        if not self.xray_bin or not os.path.isfile(self.xray_bin):
            raise UnsupportedCoreProtocolError(
                "Xray fallback is required but its pinned executable is unavailable"
            )
        extended = parse_extended_config(link)
        if extended is not None:
            if extended.get("engine") != "xray":
                raise UnsupportedCoreProtocolError("Configuration is not an Xray-native format")
            local_port = self._unused_port()
            config = prepare_xray_config(extended["config"], local_port)
            started = time.perf_counter()

            def resolve_native_xray_targets(validated_config):
                for outbound in validated_config.get("outbounds", []):
                    settings = outbound.get("settings") or {}
                    targets = settings.get("vnext") or settings.get("servers") or []
                    for target in targets:
                        hostname = target.get("address")
                        if hostname:
                            self._pin_xray_hostname(
                                validated_config, hostname, self._resolve_server(hostname)
                            )
                    if outbound.get("protocol") == "masque":
                        address = settings.get("address")
                        if address:
                            hostname = self._extract_endpoint_host(address)
                            self._pin_xray_hostname(
                                validated_config, hostname, self._resolve_server(hostname)
                            )
                return validated_config

            result = self._run_singbox_probe(
                self.xray_bin, "xray", config, started, test_id,
                stage=stage, after_config_check=resolve_native_xray_targets,
            )
            result["test_core"] = "xray"
            return result

        identity = parse_config(link)
        try:
            descriptor = normalize_legacy_identity(identity)
            local_port = self._unused_port()
            config = render_config(descriptor, local_port)
        except (XrayConversionError, ValueError) as exc:
            code = getattr(exc, "code", "INVALID_CONFIG")
            if code in {"UNSUPPORTED_FEATURE", "UNSUPPORTED_PROTOCOL"}:
                raise UnsupportedCoreProtocolError(f"Xray cannot represent descriptor: {exc}") from exc
            raise ValueError(str(exc)) from exc

        started = time.perf_counter()

        def resolve_after_xray_validation(validated_config):
            outbounds = validated_config.get("outbounds") or []
            proxy = next((
                item for item in outbounds
                if isinstance(item, dict) and item.get("protocol") not in {"freedom", "blackhole", "dns", "loopback"}
            ), None)
            if proxy is None or not proxy.get("tag"):
                raise ValueError("Rendered Xray config has no proxy-capable outbound")
            _normalize_probe_xray_dns(validated_config, proxy["tag"])
            settings = proxy.get("settings") or {}
            target = (settings.get("vnext") or settings.get("servers") or [{}])[0]
            original_server = target["address"]
            resolved = self._resolve_server(original_server)
            self._pin_xray_hostname(validated_config, original_server, resolved)
            if self.debug_enabled:
                _tester_debug(
                    "PROXY_SERVER_TCP_DIAGNOSTIC", test_id=test_id, core="xray",
                    server=resolved, port=target["port"],
                    **_diagnose_tcp_reachability(resolved, target["port"]),
                )
            return validated_config

        result = self._run_singbox_probe(
            self.xray_bin, "xray", config, started, test_id,
            stage=stage, after_config_check=resolve_after_xray_validation,
        )
        result["test_core"] = "xray"
        return result

    # =========================================================
    # HIDDIFY CORE BRIDGE
    # =========================================================

    def _probe_through_hiddify(self, link, test_id, stage="all"):
        """Run the pinned Hiddify Core parser, lifecycle and official DownloadTest API."""
        binary = getattr(self, "hiddify_bridge_bin", "")
        if not binary or not os.path.isfile(binary):
            raise FileNotFoundError(
                f"Pinned Hiddify Core bridge executable is unavailable: {binary or '<unset>'}"
            )

        request_payload = json.dumps(
            {"config": link, "stage": stage},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        _tester_debug(
            "HIDDIFY_CORE_BRIDGE_START",
            test_id=test_id,
            bridge=binary,
            stage=stage,
            input_bytes=len(request_payload.encode("utf-8")),
        )
        bridge_started = time.perf_counter()
        bridge_timeout = _configured_proxy_test_timeout()
        try:
            completed = subprocess.run(
                [binary],
                input=request_payload,
                capture_output=True,
                text=True,
                timeout=bridge_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            self._ensure_direct_online()
            stdout_bytes = len(exc.stdout or b"")
            stderr_bytes = len(exc.stderr or b"")
            return {
                "status": "inconclusive",
                "latency_ms": int((time.perf_counter() - bridge_started) * 1000),
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "details": f"Hiddify Core bridge timed out after {bridge_timeout:.1f}s",
                "test_core": "hiddify-core",
                "diagnostics": {
                    "bridge_process": {
                        "timed_out": True,
                        "timeout_seconds": bridge_timeout,
                        "stdout_bytes": stdout_bytes,
                        "stderr_bytes": stderr_bytes,
                    }
                },
            }
        self._ensure_direct_online()
        stderr_bytes = len((completed.stderr or "").encode("utf-8", errors="replace"))
        stdout_bytes = len((completed.stdout or "").encode("utf-8", errors="replace"))
        bridge_meta = {
            "timed_out": False,
            "exit_code": completed.returncode,
            "duration_ms": int((time.perf_counter() - bridge_started) * 1000),
            "stdout_bytes": stdout_bytes,
            "stderr_bytes": stderr_bytes,
        }
        if completed.returncode != 0:
            _tester_debug(
                "HIDDIFY_CORE_BRIDGE_EXIT",
                test_id=test_id,
                return_code=completed.returncode,
                stdout_bytes=stdout_bytes,
                stderr_bytes=stderr_bytes,
            )
        try:
            payload = json.loads((completed.stdout or "").strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError) as exc:
            return {
                "status": "inconclusive",
                "latency_ms": bridge_meta["duration_ms"],
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "details": (
                    "Hiddify Core bridge returned no valid JSON result; "
                    f"exit={completed.returncode}; stdout_bytes={stdout_bytes}; stderr_bytes={stderr_bytes}"
                ),
                "test_core": "hiddify-core",
                "diagnostics": {"bridge_process": bridge_meta, "json_decode_error": str(exc)},
            }
        if not isinstance(payload, dict):
            return {
                "status": "inconclusive",
                "latency_ms": bridge_meta["duration_ms"],
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "details": f"Hiddify Core bridge returned unexpected JSON type: {type(payload).__name__}",
                "test_core": "hiddify-core",
                "diagnostics": {"bridge_process": bridge_meta},
            }

        actual_revision = str(payload.get("core_revision") or "")
        expected_revision = "aabc19ac44a7137f9f809ca781a1a086116dd999"
        if actual_revision != expected_revision:
            return {
                "status": "inconclusive",
                "latency_ms": bridge_meta["duration_ms"],
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "details": (
                    "Hiddify Core bridge revision mismatch: "
                    f"expected={expected_revision}, actual={actual_revision or '<missing>'}"
                ),
                "test_core": "hiddify-core",
                "diagnostics": {
                    "bridge_process": bridge_meta,
                    "expected_core_revision": expected_revision,
                    "actual_core_revision": actual_revision or None,
                },
            }
        if not isinstance(payload.get("diagnostics"), dict):
            payload["diagnostics"] = {}
        payload["diagnostics"]["bridge_process"] = bridge_meta
        # The bridge stderr contains Core-side diagnostics (not the config payload).
        # Keep a bounded, redacted tail so failures outside LogListener are observable.
        if completed.stderr:
            payload["diagnostics"]["bridge_stderr"] = _redact_diagnostic_text(completed.stderr, 65536)
        payload["diagnostics"]["bridge_stderr_total_bytes"] = stderr_bytes
        if completed.returncode != 0:
            payload["status"] = "inconclusive"
            payload["details"] = (
                str(payload.get("details") or "Hiddify Core bridge exited abnormally")
                + f"; bridge_exit_code={completed.returncode}"
            )
        # Capability/parser rejections are final Hiddify Core results.
        # This Backend deliberately has no alternate engine or fallback path.
        status = str(payload.get("status") or "inconclusive").lower()
        if status not in {"pass", "fail", "inconclusive", "cancel"}:
            raise RuntimeError(f"Hiddify Core bridge returned invalid status: {status}")
        payload["test_core"] = "hiddify-core"
        _tester_debug(
            "HIDDIFY_CORE_BRIDGE_RESULT",
            test_id=test_id,
            status=status,
            core_revision=actual_revision,
            probe_latency_ms=payload.get("probe_latency_ms"),
            download_speed_kbps=payload.get("download_speed_kbps"),
            details=payload.get("details"),
            diagnostics=payload.get("diagnostics"),
            capability_rejection=payload.get("capability_rejection", False),
            skipped_links=payload.get("skipped_links", 0),
            stderr_bytes=stderr_bytes,
        )
        return payload

    # =========================================================
    # TEST DISPATCH
    # =========================================================

    def _probe_through_proxy(self, link, test_id, stage="all"):
        """Run every Backend test exclusively through the pinned Hiddify Core RPC bridge."""
        if not getattr(self, "hiddify_bridge_bin", ""):
            raise FileNotFoundError(
                "HIDDIFY_CORE_BRIDGE_BIN is required; alternate engines are disabled"
            )
        return self._probe_through_hiddify(link, test_id, stage=stage)

    # =========================================================
    # SINGLE CONFIG TEST
    # =========================================================

    def test_link(self, link: str, stage="all"):
        started = time.perf_counter()

        test_id = self._next_test_id()

        log_label = _safe_link_label(link)
        scheme = link.partition("://")[0].lower()
        if "://" not in link or len(scheme) > 32 or any(ch.isspace() for ch in scheme):
            scheme = "native-config"

        try:
            # Hiddify Core's official Parse RPC is the only parser used for testing.
            # Do not pre-parse/rewrite configs with Backend-specific protocol adapters.
            try:
                parsed_link = urlsplit(link)
                scheme = (parsed_link.scheme or "native-config").lower()
                if len(scheme) > 32 or any(ch.isspace() for ch in scheme):
                    scheme = "native-config"
                server = parsed_link.hostname
                port = parsed_link.port
            except (TypeError, ValueError):
                scheme, server, port = "native-config", None, None

            self._ensure_direct_online()
            _tester_debug(
                "CONFIG_TEST_START", test_id=test_id, protocol=scheme,
                server=server, port=port, core="hiddify-core",
                parser="Hiddify Core Parse RPC", stage=stage,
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

        except InvalidConfigError as exc:
            result = {
                "status": "fail",
                "latency_ms": None,
                "details": f"INVALID_CONFIG: {exc}",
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
                "status": "inconclusive",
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
                "status": "inconclusive",
                "latency_ms": latency_ms,
                "details": (
                    f"Tester infrastructure failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
            }

        except Exception as exc:
            result = {
                "status": "inconclusive",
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
        result.setdefault("test_core", "hiddify-core")
        result.setdefault("diagnostics", {})

        result["test_id"] = test_id
        result["config_id"] = hashlib.sha256(
            str(link).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        result["stage"] = str(stage or "all").strip().lower()
        result["protocol"] = scheme

        result["test_duration_ms"] = int(
            (time.perf_counter() - started) * 1000
        )
        result["diagnostics"] = result.get("diagnostics") if isinstance(result.get("diagnostics"), dict) else {}
        result["diagnostics"]["identity"] = {
            "test_id": test_id,
            "config_id": result["config_id"],
            "stage": result["stage"],
            "protocol": scheme,
            "endpoint": _safe_link_label(link),
        }
        result["diagnostics"]["timing"] = {
            "total_duration_ms": result["test_duration_ms"],
        }
        _append_test_diagnostic(result)

        _tester_debug(
            "CONFIG_TEST_FINISHED", test_id=test_id, protocol=scheme,
            status=result["status"], duration_ms=result["test_duration_ms"],
            probe_latency_ms=result.get("probe_latency_ms"),
            download_speed_kbps=result.get("download_speed_kbps"),
            details=result.get("details"),
        )

        # Keep Actions logs bounded: expose only a digest of the complete result
        # plus non-sensitive routing/status fields. Full details remain in SQLite.
        result_payload = json.dumps(
            result, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
        )
        result_sha256 = hashlib.sha256(result_payload.encode("utf-8")).hexdigest()
        print(
            "CONFIG_TEST_RESULT_HASH | "
            f"config_id={result['config_id']} "
            f"result_sha256={result_sha256} "
            f"stage={result['stage']} "
            f"status={str(result.get('status', 'unknown')).upper()} "
            f"core={result.get('test_core', 'hiddify-core')}",
            flush=True,
        )

        return result

    # =========================================================
    # PENDING TEST QUEUE
    # =========================================================

    def _run_test_with_hard_timeout(self, link, stage, timeout_seconds=None):
        """Run production tests in a process that can be forcibly terminated.

        Tests that deliberately replace test_link (unit tests/custom callers)
        keep their in-process behavior. Production ConfigTester.test_link runs
        in a spawned child, so a stuck resolver, socket call, or core cannot
        strand a ThreadPoolExecutor thread forever.
        """
        bound_method = getattr(self.test_link, "__func__", None)
        if bound_method is not ConfigTester.test_link:
            return self.test_link(link, stage=stage)

        if timeout_seconds is None:
            try:
                timeout = float(os.getenv("PROXY_TEST_HARD_TIMEOUT", "120"))
            except (TypeError, ValueError):
                timeout = 120.0
            timeout = min(120.0, max(10.0, timeout))
        else:
            # Health + Speed share one 120-second per-config budget.
            timeout = min(120.0, max(0.1, float(timeout_seconds)))
        started = time.perf_counter()

        context = multiprocessing.get_context("spawn")
        receive_connection, send_connection = context.Pipe(duplex=False)
        process = context.Process(
            target=_isolated_config_test_worker,
            args=(link, stage, send_connection),
            name="ConfigTestWorker",
        )

        # multiprocessing.Process.start() can itself block (for example, when
        # the runner is under process/resource pressure). Run it in a daemon
        # supervisor thread so startup is covered by the same per-config
        # deadline as the actual test.
        try:
            startup_timeout = float(os.getenv("PROXY_TEST_START_TIMEOUT", "15"))
        except (TypeError, ValueError):
            startup_timeout = 15.0
        startup_timeout = min(30.0, max(0.1, startup_timeout))

        start_finished = threading.Event()
        start_lock = threading.Lock()
        start_state = {"done": False, "cancel": False, "error": None, "closed": False}

        def start_worker_process():
            try:
                process.start()
            except BaseException as exc:
                start_state["error"] = exc
            finally:
                try:
                    send_connection.close()
                except Exception:
                    pass
                with start_lock:
                    start_state["done"] = True
                    cancel_after_start = start_state["cancel"]
                if cancel_after_start and process.pid is not None:
                    try:
                        _terminate_isolated_process(process)
                    finally:
                        try:
                            process.close()
                        except Exception:
                            pass
                        with start_lock:
                            start_state["closed"] = True
                start_finished.set()

        starter = threading.Thread(
            target=start_worker_process,
            name="ConfigTestProcessStarter",
            daemon=True,
        )

        try:
            starter.start()
            startup_budget = min(startup_timeout, timeout)
            if not start_finished.wait(startup_budget):
                # Coordinate with the starter thread to close the narrow race
                # where process.start() returns at the same instant as timeout.
                with start_lock:
                    start_state["cancel"] = True
                    startup_finished = start_state["done"]
                    startup_error = start_state["error"]
                if startup_finished and process.pid is not None:
                    _terminate_isolated_process(process)
                    process.close()
                    with start_lock:
                        start_state["closed"] = True

                elapsed_ms = int((time.perf_counter() - started) * 1000)
                print(
                    f"⏱️ CONFIG STARTUP TIMEOUT | stage={stage} | "
                    f"duration_ms={elapsed_ms} | startup_limit_s={startup_budget:.1f}",
                    flush=True,
                )
                return {
                    "status": "inconclusive",
                    "latency_ms": None,
                    "probe_latency_ms": None,
                    "download_speed_kbps": None,
                    "test_duration_ms": elapsed_ms,
                    "details": (
                        "INCONCLUSIVE: process startup timed out before the "
                        "isolated config tester could start"
                    ),
                }

            startup_error = start_state["error"]
            if startup_error is not None:
                elapsed_ms = int((time.perf_counter() - started) * 1000)
                print(
                    f"⚠️ CONFIG STARTUP ERROR | stage={stage} | "
                    f"error={type(startup_error).__name__}: {startup_error}",
                    flush=True,
                )
                return {
                    "status": "inconclusive",
                    "latency_ms": None,
                    "probe_latency_ms": None,
                    "download_speed_kbps": None,
                    "test_duration_ms": elapsed_ms,
                    "details": (
                        "INCONCLUSIVE: isolated tester process could not start: "
                        f"{type(startup_error).__name__}: {startup_error}"
                    ),
                }

            remaining_timeout = max(0.0, timeout - (time.perf_counter() - started))
            if remaining_timeout > 0 and receive_connection.poll(remaining_timeout):
                try:
                    result = receive_connection.recv()
                except EOFError:
                    result = {
                        "status": "inconclusive",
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
            timeout_result = {
                "event": "CONFIG_TEST_RESULT",
                "test_id": f"timeout-{int(time.time())}-{hashlib.sha256(str(link).encode('utf-8', errors='replace')).hexdigest()[:12]}",
                "config_id": hashlib.sha256(str(link).encode("utf-8", errors="replace")).hexdigest()[:12],
                "stage": str(stage or "all").strip().lower(),
                "protocol": str(link).partition("://")[0].lower() or "native-config",
                "test_core": "hiddify-core",
                "status": "inconclusive",
                "latency_ms": elapsed_ms,
                "probe_latency_ms": None,
                "download_speed_kbps": None,
                "test_duration_ms": elapsed_ms,
                "details": message,
                "diagnostics": {
                    "engine": "hiddify-core",
                    "worker_timeout_seconds": timeout,
                    "worker_process_tree_terminated": True,
                },
            }
            print(
                f"⏱️ CONFIG TEST TIMEOUT | stage={stage} | "
                f"duration_ms={elapsed_ms} | action=worker_process_tree_terminated",
                flush=True,
            )
            print(
                "CONFIG_TEST_RESULT_JSON | "
                + json.dumps(timeout_result, ensure_ascii=False, sort_keys=True, default=str),
                flush=True,
            )
            return timeout_result
        finally:
            receive_connection.close()
            if start_finished.is_set():
                try:
                    send_connection.close()
                except Exception:
                    pass
                if process.pid is not None and process.is_alive():
                    _terminate_isolated_process(process)
                with start_lock:
                    should_close_process = (
                        process.pid is not None and not start_state["closed"]
                    )
                    if should_close_process:
                        start_state["closed"] = True
                if should_close_process:
                    process.close()

    def run_pending_tests(self, limit: int = 100, cycle_started_at=None, deadline_monotonic=None):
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
        per_config_timeout = _configured_proxy_test_timeout()

        def persist_result(item, result):
            nonlocal tested
            # Health failures use the direct-route verdict captured immediately
            # after that config's Health test. Speed failures get a fresh check
            # after Speed, immediately before the deletion decision.
            if str(result.get("status", "")).lower() == "fail":
                direct_online = bool(result.pop("_direct_internet_after_health", False))
            else:
                direct_online = self.internet_monitor.confirm_online()
            print(
                f"🛡️ DELETE GUARD | hash={str(item['link_hash'])[:12]} "
                f"| direct_internet_online={direct_online} "
                f"| health={str(result.get('status', '')).upper()}",
                flush=True,
            )
            self.database.mark_config_result(
                item["link_hash"],
                status=result["status"],
                latency_ms=result.get("latency_ms"),
                details=result.get("details", ""),
                probe_latency_ms=result.get("probe_latency_ms"),
                download_speed_kbps=result.get("download_speed_kbps"),
                test_duration_ms=result.get("test_duration_ms"),
                test_core=result.get("test_core", self.test_core),
                direct_internet_online=direct_online,
            )
            tested += 1

        # Restore durable stage checkpoints left by an interrupted runner.
        progress_by_hash = {
            item["link_hash"]: (
                self.database.get_backend_test_progress(item["link_hash"], cycle_started_at)
                if hasattr(self.database, "get_backend_test_progress") else {}
            )
            for item in pending
        }

        # Callers may request up to 100 configs. Each batch is split into
        # groups of 20; speed tests are drained serially between those groups.
        for batch_start in range(0, len(pending), 100):
            batch = pending[batch_start:batch_start + 100]
            group_count = (len(batch) + group_size - 1) // group_size
            for group_start in range(0, len(batch), group_size):
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    print("RUN_BUDGET_EXHAUSTED before next group; stage checkpoints retained", flush=True)
                    interrupted = True
                    break
                group = batch[group_start:group_start + group_size]
                group_number = group_start // group_size + 1
                print(
                    f"🧪 Batch group {group_number}/{group_count}: health stage "
                    f"for {len(group)} configs",
                    flush=True,
                )

                health_results = {}
                for item in group:
                    saved = progress_by_hash.get(item["link_hash"], {}).get("health")
                    if isinstance(saved, dict):
                        health_results[item["link_hash"]] = (item, dict(saved), 0.0)

                def run_health_stage(item):
                    config_started = time.monotonic()
                    print(
                        f"🔎 CONFIG TEST START | stage=HEALTH | "
                        f"hash={str(item['link_hash'])[:12]}",
                        flush=True,
                    )
                    try:
                        result = self._run_test_with_hard_timeout(
                            item["link"], stage="health", timeout_seconds=per_config_timeout
                        )
                    except Exception as exc:
                        result = {
                            "status": "inconclusive", "latency_ms": None,
                            "probe_latency_ms": None, "download_speed_kbps": None,
                            "test_duration_ms": None, "test_id": None,
                            "test_core": "hiddify-core", "stage": "health",
                            "config_id": str(item["link_hash"])[:12],
                            "details": f"Tester health worker error: {type(exc).__name__}: {exc}",
                            "diagnostics": {"worker_exception": {"type": type(exc).__name__, "message": str(exc)}},
                        }
                        print(
                            "CONFIG_TEST_RESULT_JSON | " + json.dumps({
                                "event": "CONFIG_TEST_RESULT",
                                "test_id": None,
                                "config_id": result["config_id"],
                                "stage": "health",
                                "test_core": "hiddify-core",
                                "status": result["status"],
                                "details": result["details"],
                                "diagnostics": result["diagnostics"],
                            }, ensure_ascii=False, sort_keys=True, default=str),
                            flush=True,
                        )

                    # Take an independent direct-Internet snapshot right after
                    # this config's Health stage, before any other config's
                    # Speed stage can delay the deletion decision.
                    direct_after_health = self.internet_monitor.confirm_online()
                    result["_direct_internet_after_health"] = direct_after_health
                    print(
                        f"🌐 DIRECT CHECK AFTER HEALTH | "
                        f"hash={str(item['link_hash'])[:12]} "
                        f"| online={direct_after_health} "
                        f"| health={str(result.get('status', '')).upper()}",
                        flush=True,
                    )
                    elapsed_seconds = time.monotonic() - config_started
                    save_stage = getattr(self.database, "save_backend_test_stage", None)
                    if str(result.get("status", "")).lower() != "cancel" and save_stage is not None:
                        save_stage(item["link_hash"], cycle_started_at, "health", result)
                    return result, elapsed_seconds

                if self.test_workers <= 1:
                    # The scheduled runner intentionally uses one worker. Run
                    # it without an executor thread around multiprocessing spawn.
                    for item in group:
                        if item["link_hash"] in health_results:
                            continue
                        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                            print("RUN_BUDGET_EXHAUSTED during Health stage; remaining configs left pending", flush=True)
                            interrupted = True
                            break
                        result, health_elapsed_seconds = run_health_stage(item)
                        health_results[item["link_hash"]] = (
                            item, result, health_elapsed_seconds
                        )
                else:
                    with ThreadPoolExecutor(max_workers=self.test_workers) as pool:
                        futures = {
                            pool.submit(run_health_stage, item): item
                            for item in group if item["link_hash"] not in health_results
                        }
                        for future in as_completed(futures):
                            item = futures[future]
                            result, health_elapsed_seconds = future.result()
                            health_results[item["link_hash"]] = (
                                item, result, health_elapsed_seconds
                            )

                if not self.internet_monitor.confirm_online():
                    interrupted = True

                speed_queue = [
                    (item, result, health_elapsed_seconds)
                    for item, result, health_elapsed_seconds in health_results.values()
                    if result.get("status") == "pass"
                ]
                status_counts = {
                    status: sum(
                        1 for _item, result, _elapsed in health_results.values()
                        if str(result.get("status", "")).lower() == status
                    )
                    for status in ("pass", "fail", "inconclusive", "cancel")
                }
                reason_counts = {}
                for _item, result, _elapsed in health_results.values():
                    reason = _config_result_reason(result.get("details"))
                    reason_counts[reason] = reason_counts.get(reason, 0) + 1
                top_reasons = sorted(
                    reason_counts.items(), key=lambda pair: (-pair[1], pair[0])
                )[:5]
                print(
                    f"📋 Health group complete: {len(speed_queue)}/{len(group)} PASS; "
                    f"speed queue={len(speed_queue)}; statuses={status_counts}; "
                    f"top_reasons={top_reasons}",
                    flush=True,
                )

                speed_completed = set()
                speed_results = {}
                for item, _health, _elapsed in speed_queue:
                    saved_speed = progress_by_hash.get(item["link_hash"], {}).get("speed")
                    if isinstance(saved_speed, dict):
                        speed_completed.add(item["link_hash"])
                        speed_results[item["link_hash"]] = saved_speed
                # Only this loop performs 512 KiB speed tests: strictly one
                # at a time, with no health worker from this group running.
                for queue_index, (item, health_result, health_elapsed_seconds) in enumerate(speed_queue, start=1):
                    if item["link_hash"] in speed_completed:
                        continue
                    if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                        print("RUN_BUDGET_EXHAUSTED during Speed stage; checkpoints retained", flush=True)
                        interrupted = True
                        break
                    if interrupted or not self.internet_monitor.confirm_online():
                        interrupted = True
                        break
                    print(
                        f"🚀 Speed test {queue_index}/{len(speed_queue)}",
                        flush=True,
                    )
                    # Queue wait between the Health and Speed batches is not
                    # test execution time; only Health's own runtime consumes
                    # the shared 120-second per-config budget.
                    remaining_seconds = per_config_timeout - health_elapsed_seconds
                    if remaining_seconds <= 0:
                        speed_result = {
                            "status": "inconclusive",
                            "download_speed_kbps": None,
                            "test_duration_ms": None,
                            "details": (
                                f"INCONCLUSIVE: total per-config hard timeout after "
                                f"{per_config_timeout:.0f}s; Speed was not started"
                            ),
                        }
                    else:
                        try:
                            speed_result = self._run_test_with_hard_timeout(
                                item["link"], stage="speed",
                                timeout_seconds=remaining_seconds,
                            )
                        except Exception as exc:
                            speed_result = {
                                "status": "inconclusive",
                                "download_speed_kbps": None,
                                "test_duration_ms": None,
                                "test_core": "hiddify-core", "stage": "speed",
                                "config_id": str(item["link_hash"])[:12],
                                "details": f"Tester speed worker error: {type(exc).__name__}: {exc}",
                                "diagnostics": {"worker_exception": {"type": type(exc).__name__, "message": str(exc)}},
                            }
                            print(
                                "CONFIG_TEST_RESULT_JSON | " + json.dumps({
                                    "event": "CONFIG_TEST_RESULT",
                                    "test_id": None,
                                    "config_id": speed_result["config_id"],
                                    "stage": "speed",
                                    "test_core": "hiddify-core",
                                    "status": speed_result["status"],
                                    "details": speed_result["details"],
                                    "diagnostics": speed_result["diagnostics"],
                                }, ensure_ascii=False, sort_keys=True, default=str),
                                flush=True,
                            )

                    if speed_result.get("status") == "cancel" or not self.internet_monitor.confirm_online():
                        interrupted = True
                        break

                    save_stage = getattr(self.database, "save_backend_test_stage", None)
                    if save_stage is not None:
                        save_stage(item["link_hash"], cycle_started_at, "speed", speed_result)
                    speed_results[item["link_hash"]] = speed_result
                    progress_by_hash.setdefault(item["link_hash"], {})["speed"] = speed_result
                    speed_completed.add(item["link_hash"])
                    # Health is the acceptance verdict. Speed is an independent
                    # metric and must never erase a confirmed Health PASS.
                    speed_status = (
                        "PASS" if speed_result.get("status") == "pass"
                        else "FAIL" if speed_result.get("status") == "fail"
                        else "INCONCLUSIVE"
                    )
                    speed_details = str(speed_result.get("details") or "")
                    if "SPEED=" not in speed_details.upper():
                        speed_details = f"SPEED={speed_status}; {speed_details}"
                    health_result["download_speed_kbps"] = speed_result.get("download_speed_kbps")
                    health_result["details"] = (
                        f"{health_result.get('details', '')}; {speed_details}"
                    )
                    health_result["test_duration_ms"] = (
                        (health_result.get("test_duration_ms") or 0)
                        + (speed_result.get("test_duration_ms") or 0)
                    )

                # Commit terminal config results only after all required stages
                # are checkpointed. Health failures need no Speed stage.
                for item, result, _health_elapsed_seconds in health_results.values():
                    if result.get("status") == "cancel":
                        interrupted = True
                        continue
                    if result.get("status") == "pass":
                        speed_result = speed_results.get(item["link_hash"])
                        if speed_result is None:
                            # Keep the Health checkpoint pending until its
                            # independent Speed stage has a durable result.
                            continue
                        speed_status = (
                            "PASS" if speed_result.get("status") == "pass"
                            else "FAIL" if speed_result.get("status") == "fail"
                            else "INCONCLUSIVE"
                        )
                        speed_details = str(speed_result.get("details") or "")
                        if "SPEED=" not in speed_details.upper():
                            speed_details = f"SPEED={speed_status}; {speed_details}"
                        result["download_speed_kbps"] = speed_result.get("download_speed_kbps")
                        result["details"] = f"{result.get('details','')}; {speed_details}"
                        result["test_duration_ms"] = (
                            (result.get("test_duration_ms") or 0) +
                            (speed_result.get("test_duration_ms") or 0)
                        )
                    health_status = str(result.get("status", "inconclusive")).upper()
                    if health_status == "PASS":
                        speed_result = speed_results.get(item["link_hash"])
                        if speed_result is None:
                            download_status = "NOT_RUN"
                            speed_value = None
                        else:
                            raw_speed_status = str(speed_result.get("status", "inconclusive")).lower()
                            download_status = {
                                "pass": "PASS",
                                "fail": "FAIL",
                                "inconclusive": "INCONCLUSIVE",
                                "cancel": "CANCELLED",
                            }.get(raw_speed_status, "INCONCLUSIVE")
                            speed_value = speed_result.get("download_speed_kbps")
                    else:
                        download_status = "NOT_RUN"
                        speed_value = None
                    speed_text = (
                        f"{float(speed_value):.2f} KB/s"
                        if isinstance(speed_value, (int, float)) else "N/A"
                    )
                    print(
                        f"CONFIG_RESULT | hash={str(item['link_hash'])[:12]} "
                        f"| HEALTH={health_status} "
                        f"| DOWNLOAD={download_status} "
                        f"| SPEED={speed_text}",
                        flush=True,
                    )
                    persist_result(item, result)
                    clear_stage = getattr(self.database, "clear_backend_test_progress", None)
                    if clear_stage is not None:
                        clear_stage(item["link_hash"], cycle_started_at)

                if interrupted:
                    break
            if interrupted:
                break

        if interrupted or not self.internet_monitor.is_online():
            print("⏸️ Internet interruption detected; archive_failed skipped", flush=True)
        else:
            self.database.archive_failed()
        return tested
