"""Extended Probe-compatible protocol adapters for the GMVPN backend.

The native core remains the final schema validator. This module only converts
explicit URI / WireGuard formats into lossless-enough native core documents;
it never treats successful parsing as a connectivity PASS.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit


class UnsupportedConfigFormatError(Exception):
    """The document is recognizable but its proxy format/type has no adapter."""


SINGBOX_SCHEMES = {
    "tuic", "anytls", "shadowtls", "hysteria", "hysteria2", "hy2", "socks", "socks4", "socks5",
    "http", "https", "ssh", "naive", "naive+https", "wg", "wireguard",
}
XRAY_SCHEMES = {"masque"}


def _decode(value: str | None) -> str | None:
    if value is None:
        return None
    return unquote(value.replace("+", "%2B"))


def _query(parsed):
    result = {}
    for key, values in parse_qs(parsed.query, keep_blank_values=True).items():
        normalized = key.lower().replace("-", "").replace("_", "")
        decoded = [_decode(v) or "" for v in values]
        unique = list(dict.fromkeys(decoded))
        if len(unique) > 1:
            raise ValueError(f"Conflicting query parameter: {normalized}")
        result[normalized] = unique[0] if unique else ""
    return result


def _pick(q, *names):
    for name in names:
        value = q.get(name.lower().replace("-", "").replace("_", ""))
        if value not in (None, ""):
            return value
    return None


def _reject_unknown(q, allowed, label):
    unknown = set(q) - set(allowed)
    if unknown:
        raise UnsupportedConfigFormatError(
            f"Unsupported {label} option: {sorted(unknown)[0]}"
        )


def _bool(value):
    if value is None:
        return None
    value = str(value).strip().lower()
    if value in {"1", "true", "yes", "on", "tls"}:
        return True
    if value in {"0", "false", "no", "off", "none"}:
        return False
    raise ValueError("Invalid boolean query parameter")


def _int(value, field):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer: {field}") from exc


def _normalize_port_ranges(raw):
    values = raw if isinstance(raw, list) else str(raw).split(",")
    normalized = []
    for item in values:
        value = str(item).strip()
        if value.isdigit():
            start = end = int(value)
        else:
            match = re.fullmatch(r"(\d+)[-:](\d+)", value)
            if not match:
                raise ValueError(f"Invalid port range: {value}")
            start, end = int(match.group(1)), int(match.group(2))
        if not (1 <= start <= end <= 65535):
            raise ValueError(f"Invalid port range: {value}")
        normalized.append(f"{start}:{end}")
    if not normalized:
        raise ValueError("Port hopping requires at least one port range")
    return normalized


def _endpoint(parsed, default_port):
    host = parsed.hostname
    port = parsed.port or default_port
    if not host or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid server endpoint")
    return host, int(port)


def _tls(q, host):
    tls = {"enabled": True, "server_name": _pick(q, "sni", "peer", "servername", "server_name") or host}
    insecure = _bool(_pick(q, "insecure", "allow_insecure", "allowinsecure"))
    if insecure is not None:
        tls["insecure"] = insecure
    alpn = _pick(q, "alpn")
    if alpn:
        tls["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
    fp = _pick(q, "fp", "fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    ech = _pick(q, "ech")
    if ech and ech.lower() not in {"0", "false", "off"}:
        tls["ech"] = {"enabled": True} if ech.lower() in {"1", "true", "on"} else {
            "enabled": True, "config": [ech]
        }
    return tls


def _auth(parsed, q, required=True):
    username = _decode(parsed.username)
    password = _decode(parsed.password)
    if username is not None and password is not None:
        value = f"{username}:{password}"
    else:
        value = username or password or _pick(q, "auth", "password")
    if required and not value:
        raise ValueError("Missing URI credentials")
    return value


def _native_config(outbound=None, endpoint=None, xray=None):
    if xray is not None:
        return {"engine": "xray", "config": xray}
    config = {
        "log": {"disabled": False, "level": "warn", "timestamp": True},
        "outbounds": [outbound] if outbound else [],
        "route": {},
    }
    if endpoint:
        config["endpoints"] = [endpoint]
    if outbound:
        config["route"]["final"] = outbound["tag"]
    return {"engine": "sing-box", "config": config}


def _parse_wireguard_quick(raw):
    lines = raw.replace("\r\n", "\n").splitlines()
    if not any(line.strip().lower() == "[interface]" for line in lines):
        return None
    sections = []
    current = None
    for line_no, raw_line in enumerate(lines, 1):
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name not in {"interface", "peer"}:
                raise ValueError(f"Unsupported WireGuard section at line {line_no}")
            current = {}
            sections.append((name, current))
            continue
        if current is None or "=" not in line:
            raise ValueError(f"Invalid WireGuard key/value at line {line_no}")
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        old = current.get(key)
        if old is not None and old != value:
            raise ValueError(f"Conflicting WireGuard key: {key}")
        current[key] = value
    interfaces = [v for n, v in sections if n == "interface"]
    peers = [v for n, v in sections if n == "peer"]
    if len(interfaces) != 1 or not peers:
        raise ValueError("WireGuard config requires one Interface and at least one Peer")
    iface = interfaces[0]
    allowed_interface = {"privatekey", "address", "dns", "mtu", "listenport", "fwmark", "table", "saveconfig"}
    allowed_peer = {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"}
    unknown = set(iface) - allowed_interface
    if unknown:
        raise UnsupportedConfigFormatError(f"Unsupported WireGuard Interface key: {sorted(unknown)[0]}")
    ignored_interface = set(iface) & {"listenport", "fwmark", "table", "saveconfig"}
    if ignored_interface:
        raise UnsupportedConfigFormatError(
            f"WireGuard Interface option is not mapped by sing-box endpoint: {sorted(ignored_interface)[0]}"
        )
    endpoint_peers = []
    for index, peer in enumerate(peers):
        unknown = set(peer) - allowed_peer
        if unknown:
            raise UnsupportedConfigFormatError(f"Unsupported WireGuard Peer[{index}] key: {sorted(unknown)[0]}")
        public = peer.get("publickey")
        ep = peer.get("endpoint")
        allowed_ips = [x.strip() for x in peer.get("allowedips", "").split(",") if x.strip()]
        if not public or not ep or not allowed_ips:
            raise ValueError(f"WireGuard Peer[{index}] missing PublicKey, Endpoint or AllowedIPs")
        parsed_ep = urlsplit("udp://" + ep)
        host, port = _endpoint(parsed_ep, 0)
        item = {"address": host, "port": port, "public_key": public, "allowed_ips": allowed_ips}
        if peer.get("presharedkey"):
            item["pre_shared_key"] = peer["presharedkey"]
        if peer.get("persistentkeepalive"):
            item["persistent_keepalive_interval"] = _int(peer["persistentkeepalive"], "PersistentKeepalive")
        endpoint_peers.append(item)
    addresses = [x.strip() for x in iface.get("address", "").split(",") if x.strip()]
    if not iface.get("privatekey") or not addresses:
        raise ValueError("WireGuard Interface requires PrivateKey and Address")
    endpoint = {
        "type": "wireguard", "tag": "gm-backend-wireguard",
        "address": addresses, "private_key": iface["privatekey"], "peers": endpoint_peers,
    }
    if iface.get("mtu"):
        endpoint["mtu"] = _int(iface["mtu"], "MTU")
    result = _native_config(endpoint=endpoint)
    dns_values = [x.strip() for x in iface.get("dns", "").split(",") if x.strip()]
    if dns_values:
        servers = []
        for index, server in enumerate(dns_values):
            address = server if "://" in server else "udp://" + server
            servers.append({
                "tag": f"wg-dns-{index}",
                "address": address,
                "detour": "gm-backend-endpoint-selector",
            })
        result["config"]["dns"] = {"servers": servers, "final": "wg-dns-0"}
    return result


def parse_extended_config(raw: str):
    """Return {engine, config} for Probe's extended URI/native config formats."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None

    wg = _parse_wireguard_quick(text)
    if wg:
        return wg

    # Native JSON: full config, one outbound object, or outbound array.
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        value = None
    if isinstance(value, (dict, list)):
        if isinstance(value, list):
            first = next((x for x in value if isinstance(x, dict)), None)
            if first and first.get("type"):
                return {"engine": "sing-box", "config": {"outbounds": value}}
            if first and first.get("protocol"):
                return {"engine": "xray", "config": {"outbounds": value}}
        elif isinstance(value, dict):
            outbounds = value.get("outbounds")
            if isinstance(outbounds, list):
                first = next((x for x in outbounds if isinstance(x, dict)), None)
                if first and first.get("type"):
                    return {"engine": "sing-box", "config": value}
                if first and first.get("protocol"):
                    return {"engine": "xray", "config": value}
            if value.get("type"):
                return {"engine": "sing-box", "config": {"outbounds": [value]}}
            if value.get("protocol"):
                return {"engine": "xray", "config": {"outbounds": [value]}}
            endpoints = value.get("endpoints")
            if isinstance(endpoints, list) and any(isinstance(x, dict) and x.get("type") for x in endpoints):
                return {"engine": "sing-box", "config": value}

    # Native MASQUE URI used by v2rayNG.
    if "://" not in text:
        return _parse_yaml_config(text)
    parsed = urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    if scheme == "masque":
        q = _query(parsed)
        allowed = {"publickey", "address", "dns", "alpn", "host", "path", "headers",
                   "sni", "privatekey", "private_key", "key", "transport", "insecure"}
        unknown = set(q) - allowed
        if unknown:
            raise UnsupportedConfigFormatError(f"Unsupported MASQUE parameter: {sorted(unknown)[0]}")
        host, port = _endpoint(parsed, 443)
        alpn = (_pick(q, "alpn", "transport") or "h3").lower()
        if alpn not in {"h2", "h3"}:
            raise ValueError("MASQUE supports only h2 or h3 ALPN")
        settings = {"host": q["host"]} if q.get("host") else {}
        if q.get("path"):
            settings["path"] = q["path"]
        private_key = _decode(parsed.username) or _pick(q, "privatekey", "private_key", "key")
        public_key = _pick(q, "publickey")
        if private_key or public_key:
            warp = {"address": [x.strip() for x in (_pick(q, "address") or "172.16.0.2/32").split(",")]}
            if private_key:
                warp["privateKey"] = private_key
            if public_key:
                warp["publicKey"] = public_key
            settings["warp"] = warp
        if q.get("headers"):
            headers = json.loads(q["headers"])
            if not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values()):
                raise ValueError("MASQUE headers must be a JSON object of strings")
            settings["headers"] = headers
        insecure = _bool(q.get("insecure"))
        outbound = {
            "protocol": "masque", "tag": "gm-backend-masque",
            "settings": {"address": host, "port": port,
                         "remoteDNS": [x.strip() for x in (_pick(q, "dns") or "1.1.1.1,8.8.8.8").split(",")]},
            "streamSettings": {"network": "masque", "security": "tls", "masqueSettings": settings,
                               "tlsSettings": {"allowInsecure": bool(insecure), "serverName": _pick(q, "sni") or host,
                                               "alpn": [alpn]}},
        }
        return _native_config(xray={"log": {"loglevel": "warning"}, "outbounds": [outbound]})

    if scheme not in SINGBOX_SCHEMES:
        return _parse_yaml_config(text)
    q = _query(parsed)
    defaults = {"ssh": 22, "https": 443, "anytls": 443, "shadowtls": 443,
                "tuic": 443, "hysteria": 443, "hysteria2": 443, "hy2": 443, "naive": 443, "naive+https": 443, "wg": 51820, "wireguard": 51820}
    host, port = _endpoint(parsed, defaults.get(scheme, 80))
    outbound = {"tag": "gm-backend-proxy", "server": host, "server_port": port}

    if scheme in {"hysteria2", "hy2"}:
        allowed = {
            "auth", "password", "security", "sni", "servername", "hostname", "peer",
            "alpn", "fp", "fingerprint", "pcs", "pinnedpeercertificatesha256",
            "vcn", "verifypeercertificatebyname", "insecure", "allowinsecure",
            "pinsha256", "ech", "obfs", "obfspassword", "up", "upmbps", "down",
            "downmbps", "serverports", "mport", "hopinterval", "obfsminpacketsize",
            "obfsmaxpacketsize", "nosni", "disablesni", "fragment",
            "fragmentfallbackdelay", "fgsleep", "minversion", "maxversion",
        }
        unknown = set(q) - allowed
        if unknown:
            raise UnsupportedConfigFormatError(f"Unsupported Hysteria2 query parameter: {sorted(unknown)[0]}")
        requested_security = _pick(q, "security")
        if requested_security and requested_security.lower() != "tls":
            raise ValueError("Hysteria2 requires TLS")
        user_auth = _auth(parsed, q, required=False)
        if user_auth and ":" not in user_auth:
            try:
                decoded_auth = base64.urlsafe_b64decode(user_auth + "=" * (-len(user_auth) % 4)).decode("utf-8")
                if ":" in decoded_auth:
                    user_auth = decoded_auth
            except Exception:
                pass
        query_auth = _pick(q, "auth", "password")
        if user_auth and query_auth and user_auth != query_auth:
            raise ValueError("Conflicting Hysteria2 authentication values")
        auth = user_auth or query_auth
        if not auth:
            raise ValueError("Hysteria2 URI requires authentication")
        outbound.update({"type": "hysteria2", "password": auth})
        tls = _tls(q, host)
        disable_sni = _bool(_pick(q, "nosni", "disablesni"))
        if disable_sni:
            tls["disable_sni"] = True
        if _bool(_pick(q, "fragment")):
            tls["fragment"] = True
        fallback = _pick(q, "fragmentfallbackdelay", "fgsleep")
        if fallback:
            if not tls.get("fragment"):
                raise ValueError("fragmentFallbackDelay requires fragment=true")
            tls["fragment_fallback_delay"] = fallback
        for source, target in (("minversion", "min_version"), ("maxversion", "max_version")):
            version = _pick(q, source)
            if version:
                if version not in {"1.0", "1.1", "1.2", "1.3"}:
                    raise ValueError(f"Invalid TLS {source}")
                tls[target] = version
        pins = _pick(q, "pcs", "pinnedpeercertificatesha256")
        public_pins = _pick(q, "pinsha256")
        if pins and public_pins:
            raise ValueError("Conflicting Hysteria2 certificate pin sources")
        pin_value = pins or public_pins
        if pin_value:
            tls["certificate_public_key_sha256"] = [x.strip() for x in pin_value.split(",") if x.strip()]
        if _pick(q, "vcn", "verifypeercertificatebyname"):
            raise ValueError("Hysteria2 verifyPeerCertificateByName is not representable by pinned sing-box")
        outbound["tls"] = tls
        obfs = _pick(q, "obfs")
        if obfs:
            if obfs not in {"salamander", "gecko"}:
                raise ValueError("Unsupported Hysteria2 obfuscation type")
            obfs_config = {"type": obfs}
            password = _pick(q, "obfspassword")
            if not password:
                raise ValueError(f"Hysteria2 {obfs} obfuscation requires obfs-password")
            obfs_config["password"] = password
            if obfs == "salamander":
                if _pick(q, "obfsminpacketsize", "obfsmaxpacketsize"):
                    raise ValueError("Gecko packet sizes cannot be used with Salamander")
            else:
                minimum = _int(_pick(q, "obfsminpacketsize"), "obfsMinPacketSize")
                maximum = _int(_pick(q, "obfsmaxpacketsize"), "obfsMaxPacketSize")
                if minimum is not None:
                    obfs_config["min_packet_size"] = minimum
                if maximum is not None:
                    obfs_config["max_packet_size"] = maximum
                if minimum is not None and maximum is not None and minimum > maximum:
                    raise ValueError("Hysteria2 Gecko minimum packet size exceeds maximum")
            outbound["obfs"] = obfs_config
        elif _pick(q, "obfspassword", "obfsminpacketsize", "obfsmaxpacketsize"):
            raise ValueError("Hysteria2 obfuscation options require obfs")
        for source, target in (("up", "up_mbps"), ("upmbps", "up_mbps"),
                               ("down", "down_mbps"), ("downmbps", "down_mbps")):
            value = _pick(q, source)
            if value:
                numeric = value.lower().replace("mbps", "").strip()
                number = float(numeric)
                if number <= 0 or not number.is_integer():
                    raise ValueError(f"Invalid Hysteria2 {source} bandwidth")
                outbound[target] = int(number)
        ports = _pick(q, "serverports", "mport")
        if ports:
            outbound.pop("server_port", None)
            outbound["server_ports"] = _normalize_port_ranges(ports)
        if _pick(q, "hopinterval"):
            outbound["hop_interval"] = _pick(q, "hopinterval")
        return _native_config(outbound=outbound)
    if scheme == "tuic":
        _reject_unknown(q, {"congestioncontrol", "cc", "udprelaymode", "udpoverstream",
                            "zerortthandshake", "heartbeat", "sni", "peer", "servername", "detour",
                            "insecure", "allowinsecure", "alpn", "fp", "fingerprint", "ech"},
                        "TUIC")
        auth = _auth(parsed, q)
        if ":" not in auth:
            raise ValueError("TUIC credentials must be UUID:password")
        outbound.update({"type": "tuic", "uuid": auth.split(":", 1)[0], "password": auth.split(":", 1)[1]})
        cc = _pick(q, "congestion_control", "cc")
        if cc:
            if cc not in {"cubic", "new_reno", "bbr"}:
                raise ValueError("Unsupported TUIC congestion control")
            outbound["congestion_control"] = cc
        relay = _pick(q, "udp_relay_mode")
        if relay:
            if relay not in {"native", "quic"}:
                raise ValueError("Unsupported TUIC UDP relay mode")
            outbound["udp_relay_mode"] = relay
        for key, aliases in {"udp_over_stream": ("udp_over_stream",), "zero_rtt_handshake": ("zero_rtt_handshake", "zerortt")}.items():
            value = _bool(_pick(q, *aliases))
            if value is not None:
                outbound[key] = value
        if _pick(q, "heartbeat"):
            outbound["heartbeat"] = _pick(q, "heartbeat")
        if _pick(q, "detour"):
            outbound["detour"] = _pick(q, "detour")
        outbound["tls"] = _tls(q, host)
    elif scheme == "anytls":
        _reject_unknown(q, {"sni", "peer", "servername", "insecure", "allowinsecure",
                            "alpn", "fp", "fingerprint", "ech", "idlesessioncheckinterval",
                            "idlesessiontimeout", "minidlesession"}, "AnyTLS")
        outbound.update({"type": "anytls", "password": _auth(parsed, q), "tls": _tls(q, host)})
        for key in ("idle_session_check_interval", "idle_session_timeout"):
            if _pick(q, key):
                outbound[key] = _pick(q, key)
        if _pick(q, "min_idle_session"):
            outbound["min_idle_session"] = _int(_pick(q, "min_idle_session"), "min_idle_session")
    elif scheme == "shadowtls":
        _reject_unknown(q, {"version", "sni", "peer", "servername", "insecure",
                            "allowinsecure", "alpn", "fp", "fingerprint", "ech", "detour", "password"},
                        "ShadowTLS")
        version = _int(_pick(q, "version") or "3", "version")
        if version not in {1, 2, 3}:
            raise ValueError("ShadowTLS version must be 1, 2 or 3")
        password = _auth(parsed, q, required=version > 1)
        outbound.update({"type": "shadowtls", "version": version, "tls": _tls(q, host)})
        if password:
            outbound["password"] = password
        if _pick(q, "detour"):
            outbound["detour"] = _pick(q, "detour")
    elif scheme == "hysteria":
        _reject_unknown(q, {"auth", "password", "upmbps", "up", "downmbps", "down",
                            "obfs", "obfsparam", "obfspassword", "serverports", "mport",
                            "hopinterval", "sni", "peer", "servername", "insecure",
                            "allowinsecure", "alpn", "fp", "fingerprint", "ech"},
                        "Hysteria")
        outbound["type"] = "hysteria"
        auth = _auth(parsed, q, required=False)
        if auth:
            outbound["auth_str"] = auth
        for key, aliases in {"up_mbps": ("upmbps", "up_mbps"), "down_mbps": ("downmbps", "down_mbps")}.items():
            if _pick(q, *aliases):
                outbound[key] = _int(_pick(q, *aliases), key)
        obfs = _pick(q, "obfs", "obfsparam", "obfs_password")
        if obfs:
            outbound["obfs"] = obfs
        ports = _pick(q, "server_ports", "mport")
        if ports:
            outbound.pop("server_port", None)
            outbound["server_ports"] = _normalize_port_ranges(ports)
        if _pick(q, "hop_interval"):
            outbound["hop_interval"] = _pick(q, "hop_interval")
        outbound["tls"] = _tls(q, host)
    elif scheme in {"socks", "socks4", "socks5"}:
        _reject_unknown(q, {"version", "username", "user", "password", "udp"}, "SOCKS")
        outbound.update({"type": "socks", "version": "4" if scheme == "socks4" else "5"})
        if parsed.username is not None or parsed.password is not None:
            auth = _auth(parsed, q, required=False)
            if auth:
                if ":" in auth:
                    outbound["username"], outbound["password"] = auth.split(":", 1)
                else:
                    outbound["username"] = auth
        else:
            username = _pick(q, "username", "user")
            password = _pick(q, "password")
            if username:
                outbound["username"] = username
            if password:
                outbound["password"] = password
    elif scheme in {"http", "https"}:
        _reject_unknown(q, {"tls", "security", "sni", "peer", "servername", "insecure",
                            "allowinsecure", "alpn", "fp", "fingerprint", "ech", "host", "path"},
                        "HTTP proxy")
        outbound["type"] = "http"
        if parsed.username is not None or parsed.password is not None:
            auth = _auth(parsed, q, required=False)
            if auth:
                if ":" in auth:
                    outbound["username"], outbound["password"] = auth.split(":", 1)
                else:
                    outbound["username"] = auth
        else:
            username = _pick(q, "username", "user")
            password = _pick(q, "password")
            if username:
                outbound["username"] = username
            if password:
                outbound["password"] = password
        if _pick(q, "path"):
            outbound["path"] = _pick(q, "path")
        if _pick(q, "host"):
            outbound["headers"] = {"Host": _pick(q, "host")}
        if scheme == "https" or _bool(_pick(q, "tls", "security")):
            outbound["tls"] = _tls(q, host)
    elif scheme == "ssh":
        _reject_unknown(q, {"privatekey", "private_key", "pk", "privatekeypassphrase",
                            "private_key_passphrase", "pkpass", "hostkey", "host_key", "hk",
                            "udpovertcp", "clientversion"},
                        "SSH")
        outbound["type"] = "ssh"
        auth = _auth(parsed, q)
        if ":" in auth:
            outbound["user"], outbound["password"] = auth.split(":", 1)
        else:
            outbound["user"] = auth
        for target, aliases in {"private_key": ("private_key", "privatekey", "pk"),
                                "private_key_passphrase": ("private_key_passphrase", "privatekeypassphrase", "pkpass"),
                                "client_version": ("client_version",)}.items():
            if _pick(q, *aliases):
                outbound[target] = _pick(q, *aliases)
        if _pick(q, "host_key", "hostkey", "hk"):
            outbound["host_key"] = [_pick(q, "host_key", "hostkey", "hk")]
        udp = _bool(_pick(q, "udp_over_tcp"))
        if udp is not None:
            outbound["udp_over_tcp"] = udp
    elif scheme in {"naive", "naive+https"}:
        _reject_unknown(q, {"sni", "peer", "servername", "insecure", "allowinsecure",
                            "alpn", "fp", "fingerprint", "ech", "insecureconcurrency", "quic"},
                        "NaiveProxy")
        outbound["type"] = "naive"
        auth = _auth(parsed, q)
        if ":" not in auth:
            raise ValueError("NaiveProxy credentials must be username:password")
        outbound["username"], outbound["password"] = auth.split(":", 1)
        outbound["tls"] = _tls(q, host)
        if _pick(q, "insecure_concurrency"):
            outbound["insecure_concurrency"] = _int(_pick(q, "insecure_concurrency"), "insecure_concurrency")
        quic = _bool(_pick(q, "quic"))
        if quic is not None:
            outbound["quic"] = quic
    elif scheme in {"wg", "wireguard"}:
        _reject_unknown(q, {"pk", "privatekey", "private_key", "peerpublickey", "publickey",
                            "pub", "peerpub", "localaddress", "local_address", "ip", "address",
                            "allowedips", "allowed_ips", "presharedkey", "pre_shared_key", "psk",
                            "persistentkeepalive", "persistent_keepalive_interval", "mtu", "reserved"},
                        "WireGuard")
        private = _decode(parsed.username) or _pick(q, "pk", "privatekey", "private_key")
        public = _pick(q, "peer_public_key", "publickey", "pub", "peerpub")
        local = _pick(q, "local_address", "localaddress", "ip", "address")
        if not private or not public or not local:
            raise ValueError("WireGuard URI requires private key, peer public key and local address")
        allowed = _pick(q, "allowed_ips", "allowedips") or "0.0.0.0/0,::/0"
        peer = {"address": host, "port": port, "public_key": public,
                "allowed_ips": [x.strip() for x in allowed.split(",") if x.strip()]}
        reserved = _pick(q, "reserved")
        if reserved:
            try:
                reserved_bytes = [int(x.strip()) for x in reserved.split(",")]
            except ValueError as exc:
                raise ValueError("Invalid WireGuard reserved byte") from exc
            if len(reserved_bytes) != 3 or any(x < 0 or x > 255 for x in reserved_bytes):
                raise ValueError("WireGuard reserved must contain three bytes")
            peer["reserved"] = reserved_bytes
        if _pick(q, "pre_shared_key", "presharedkey", "psk"):
            peer["pre_shared_key"] = _pick(q, "pre_shared_key", "presharedkey", "psk")
        keepalive = _pick(q, "persistent_keepalive", "persistent_keepalive_interval")
        if keepalive:
            peer["persistent_keepalive_interval"] = _int(keepalive, "persistent_keepalive")
        endpoint = {"type": "wireguard", "tag": "gm-backend-wireguard",
                    "address": [x.strip() for x in local.split(",") if x.strip()],
                    "private_key": private, "peers": [peer]}
        if _pick(q, "mtu"):
            endpoint["mtu"] = _int(_pick(q, "mtu"), "mtu")
        return _native_config(endpoint=endpoint)
    else:
        return None
    return _native_config(outbound=outbound)



def _is_ip_literal(value: str) -> bool:
    host = str(value or "").strip().strip("[]").split("%", 1)[0]
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _legacy_dns_server(value, index: int) -> dict:
    if isinstance(value, dict):
        item = dict(value)
        address = item.pop("address", None)
        address_resolver = item.pop("address_resolver", None)
        address_strategy = item.pop("address_strategy", None)
        if item.get("type"):
            if address and not item.get("server"):
                legacy_item = dict(item)
                legacy_item.pop("type", None)
                legacy_item["address"] = address
                migrated = _legacy_dns_server(legacy_item, index)
                migrated["type"] = item["type"]
                if address_resolver and not migrated.get("domain_resolver"):
                    migrated["domain_resolver"] = {"server": address_resolver}
                    if address_strategy:
                        migrated["domain_resolver"]["strategy"] = address_strategy
                return migrated
            addressless_types = {
                "local", "fakeip", "hosts", "dhcp", "mdns", "tailscale",
                "openconnect", "openvpn", "ikev2", "sstp", "resolved",
            }
            if item.get("type") not in addressless_types and not item.get("server"):
                raise ValueError(f"Typed DNS server at index {index} has no server address")
            if isinstance(item.get("domain_resolver"), str):
                item["domain_resolver"] = {"server": item["domain_resolver"]}
            if address_resolver and not item.get("domain_resolver"):
                item["domain_resolver"] = {"server": address_resolver}
                if address_strategy:
                    item["domain_resolver"]["strategy"] = address_strategy
            elif address_strategy and isinstance(item.get("domain_resolver"), dict):
                item["domain_resolver"].setdefault("strategy", address_strategy)
            item.pop("address", None)
            return item
        if not address:
            raise ValueError(f"Legacy DNS server at index {index} has no address/type")
        if isinstance(item.get("domain_resolver"), str):
            item["domain_resolver"] = {"server": item["domain_resolver"]}
        if address_resolver and not item.get("domain_resolver"):
            item["domain_resolver"] = {"server": address_resolver}
            if address_strategy:
                item["domain_resolver"]["strategy"] = address_strategy
    elif isinstance(value, str):
        item = {}
        address = value.strip()
    else:
        raise ValueError(f"Invalid DNS server at index {index}")

    if not address:
        raise ValueError(f"Legacy DNS server at index {index} has an empty address")
    tag = item.get("tag") or f"gm-legacy-dns-{index}"
    if address.lower() == "local":
        item.update({"type": "local", "tag": tag, "prefer_go": True})
        return item
    if address.lower() == "fakeip":
        item.update({"type": "fakeip", "tag": tag})
        return item

    # urlsplit interprets an unbracketed IPv6 literal beginning with a
    # hexadecimal label (for example abcd::1) as a URI scheme. Detect IPs first.
    try:
        literal = ipaddress.ip_address(address.strip("[]").split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        item.update({"type": "udp", "tag": tag, "server": str(literal)})
        return item

    parsed = urlsplit(address)
    scheme = (parsed.scheme or "").lower()
    if scheme == "dhcp":
        interface = parsed.hostname
        item.update({"type": "dhcp", "tag": tag})
        if interface and interface.lower() != "auto":
            item["interface"] = interface
        return item
    if scheme == "rcode":
        code = {
            "success": "NOERROR",
            "format_error": "FORMERR",
            "server_failure": "SERVFAIL",
            "name_error": "NXDOMAIN",
            "not_implemented": "NOTIMP",
            "refused": "REFUSED",
        }.get((parsed.netloc or parsed.path).strip("/").lower())
        if not code:
            raise UnsupportedConfigFormatError(f"Unsupported legacy DNS rcode: {address}")
        return {"tag": tag, "_gm_legacy_rcode": code}

    allowed = {"", "udp", "tcp", "tls", "https", "quic", "h3"}
    if scheme not in allowed:
        raise UnsupportedConfigFormatError(f"Unsupported legacy DNS scheme: {scheme}")
    kind = scheme or "udp"
    host = parsed.hostname if scheme else address
    if not host:
        raise ValueError(f"Legacy DNS server address has no host: {address}")
    port = parsed.port or (853 if kind in {"tls", "quic"} else 443 if kind in {"https", "h3"} else 53)
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid legacy DNS port: {port}")
    item.update({"type": kind, "tag": tag, "server": host})
    if parsed.port or kind in {"tls", "https", "h3"}:
        item["server_port"] = port
    if kind in {"https", "h3"}:
        item["path"] = parsed.path or "/dns-query"
        if parsed.query:
            item["path"] += "?" + parsed.query
    if kind in {"tls", "https", "h3"} and not item.get("tls"):
        tls = {"enabled": True}
        if not _is_ip_literal(host):
            tls["server_name"] = host
        item["tls"] = tls
    return item


def _endpoint_host(value: str) -> str:
    value = (value or "").strip()
    if value.startswith("[") and "]" in value:
        return value[1:value.index("]")]
    if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit():
        return value.rsplit(":", 1)[0]
    return value


def _normalize_singbox_dns(config: dict, remote_dns_detour: str | None, add_remote_dns: bool) -> None:
    dns = config.get("dns")
    if not isinstance(dns, dict):
        dns = {}
    raw_servers = dns.get("servers") or []
    if not isinstance(raw_servers, list):
        raise ValueError("Invalid sing-box dns.servers")
    had_user_servers = bool(raw_servers)
    servers = [_legacy_dns_server(value, index) for index, value in enumerate(raw_servers)]

    legacy_fakeip = dns.pop("fakeip", None)
    if isinstance(legacy_fakeip, dict):
        fake_server = next((item for item in servers if item.get("type") == "fakeip"), None)
        if fake_server is not None:
            for key in ("inet4_range", "inet6_range"):
                if key in legacy_fakeip:
                    fake_server.setdefault(key, legacy_fakeip[key])

    rcode_by_tag = {
        item.get("tag"): item["_gm_legacy_rcode"]
        for item in servers if item.get("_gm_legacy_rcode") and item.get("tag")
    }
    original_final = dns.get("final")
    original_final_tag = original_final if isinstance(original_final, str) else None
    first_rcode = servers[0].get("_gm_legacy_rcode") if servers else None
    default_rcode = rcode_by_tag.get(original_final_tag)
    if default_rcode is None and not original_final_tag:
        default_rcode = first_rcode
    if rcode_by_tag:
        servers = [item for item in servers if not item.get("_gm_legacy_rcode")]
        dns_rules = dns.setdefault("rules", [])
        if not isinstance(dns_rules, list):
            raise ValueError("Invalid sing-box dns.rules")
        for rule in dns_rules:
            rule_server = rule.get("server") if isinstance(rule, dict) else None
            if isinstance(rule_server, str) and rule_server in rcode_by_tag:
                code = rcode_by_tag[rule.pop("server")]
                rule["action"] = "predefined"
                rule["rcode"] = code
        if default_rcode:
            dns_rules.append({"action": "predefined", "rcode": default_rcode})
        if original_final_tag in rcode_by_tag:
            dns.pop("final", None)

    tags = set()
    for index, item in enumerate(servers):
        tag = item.get("tag")
        if not tag:
            base = f"gm-backend-dns-{index + 1}"
            tag = base
            suffix = 2
            while tag in tags:
                tag = f"{base}-{suffix}"
                suffix += 1
            item["tag"] = tag
        elif tag in tags:
            raise ValueError(f"Duplicate sing-box DNS server tag: {tag}")
        tags.add(tag)
    first_user_server_tag = servers[0]["tag"] if servers else None

    local = next((item for item in servers if item.get("type") == "local" and item.get("tag")), None)
    if local is None:
        bootstrap_tag = "gm-backend-bootstrap-dns"
        suffix = 2
        while bootstrap_tag in tags:
            bootstrap_tag = f"gm-backend-bootstrap-dns-{suffix}"
            suffix += 1
        local = {"type": "local", "tag": bootstrap_tag, "prefer_go": True}
        servers.append(local)
        tags.add(bootstrap_tag)
    else:
        bootstrap_tag = local["tag"]
        local.setdefault("prefer_go", True)

    if add_remote_dns and not had_user_servers:
        detour = remote_dns_detour or (config.get("route") or {}).get("final")
        remote = {
            "type": "https",
            "tag": "gm-backend-remote-dns",
            "server": "cloudflare-dns.com",
            "server_port": 443,
            "path": "/dns-query",
            "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
        }
        if detour:
            remote["detour"] = detour
        servers.append(remote)
        tags.add(remote["tag"])
        dns.setdefault("final", remote["tag"])

    outbounds = config.get("outbounds") or []
    for server in servers:
        host = server.get("server")
        if host and not _is_ip_literal(host):
            resolver = server.get("domain_resolver")
            if isinstance(resolver, str):
                resolver_tag = resolver if resolver in tags else bootstrap_tag
                server["domain_resolver"] = {"server": resolver_tag, "strategy": "prefer_ipv4"}
            elif isinstance(resolver, dict):
                if not isinstance(resolver.get("server"), str) or resolver.get("server") not in tags:
                    resolver["server"] = bootstrap_tag
                resolver.setdefault("strategy", "prefer_ipv4")
            else:
                server["domain_resolver"] = {"server": bootstrap_tag, "strategy": "prefer_ipv4"}

    for dns_rule in dns.get("rules") or []:
        if not isinstance(dns_rule, dict) or dns_rule.get("action"):
            continue
        if dns_rule.get("rcode"):
            dns_rule["action"] = "predefined"
        elif dns_rule.get("server"):
            dns_rule["action"] = "route"
        elif any(key in dns_rule for key in ("disable_cache", "rewrite_ttl", "client_subnet")):
            dns_rule["action"] = "route-options"
        else:
            dns_rule["action"] = "route"

    route = config.get("route")
    if not isinstance(route, dict):
        route = {}
        config["route"] = route
    for route_rule in route.get("rules") or []:
        if isinstance(route_rule, dict) and not route_rule.get("action") and route_rule.get("outbound"):
            route_rule["action"] = "route"
    current_resolver = route.get("default_domain_resolver")
    if isinstance(current_resolver, dict):
        resolver_tag = current_resolver.get("server")
        if not resolver_tag or resolver_tag not in tags:
            current_resolver["server"] = bootstrap_tag
        current_resolver.setdefault("strategy", "prefer_ipv4")
    elif not current_resolver or current_resolver not in tags:
        route["default_domain_resolver"] = bootstrap_tag
    current_final = dns.get("final")
    if isinstance(current_final, dict):
        current_final = current_final.get("server")
        dns["final"] = current_final
    if not isinstance(current_final, str) or not current_final or current_final not in tags:
        dns["final"] = first_user_server_tag or (
            "gm-backend-remote-dns" if "gm-backend-remote-dns" in tags else bootstrap_tag
        )

    dns_rules = dns.get("rules") or []
    if not isinstance(dns_rules, list):
        raise ValueError("Invalid sing-box dns.rules")
    for index, dns_rule in enumerate(dns_rules):
        if not isinstance(dns_rule, dict) or dns_rule.get("action") != "route":
            continue
        server_tag = dns_rule.get("server")
        if server_tag and (not isinstance(server_tag, str) or server_tag not in tags):
            raise ValueError(
                f"Sing-box DNS rule at index {index} references missing server tag: {server_tag}"
            )

    for outbound in outbounds:
        if not isinstance(outbound, dict):
            continue
        host = outbound.get("server")
        if host and not _is_ip_literal(host):
            resolver = outbound.get("domain_resolver")
            if isinstance(resolver, str):
                outbound["domain_resolver"] = {
                    "server": resolver if resolver in tags else bootstrap_tag,
                    "strategy": "prefer_ipv4",
                }
            elif isinstance(resolver, dict):
                if not isinstance(resolver.get("server"), str) or resolver.get("server") not in tags:
                    resolver["server"] = bootstrap_tag
                resolver.setdefault("strategy", "prefer_ipv4")
            else:
                outbound["domain_resolver"] = {"server": bootstrap_tag, "strategy": "prefer_ipv4"}

    for endpoint in config.get("endpoints") or []:
        if not isinstance(endpoint, dict):
            continue
        peers = endpoint.get("peers") or []
        has_domain = False
        for peer in peers:
            address = str((peer or {}).get("address") or "")
            host = _endpoint_host(address)
            if host:
                has_domain = has_domain or not _is_ip_literal(host)
        if has_domain:
            resolver = endpoint.get("domain_resolver")
            if isinstance(resolver, str):
                endpoint["domain_resolver"] = {
                    "server": resolver if resolver in tags else bootstrap_tag,
                    "strategy": "prefer_ipv4",
                }
            elif isinstance(resolver, dict):
                if not isinstance(resolver.get("server"), str) or resolver.get("server") not in tags:
                    resolver["server"] = bootstrap_tag
                resolver.setdefault("strategy", "prefer_ipv4")
            else:
                endpoint["domain_resolver"] = {"server": bootstrap_tag, "strategy": "prefer_ipv4"}

    outbound_tags = {
        item.get("tag") for item in outbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str) and item.get("tag")
    }
    for index, server in enumerate(servers):
        detour = server.get("detour")
        if detour and (not isinstance(detour, str) or detour not in outbound_tags):
            raise ValueError(
                f"Sing-box DNS server at index {index} references missing outbound detour: {detour}"
            )

    def normalize_domain_resolver(item: dict) -> None:
        resolver = item.get("domain_resolver")
        if isinstance(resolver, str):
            item["domain_resolver"] = {
                "server": resolver if resolver in tags else bootstrap_tag,
                "strategy": "prefer_ipv4",
            }
        elif isinstance(resolver, dict):
            if not isinstance(resolver.get("server"), str) or resolver.get("server") not in tags:
                resolver["server"] = bootstrap_tag
            resolver.setdefault("strategy", "prefer_ipv4")

    for item in servers + outbounds + (config.get("endpoints") or []):
        if isinstance(item, dict):
            normalize_domain_resolver(item)

    dns["servers"] = servers
    config["dns"] = dns


def _normalize_singbox_proxy_groups(outbounds: list[dict], endpoint_tags: set[str]) -> None:
    by_tag = {
        item.get("tag"): item for item in outbounds
        if isinstance(item, dict) and item.get("tag")
    }

    def is_proxy(tag: str, visiting: set[str]) -> bool:
        if tag in endpoint_tags:
            return True
        outbound = by_tag.get(tag)
        if not isinstance(outbound, dict):
            return False
        kind = str(outbound.get("type") or "").lower()
        if kind in {"direct", "block", "dns"}:
            return False
        if kind not in {"selector", "urltest"}:
            return True
        if tag in visiting:
            return False
        visiting.add(tag)
        members = outbound.get("outbounds") or []
        if not isinstance(members, list) or not members:
            raise ValueError(f"Invalid or empty sing-box {kind} group members: {tag}")
        for member in members:
            if not isinstance(member, str) or (member not in by_tag and member not in endpoint_tags):
                raise ValueError(f"sing-box {kind} group {tag} references missing outbound: {member}")
        proxy_members = [member for member in members if is_proxy(member, visiting)]
        if kind == "selector":
            if proxy_members and outbound.get("default") not in proxy_members:
                outbound["default"] = proxy_members[0]
        else:
            if not proxy_members:
                raise ValueError(f"sing-box urltest group {tag} has no proxy-capable members")
            outbound["outbounds"] = proxy_members
        visiting.remove(tag)
        return bool(proxy_members)

    for tag in list(by_tag):
        is_proxy(tag, set())


def _is_singbox_proxy_tag(outbounds: list[dict], tag: object, endpoint_tags: set[str]) -> bool:
    if not isinstance(tag, str) or not tag:
        return False
    by_tag = {
        item.get("tag"): item for item in outbounds
        if isinstance(item, dict) and item.get("tag")
    }

    def walk(current: str, visiting: set[str]) -> bool:
        if current in endpoint_tags:
            return True
        outbound = by_tag.get(current)
        if not isinstance(outbound, dict):
            return False
        kind = str(outbound.get("type") or "").lower()
        if kind in {"direct", "block", "dns"}:
            return False
        if kind not in {"selector", "urltest"}:
            return True
        if current in visiting:
            return False
        visiting.add(current)
        members = outbound.get("outbounds") or []
        result = any(isinstance(member, str) and walk(member, visiting) for member in members)
        visiting.remove(current)
        return result

    return tag in by_tag and walk(tag, set())


def _select_singbox_proxy_outbound(outbounds: list[dict], endpoint_tags: set[str]) -> str | None:
    _normalize_singbox_proxy_groups(outbounds, endpoint_tags)

    def is_proxy(tag: str, visiting: set[str]) -> bool:
        if tag in endpoint_tags:
            return True
        outbound = next((item for item in outbounds
                         if isinstance(item, dict) and item.get("tag") == tag), None)
        if not isinstance(outbound, dict):
            return False
        kind = str(outbound.get("type") or "").lower()
        if kind in {"direct", "block", "dns"}:
            return False
        if kind not in {"selector", "urltest"}:
            return True
        if tag in visiting:
            return False
        visiting.add(tag)
        members = outbound.get("outbounds") or []
        result = any(isinstance(member, str) and is_proxy(member, visiting) for member in members)
        visiting.remove(tag)
        return result

    for outbound in outbounds:
        if isinstance(outbound, dict):
            tag = outbound.get("tag")
            if isinstance(tag, str) and tag and is_proxy(tag, set()):
                return tag
    return None


def prepare_singbox_config(source: dict, local_port: int) -> dict:
    """Attach Probe's SOCKS inlet and endpoint selector without discarding config sections."""
    config = json.loads(json.dumps(source))
    outbounds = config.setdefault("outbounds", [])
    endpoints = config.get("endpoints") or []
    if not isinstance(outbounds, list) or not isinstance(endpoints, list):
        raise ValueError("Invalid sing-box outbounds/endpoints")
    if not outbounds and not endpoints:
        raise ValueError("Native sing-box config has no usable outbound or endpoint")
    outbound_tags = set()
    for index, outbound in enumerate(outbounds):
        if not isinstance(outbound, dict) or not outbound.get("type"):
            raise ValueError(f"Invalid sing-box outbound at index {index}")
        tag = outbound.get("tag")
        if not isinstance(tag, str) or not tag:
            tag = f"gm-native-out-{index}"
            outbound["tag"] = tag
        if tag in outbound_tags:
            raise ValueError(f"Duplicate sing-box outbound tag: {tag}")
        outbound_tags.add(tag)
    endpoint_tags = []
    for index, endpoint in enumerate(endpoints):
        if not isinstance(endpoint, dict) or not endpoint.get("type"):
            raise ValueError(f"Invalid sing-box endpoint at index {index}")
        tag = endpoint.get("tag")
        if not isinstance(tag, str) or not tag:
            tag = f"gm-native-endpoint-{index}"
            endpoint["tag"] = tag
        if tag in outbound_tags or tag in endpoint_tags:
            raise ValueError(f"Duplicate sing-box endpoint tag: {tag}")
        endpoint_tags.append(tag)
    endpoint_tag_set = set(endpoint_tags)
    selected = _select_singbox_proxy_outbound(outbounds, endpoint_tag_set)
    if selected is None and endpoint_tags:
        if not any(x.get("type") == "direct" for x in outbounds):
            direct_tag = "gm-backend-direct"
            suffix = 2
            while direct_tag in outbound_tags or direct_tag in endpoint_tag_set:
                direct_tag = f"gm-backend-direct-{suffix}"
                suffix += 1
            outbounds.append({"type": "direct", "tag": direct_tag})
            outbound_tags.add(direct_tag)
        selector_tag = "gm-backend-endpoint-selector"
        suffix = 2
        while any(x.get("tag") == selector_tag for x in outbounds):
            selector_tag = f"gm-backend-endpoint-selector-{suffix}"
            suffix += 1
        outbounds.append({
            "type": "selector", "tag": selector_tag,
            "outbounds": endpoint_tags, "default": endpoint_tags[0],
        })
        selected = _select_singbox_proxy_outbound(outbounds, endpoint_tag_set)
    if selected is None:
        raise ValueError("sing-box config has no usable proxy outbound or endpoint")
    config["outbounds"] = outbounds
    config["endpoints"] = endpoints
    config["inbounds"] = [{
        "type": "socks", "tag": "gm-backend-socks-in",
        "listen": "127.0.0.1", "listen_port": int(local_port),
    }]
    route = config.setdefault("route", {})
    rules = route.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid sing-box route.rules")
    rules.insert(0, {
        "inbound": ["gm-backend-socks-in"],
        "action": "route",
        "outbound": selected,
    })
    if not _is_singbox_proxy_tag(outbounds, route.get("final"), endpoint_tag_set):
        route["final"] = selected

    outbound_tags = {
        item.get("tag") for item in outbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str) and item.get("tag")
    }
    for index, outbound in enumerate(outbounds):
        detour = outbound.get("detour")
        if detour and (not isinstance(detour, str) or detour not in outbound_tags):
            raise ValueError(f"Sing-box outbound at index {index} references missing detour: {detour}")
    route_rules = route.get("rules") or []
    if not isinstance(route_rules, list):
        raise ValueError("Invalid sing-box route.rules")
    for index, rule in enumerate(route_rules):
        if not isinstance(rule, dict) or rule.get("action") != "route":
            continue
        target = rule.get("outbound")
        if target and (not isinstance(target, str) or (target not in outbound_tags and target not in endpoint_tag_set)):
            raise ValueError(f"Sing-box route rule at index {index} references missing outbound: {target}")

    dns_config = config.get("dns")
    has_user_dns_servers = isinstance(dns_config, dict) and bool(dns_config.get("servers"))
    _normalize_singbox_dns(
        config,
        remote_dns_detour=selected,
        add_remote_dns=not has_user_dns_servers,
    )
    config.setdefault("log", {"disabled": False, "level": "warn"})
    return config


def prepare_xray_config(source: dict, local_port: int) -> dict:
    """Attach the backend SOCKS inbound and an inbound-scoped route to native Xray JSON."""
    config = json.loads(json.dumps(source))
    outbounds = config.setdefault("outbounds", [])
    if not isinstance(outbounds, list) or not outbounds:
        raise ValueError("Native Xray config has no outbounds")
    for index, outbound in enumerate(outbounds):
        if not isinstance(outbound, dict) or not outbound.get("protocol"):
            raise ValueError(f"Invalid Xray outbound at index {index}")
        outbound.setdefault("tag", f"gm-native-out-{index}")
    selected = next((x["tag"] for x in outbounds
                     if x.get("protocol") not in {"freedom", "blackhole", "dns"}), outbounds[0]["tag"])
    config["inbounds"] = [{
        "tag": "gm-backend-socks-in", "listen": "127.0.0.1", "port": int(local_port),
        "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
    }]
    routing = config.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid Xray routing.rules")
    rules.insert(0, {"type": "field", "inboundTag": ["gm-backend-socks-in"], "outboundTag": selected})
    return config


def _clash_tls(proxy, required=False, allow_reality=False):
    reality = proxy.get("reality-opts") or proxy.get("reality_opts")
    enabled = required or proxy.get("tls") is True or bool(reality) or bool(proxy.get("servername") or proxy.get("sni"))
    if not enabled:
        return None
    tls = {"enabled": True, "server_name": proxy.get("servername") or proxy.get("sni") or proxy.get("server")}
    if proxy.get("skip-cert-verify") is True or proxy.get("allow-insecure") is True:
        tls["insecure"] = True
    alpn = proxy.get("alpn")
    if isinstance(alpn, list) and alpn:
        tls["alpn"] = alpn
    if proxy.get("client-fingerprint"):
        tls["utls"] = {"enabled": True, "fingerprint": proxy["client-fingerprint"]}
    if reality:
        if not allow_reality:
            raise ValueError("Reality is supported only for VLESS")
        public_key = reality.get("public-key") or reality.get("public_key")
        if not public_key:
            raise ValueError("VLESS Reality config has no public key")
        tls["reality"] = {"enabled": True, "public_key": public_key,
                          "short_id": reality.get("short-id") or reality.get("short_id") or ""}
    return tls


def _clash_proxy(proxy, index):
    if not isinstance(proxy, dict):
        raise ValueError("Clash proxy entry must be an object")
    kind = str(proxy.get("type") or "").lower()
    name = str(proxy.get("name") or f"clash-{index}")
    server, port = proxy.get("server"), proxy.get("port")
    if not server or not port:
        raise ValueError(f"Clash proxy {name} has no server/port")
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError(f"Clash proxy {name} has invalid port")
    outbound = {"tag": f"clash-{index}", "server": server, "server_port": port}
    tls = _clash_tls(proxy, required=kind in {"trojan", "hysteria", "hysteria2", "hy2", "tuic"},
                     allow_reality=(kind == "vless"))
    if kind in {"vless", "vmess", "trojan"}:
        outbound["type"] = kind
        if kind in {"vless", "vmess"}:
            outbound["uuid"] = proxy.get("uuid")
        else:
            outbound["password"] = proxy.get("password")
        if kind == "vmess":
            outbound["security"] = proxy.get("cipher") or "auto"
            outbound["alter_id"] = int(proxy.get("alterId") or proxy.get("alter-id") or 0)
        if kind == "vless" and proxy.get("flow"):
            outbound["flow"] = proxy["flow"]
        if kind == "vless" and proxy.get("encryption") not in (None, "", "none"):
            raise UnsupportedConfigFormatError("Unsupported VLESS encryption")
        if tls:
            outbound["tls"] = tls
        network = str(proxy.get("network") or "tcp").lower()
        opts = proxy.get("ws-opts") or {}
        grpc = proxy.get("grpc-opts") or {}
        if network in {"ws", "websocket", "grpc", "http", "h2", "httpupgrade"}:
            transport_type = "ws" if network == "websocket" else ("http" if network == "h2" else network)
            transport = {"type": transport_type}
            if transport_type == "ws":
                if opts.get("path"):
                    transport["path"] = opts["path"]
                headers = opts.get("headers") or {}
                if headers.get("Host") or headers.get("host"):
                    transport["headers"] = {"Host": headers.get("Host") or headers.get("host")}
            elif transport_type == "grpc":
                service = grpc.get("grpc-service-name") or grpc.get("service-name") or grpc.get("service_name")
                if service:
                    transport["service_name"] = service
                if grpc.get("authority"):
                    transport["authority"] = grpc["authority"]
            elif transport_type == "http":
                http_opts = proxy.get("h2-opts") or proxy.get("http-opts") or {}
                if http_opts.get("path"):
                    path = http_opts["path"]
                    if isinstance(path, list):
                        path = path[0] if path else None
                    if path:
                        transport["path"] = path
                hosts = http_opts.get("host") or []
                if hosts:
                    transport["host"] = hosts if isinstance(hosts, list) else [hosts]
            elif transport_type == "httpupgrade":
                upgrade = proxy.get("http-upgrade-opts") or {}
                if upgrade.get("path"):
                    transport["path"] = upgrade["path"]
                if upgrade.get("host"):
                    transport["headers"] = {"Host": upgrade["host"]}
            outbound["transport"] = transport
        elif network not in {"tcp", "raw", ""}:
            raise UnsupportedConfigFormatError(f"Unsupported Clash transport: {network}")
        return {"endpoint": False, "value": outbound}
    if kind in {"ss", "shadowsocks"}:
        outbound.update({"type": "shadowsocks", "method": proxy.get("cipher") or proxy.get("method"),
                         "password": proxy.get("password")})
        plugin = proxy.get("plugin")
        if plugin:
            outbound["plugin"] = plugin
            opts = proxy.get("plugin-opts") or {}
            outbound["plugin_opts"] = ";".join(f"{k}={v}" for k, v in opts.items())
        return {"endpoint": False, "value": outbound}
    if kind in {"hysteria2", "hy2"}:
        outbound["type"] = "hysteria2"
        if proxy.get("password"):
            outbound["password"] = proxy["password"]
        obfs = proxy.get("obfs")
        if obfs:
            if isinstance(obfs, dict):
                obfs_type = obfs.get("type") or "salamander"
                obfs_password = obfs.get("password") or proxy.get("obfs-password")
            else:
                obfs_type = str(obfs)
                obfs_password = proxy.get("obfs-password") or proxy.get("obfsPassword")
            if not obfs_password:
                raise ValueError("Clash Hysteria2 obfs requires obfs-password")
            outbound["obfs"] = {"type": obfs_type, "password": obfs_password}
        ports = proxy.get("ports") or proxy.get("server-ports")
        if ports:
            outbound.pop("server_port", None)
            outbound["server_ports"] = _normalize_port_ranges(ports)
        if proxy.get("hop-interval"):
            outbound["hop_interval"] = proxy["hop-interval"]
        if proxy.get("up"):
            outbound["up_mbps"] = int(str(proxy["up"]).lower().replace("mbps", "").strip())
        if proxy.get("down"):
            outbound["down_mbps"] = int(str(proxy["down"]).lower().replace("mbps", "").strip())
        outbound["tls"] = tls
        return {"endpoint": False, "value": outbound}
    if kind == "hysteria":
        outbound["type"] = "hysteria"
        auth = proxy.get("auth") or proxy.get("auth-str") or proxy.get("auth_str")
        if auth:
            outbound["auth_str"] = auth
        for target, source in (("up_mbps", "up"), ("down_mbps", "down")):
            value = proxy.get(source) or proxy.get(source + "-mbps")
            if value:
                outbound[target] = int(str(value).lower().replace("mbps", "").strip())
        if proxy.get("obfs"):
            outbound["obfs"] = proxy["obfs"]
        outbound["tls"] = tls
        return {"endpoint": False, "value": outbound}
    if kind == "tuic":
        outbound.update({"type": "tuic", "uuid": proxy.get("uuid"), "password": proxy.get("password")})
        if proxy.get("congestion-controller") or proxy.get("congestion_control"):
            outbound["congestion_control"] = proxy.get("congestion-controller") or proxy.get("congestion_control")
        if proxy.get("udp-relay-mode") or proxy.get("udp_relay_mode"):
            outbound["udp_relay_mode"] = proxy.get("udp-relay-mode") or proxy.get("udp_relay_mode")
        if proxy.get("zero-rtt-handshake") is True or proxy.get("reduce-rtt") is True:
            outbound["zero_rtt_handshake"] = True
        outbound["tls"] = tls
        return {"endpoint": False, "value": outbound}
    if kind in {"socks5", "socks"}:
        outbound.update({"type": "socks", "version": "5"})
        if proxy.get("username"):
            outbound["username"] = proxy["username"]
        if proxy.get("password"):
            outbound["password"] = proxy["password"]
        return {"endpoint": False, "value": outbound}
    if kind == "http":
        outbound["type"] = "http"
        if proxy.get("username"):
            outbound["username"] = proxy["username"]
        if proxy.get("password"):
            outbound["password"] = proxy["password"]
        if tls:
            outbound["tls"] = tls
        return {"endpoint": False, "value": outbound}
    if kind == "ssh":
        outbound.update({"type": "ssh", "user": proxy.get("username") or proxy.get("user")})
        if proxy.get("password"):
            outbound["password"] = proxy["password"]
        if proxy.get("private-key") or proxy.get("private_key"):
            outbound["private_key"] = proxy.get("private-key") or proxy.get("private_key")
        if proxy.get("private-key-passphrase"):
            outbound["private_key_passphrase"] = proxy["private-key-passphrase"]
        if proxy.get("host-key"):
            outbound["host_key"] = [proxy["host-key"]]
        return {"endpoint": False, "value": outbound}
    if kind == "wireguard":
        private_key = proxy.get("private-key") or proxy.get("private_key")
        public_key = proxy.get("public-key") or proxy.get("public_key")
        addresses = [str(proxy[k]).strip() for k in ("ip", "ipv6") if proxy.get(k)]
        if not private_key or not public_key or not addresses:
            raise ValueError("Clash WireGuard requires private-key, public-key and ip/ipv6")
        peer = {"address": server, "port": port, "public_key": public_key,
                "allowed_ips": ["0.0.0.0/0", "::/0"]}
        psk = proxy.get("pre-shared-key") or proxy.get("pre_shared_key")
        if psk:
            peer["pre_shared_key"] = psk
        reserved = proxy.get("reserved")
        if reserved is not None:
            try:
                reserved_bytes = [int(x.strip()) for x in (reserved if isinstance(reserved, list) else str(reserved).split(","))]
            except (TypeError, ValueError) as exc:
                raise ValueError("Invalid Clash WireGuard reserved byte") from exc
            if len(reserved_bytes) != 3 or any(x < 0 or x > 255 for x in reserved_bytes):
                raise ValueError("Clash WireGuard reserved must contain three bytes")
            peer["reserved"] = reserved_bytes
        keepalive = proxy.get("persistent-keepalive") or proxy.get("persistent_keepalive")
        if keepalive is not None:
            peer["persistent_keepalive_interval"] = int(keepalive)
        endpoint = {"type": "wireguard", "tag": f"clash-{index}", "address": addresses,
                    "private_key": private_key, "peers": [peer]}
        if proxy.get("mtu"):
            endpoint["mtu"] = int(proxy["mtu"])
        return {"endpoint": True, "value": endpoint}
    raise ValueError(f"Unsupported Clash proxy type: {kind or 'missing'}")


def _parse_yaml_config(text):
    try:
        import yaml
        value = yaml.safe_load(text)
    except Exception:
        return None
    if isinstance(value, list):
        if not value:
            return None
        first = next((x for x in value if isinstance(x, dict)), None)
        if first and first.get("type"):
            return {"engine": "sing-box", "config": {"outbounds": value}}
        if first and first.get("protocol"):
            return {"engine": "xray", "config": {"outbounds": value}}
        return None
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("outbounds"), list):
        first = next((x for x in value["outbounds"] if isinstance(x, dict)), {})
        if first.get("protocol"):
            return {"engine": "xray", "config": value}
        if first.get("type"):
            return {"engine": "sing-box", "config": value}
    if isinstance(value.get("endpoints"), list):
        return {"engine": "sing-box", "config": value}
    if value.get("type"):
        return {"engine": "sing-box", "config": {"outbounds": [value]}}
    if value.get("protocol"):
        return {"engine": "xray", "config": {"outbounds": [value]}}
    proxies = value.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        return None
    outbounds, endpoints, name_to_tag = [], [], {}
    for index, proxy in enumerate(proxies):
        try:
            built = _clash_proxy(proxy, index)
        except ValueError as exc:
            if str(exc).startswith("Unsupported Clash proxy type"):
                raise UnsupportedConfigFormatError(str(exc)) from exc
            raise
        item = built["value"]
        name_to_tag[str(proxy.get("name") or f"clash-{index}")] = item["tag"]
        (endpoints if built["endpoint"] else outbounds).append(item)
    tags = list(name_to_tag.values())
    groups = value.get("proxy-groups") or []
    group = next((item for item in groups
                  if isinstance(item, dict) and item.get("proxies")), None)
    group_members = []
    if group:
        group_members = list(dict.fromkeys(
            name_to_tag[str(name)] for name in group.get("proxies", [])
            if str(name) in name_to_tag
        ))
    members = group_members or tags
    if not members:
        raise UnsupportedConfigFormatError("Clash config has no supported proxy entries")
    selected = "gm-backend-clash-selector"
    outbounds.insert(0, {
        "type": "selector", "tag": selected,
        "outbounds": members, "default": members[0],
    })
    config = {"log": {"disabled": False, "level": "warn"},
              "outbounds": outbounds,
              "route": {"final": selected}}
    if endpoints:
        config["endpoints"] = endpoints
    return {"engine": "sing-box", "config": config}
