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


def _normalize_hop_interval(value):
    """Normalize Hysteria hop intervals to explicit Go duration strings."""
    if value is None or value == "":
        return None
    text = str(value).strip().lower()
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        text += "s"
    parts = re.findall(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)", text)
    if not parts or "".join(number + unit for number, unit in parts) != text:
        raise ValueError("Invalid Hysteria hop_interval duration")
    if not any(float(number) > 0 for number, _unit in parts):
        raise ValueError("Hysteria hop_interval must be greater than zero")
    return text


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
            engine = _native_outbound_engine(value)
            if engine:
                return {"engine": engine, "config": {"outbounds": value}}
        elif isinstance(value, dict):
            outbounds = value.get("outbounds")
            if isinstance(outbounds, list):
                engine = _native_outbound_engine(outbounds)
                if engine:
                    return {"engine": engine, "config": value}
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
        # Some share-link exporters append generic transport fields to every
        # protocol. Hysteria2 is QUIC/UDP and has no URI path transport; accept
        # only neutral placeholders rather than silently discarding real data.
        generic_type = _pick(q, "type")
        if generic_type and generic_type.lower() not in {"udp", "quic"}:
            raise UnsupportedConfigFormatError(
                "Hysteria2 transport type must be udp or quic"
            )
        generic_path = _pick(q, "path")
        if generic_path and generic_path.strip() not in {"", "/"}:
            raise UnsupportedConfigFormatError(
                "Hysteria2 does not support a non-empty transport path"
            )
        allowed = {
            "auth", "password", "security", "sni", "servername", "hostname", "peer",
            "type", "path",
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
            outbound["hop_interval"] = _normalize_hop_interval(_pick(q, "hopinterval"))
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
            outbound["hop_interval"] = _normalize_hop_interval(_pick(q, "hop_interval"))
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



def _normalize_probe_singbox_groups(outbounds: list[dict], endpoint_tags: set[str]) -> None:
    """Keep automatic Probe selection away from direct/block/dns members."""
    by_tag = {item["tag"]: item for item in outbounds}

    def is_proxy_tag(tag: str, visiting: set[str]) -> bool:
        if tag in endpoint_tags:
            return True
        outbound = by_tag.get(tag)
        if outbound is None:
            raise ValueError(f"sing-box group references missing outbound: {tag}")
        kind = str(outbound.get("type") or "").lower()
        if kind in {"direct", "block", "dns"}:
            return False
        if kind not in {"selector", "urltest"}:
            return True
        if tag in visiting:
            raise ValueError(f"sing-box outbound group cycle detected: {tag}")
        visiting.add(tag)
        members = outbound.get("outbounds")
        if not isinstance(members, list) or not members:
            raise ValueError(f"sing-box {kind} group {tag} has no members")
        proxy_members = []
        for member in members:
            if not isinstance(member, str) or not member:
                raise ValueError(f"sing-box {kind} group {tag} has an invalid member")
            if member not in by_tag and member not in endpoint_tags:
                raise ValueError(f"sing-box {kind} group {tag} references missing outbound '{member}'")
            if is_proxy_tag(member, visiting):
                proxy_members.append(member)
        visiting.remove(tag)
        if not proxy_members:
            if kind == "urltest":
                raise ValueError(f"sing-box urltest group {tag} has no proxy-capable members")
            # A direct-only manual selector may be an intentional bypass group
            # in the imported profile. Keep it intact but never select it for
            # the Probe's forced proxy route.
            return False
        # Probe must never select a direct/block/dns member, including from a
        # manual selector's saved default or its remaining selectable list.
        outbound["outbounds"] = proxy_members
        if kind == "selector" and outbound.get("default") not in proxy_members:
            outbound["default"] = proxy_members[0]
        return True

    for outbound in outbounds:
        if isinstance(outbound, dict) and outbound.get("type") in {"selector", "urltest"}:
            is_proxy_tag(str(outbound.get("tag") or ""), set())


def _is_probe_singbox_proxy_tag(tag: str, outbounds: list[dict], endpoint_tags: set[str]) -> bool:
    by_tag = {item["tag"]: item for item in outbounds}
    visiting = set()

    def visit(current: str) -> bool:
        if current in endpoint_tags:
            return True
        outbound = by_tag.get(current)
        if outbound is None:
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
        result = any(visit(member) for member in members if isinstance(member, str))
        visiting.remove(current)
        return result

    return visit(tag)


def _unique_probe_tag(base: str, used: set[str]) -> str:
    tag = base
    suffix = 2
    while tag in used:
        tag = f"{base}-{suffix}"
        suffix += 1
    return tag


def _valid_xray_balancer_tags(routing: dict, outbounds: list[dict]) -> set[str]:
    outbound_protocols = {
        item.get("tag"): str(item.get("protocol") or "").lower()
        for item in outbounds if isinstance(item, dict) and item.get("tag")
    }
    balancers = routing.get("balancers") or []
    if not isinstance(balancers, list):
        raise ValueError("Invalid Xray routing.balancers")
    valid_balancers = set()
    for balancer in balancers:
        if not isinstance(balancer, dict) or not balancer.get("tag"):
            continue
        selectors = balancer.get("selector") or []
        if not isinstance(selectors, list):
            continue
        matched = []
        for tag, protocol in outbound_protocols.items():
            if any(
                isinstance(pattern, str) and pattern and _safe_regex_search(pattern, tag)
                for pattern in selectors
            ):
                matched.append((tag, protocol))
        fallback = balancer.get("fallbackTag")
        if matched and all(protocol not in {"freedom", "blackhole", "dns", "loopback"} for _, protocol in matched):
            valid_balancers.add(balancer["tag"])
        elif not matched and fallback in outbound_protocols and outbound_protocols[fallback] not in {
            "freedom", "blackhole", "dns", "loopback"
        }:
            valid_balancers.add(balancer["tag"])
    return valid_balancers


def _safe_regex_search(pattern: str, value: str) -> bool:
    try:
        return re.search(pattern, value) is not None
    except re.error:
        return False


def _normalize_probe_xray_balancers(
    routing: dict, outbounds: list[dict], selected_outbound: str
) -> None:
    balancers = routing.get("balancers") or []
    if not isinstance(balancers, list):
        raise ValueError("Invalid Xray routing.balancers")
    protocols = {
        item.get("tag"): str(item.get("protocol") or "").lower()
        for item in outbounds if isinstance(item, dict) and item.get("tag")
    }
    proxy_tags = [
        tag for tag, protocol in protocols.items()
        if protocol not in {"freedom", "blackhole", "dns", "loopback"}
    ]
    seen = set()
    for balancer in balancers:
        if not isinstance(balancer, dict):
            raise ValueError("Invalid Xray balancer")
        tag = balancer.get("tag")
        if not isinstance(tag, str) or not tag:
            raise ValueError("Xray balancer has no tag")
        if tag in seen:
            raise ValueError(f"Duplicate Xray balancer tag: {tag}")
        seen.add(tag)
        raw_selectors = balancer.get("selector") or []
        if not isinstance(raw_selectors, list):
            raise ValueError(f"Invalid Xray balancer selector: {tag}")
        matched = [
            outbound_tag for outbound_tag in proxy_tags
            if any(
                isinstance(pattern, str) and pattern and _safe_regex_search(pattern, outbound_tag)
                for pattern in raw_selectors
            )
        ]
        fallback = balancer.get("fallbackTag")
        if fallback not in proxy_tags:
            fallback = matched[0] if matched else selected_outbound
        if not matched:
            matched = [fallback]
        balancer["selector"] = ["^" + re.escape(outbound_tag) + "$" for outbound_tag in matched]
        balancer["fallbackTag"] = fallback


def _select_probe_xray_route(
    routing: dict, outbounds: list[dict], selected_outbound: str, inbound_tag: str
) -> tuple[str, str]:
    protocols = {
        item.get("tag"): str(item.get("protocol") or "").lower()
        for item in outbounds if isinstance(item, dict) and item.get("tag")
    }
    valid_balancers = _valid_xray_balancer_tags(routing, outbounds)
    rules = routing.get("rules") or []
    if not isinstance(rules, list):
        raise ValueError("Invalid Xray routing.rules")
    catch_all_keys = {"type", "inboundTag", "outboundTag", "balancerTag", "ruleTag"}
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Invalid Xray routing rule")
        if any(key not in catch_all_keys for key in rule):
            continue
        raw_tags = rule.get("inboundTag")
        tags = [raw_tags] if isinstance(raw_tags, str) else raw_tags if isinstance(raw_tags, list) else []
        if raw_tags is not None and not isinstance(raw_tags, (str, list)):
            raise ValueError("Invalid Xray inboundTag routing rule")
        if tags and inbound_tag not in tags:
            continue
        balancer_tag = rule.get("balancerTag")
        if balancer_tag in valid_balancers:
            return "balancerTag", balancer_tag
        outbound_tag = rule.get("outboundTag")
        if outbound_tag in protocols and protocols[outbound_tag] not in {
            "freedom", "blackhole", "dns", "loopback"
        }:
            return "outboundTag", outbound_tag
    return "outboundTag", selected_outbound


def _normalize_probe_xray_dns(
    config: dict, selected_outbound: str,
    default_route_field: str = "outboundTag", default_route_tag: str | None = None,
) -> None:
    dns = config.get("dns")
    if dns is None:
        dns = {}
    if not isinstance(dns, dict):
        raise ValueError("Invalid Xray dns object")
    dns_tag = dns.get("tag")
    if not isinstance(dns_tag, str) or not dns_tag.strip():
        dns_tag = "dns-module"
    dns["tag"] = dns_tag

    inbounds = config.get("inbounds") or []
    if not isinstance(inbounds, list):
        raise ValueError("Invalid Xray inbounds")
    inbound_tags = {
        item.get("tag") for item in inbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str) and item.get("tag")
    }
    if dns_tag in inbound_tags:
        raise ValueError(f"Xray DNS inbound tag conflicts with configured inbound: {dns_tag}")

    servers = dns.setdefault("servers", [])
    if not isinstance(servers, list):
        raise ValueError("Invalid Xray dns.servers")
    existing_addresses = set()
    for index, server in enumerate(servers):
        if isinstance(server, str):
            existing_addresses.add(server)
        elif isinstance(server, dict):
            address = server.get("address")
            if not isinstance(address, str) or not address.strip():
                raise ValueError(f"Invalid Xray DNS server at index {index}")
            existing_addresses.add(address)
        else:
            raise ValueError(f"Invalid Xray DNS server at index {index}")

    for address in ("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"):
        if address not in existing_addresses:
            servers.append({"address": address, "queryStrategy": "UseIPv4"})
    dns_hosts = dns.setdefault("hosts", {})
    if not isinstance(dns_hosts, dict):
        raise ValueError("Invalid Xray dns.hosts")
    dns_hosts.setdefault("cloudflare-dns.com", "1.1.1.1")
    dns_hosts.setdefault("dns.google", "8.8.8.8")
    dns["queryStrategy"] = "UseIP"
    dns.setdefault("enableParallelQuery", True)
    config["dns"] = dns

    outbounds = config["outbounds"]
    used_tags = {
        item.get("tag") for item in outbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str)
    }
    dns_outbound_tag = _unique_probe_tag("gm-backend-dns-out", used_tags)
    outbounds.append({"protocol": "dns", "tag": dns_outbound_tag})

    routing = config.setdefault("routing", {})
    if not isinstance(routing, dict):
        raise ValueError("Invalid Xray routing object")
    rules = routing.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid Xray routing.rules")
    outbound_protocols = {
        item.get("tag"): str(item.get("protocol") or "").lower()
        for item in outbounds if isinstance(item, dict) and item.get("tag")
    }
    valid_balancers = _valid_xray_balancer_tags(routing, outbounds)

    dns_rules = []
    other_rules = []
    has_catch_all = False
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Invalid Xray routing rule")
        raw_tags = rule.get("inboundTag")
        tags = [raw_tags] if isinstance(raw_tags, str) else raw_tags if isinstance(raw_tags, list) else []
        if raw_tags is not None and not isinstance(raw_tags, (str, list)):
            raise ValueError("Invalid Xray inboundTag routing rule")
        mapped = []
        for tag in tags:
            replacement = (
                dns_tag if tag in {"dns", "dns-module"} and tag not in inbound_tags
                else tag
            )
            if replacement not in mapped:
                mapped.append(replacement)
        if isinstance(raw_tags, str):
            rule["inboundTag"] = mapped[0] if mapped else raw_tags
        elif isinstance(raw_tags, list):
            rule["inboundTag"] = mapped

        if dns_tag not in mapped:
            other_rules.append(rule)
            continue

        outbound_tag = rule.get("outboundTag")
        balancer_tag = rule.get("balancerTag")
        valid_outbound = outbound_tag in outbound_protocols and outbound_protocols[outbound_tag] not in {
            "dns", "blackhole", "loopback"
        }
        valid_balancer = balancer_tag in valid_balancers
        if not valid_outbound and not valid_balancer:
            rule.pop("outboundTag", None)
            rule.pop("balancerTag", None)
            rule[default_route_field] = default_route_tag or selected_outbound
        elif valid_outbound and not valid_balancer:
            rule.pop("balancerTag", None)
        elif valid_balancer and not valid_outbound:
            rule.pop("outboundTag", None)
        dns_rules.append(rule)
        if set(rule).issubset({"type", "inboundTag", "outboundTag", "balancerTag"}):
            has_catch_all = True

    if not has_catch_all:
        dns_rules.append({
            "type": "field",
            "inboundTag": [dns_tag],
            default_route_field: default_route_tag or selected_outbound,
        })
    routing["rules"] = dns_rules + other_rules


def _ensure_probe_singbox_dns(dns: dict, selected_outbound: str, inbound_tag: str) -> None:
    servers = dns.setdefault("servers", [])
    if not isinstance(servers, list):
        raise ValueError("Invalid sing-box dns.servers")
    used_tags = set()
    normalized_servers = []
    for index, server in enumerate(servers):
        if isinstance(server, str):
            server = {
                "type": "udp",
                "tag": _unique_probe_tag(f"gm-backend-dns-{index}", used_tags),
                "server": server,
                "server_port": 53,
            }
        if not isinstance(server, dict):
            raise ValueError(f"Invalid sing-box DNS server at index {index}")
        tag = server.get("tag")
        if not isinstance(tag, str) or not tag.strip():
            tag = _unique_probe_tag(f"gm-backend-dns-{index}", used_tags)
            server["tag"] = tag
        if tag in used_tags:
            raise ValueError(f"Duplicate sing-box DNS server tag: {tag}")
        used_tags.add(tag)
        normalized_servers.append(server)
    servers[:] = normalized_servers

    secure_types = {"tls", "https", "quic", "h3"}
    has_secure_remote = any(
        isinstance(server, dict) and server.get("type") in secure_types
        for server in servers
    )
    remote_tag = None
    if not has_secure_remote:
        remote_tag = _unique_probe_tag("gm-backend-remote-dns", used_tags)
        servers.append({
            "type": "https",
            "tag": remote_tag,
            "server": "1.1.1.1",
            "server_port": 443,
            "path": "/dns-query",
            "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
            "detour": selected_outbound,
        })
        used_tags.add(remote_tag)

    final_tag = dns.get("final")
    if not isinstance(final_tag, str) or not final_tag.strip() or final_tag not in used_tags:
        secure_default = next((
            server.get("tag") for server in servers
            if isinstance(server, dict) and server.get("type") in secure_types
            and not str(server.get("tag") or "").startswith("gm-backend-dns-injection-fallback")
        ), None)
        dns["final"] = secure_default or remote_tag or (servers[0].get("tag") if servers else None)
    final_tag = dns.get("final")
    primary = next((
        server for server in servers
        if isinstance(server, dict) and server.get("tag") == final_tag
    ), None)
    if primary and primary.get("type") in secure_types and not primary.get("detour"):
        primary["detour"] = selected_outbound

    fallback = next((
        server for server in servers
        if isinstance(server, dict)
        and str(server.get("tag") or "").startswith("gm-backend-dns-injection-fallback")
        and server.get("type") == "https"
        and server.get("detour") in {None, "", selected_outbound}
    ), None)
    if fallback is None:
        primary_host = str((primary or {}).get("server") or "").lower()
        primary_sni = str(((primary or {}).get("tls") or {}).get("server_name") or "").lower()
        use_google = (
            primary_host in {"1.1.1.1", "1.0.0.1"}
            or "cloudflare-dns.com" in primary_host
            or primary_host.startswith("2606:4700:4700:")
            or primary_sni == "cloudflare-dns.com"
        )
        fallback_host = "8.8.8.8" if use_google else "1.1.1.1"
        fallback_sni = "dns.google" if use_google else "cloudflare-dns.com"
        fallback_tag = _unique_probe_tag("gm-backend-dns-injection-fallback", used_tags)
        fallback = {
            "type": "https",
            "tag": fallback_tag,
            "server": fallback_host,
            "server_port": 443,
            "path": "/dns-query",
            "tls": {"enabled": True, "server_name": fallback_sni},
            "detour": selected_outbound,
        }
        servers.append(fallback)
        used_tags.add(fallback_tag)
    elif not fallback.get("detour"):
        fallback["detour"] = selected_outbound
    fallback_tag = fallback["tag"]

    rules = dns.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid sing-box dns.rules")
    dns["strategy"] = "ipv4_only"

    # sing-box 1.14 rejects the old per-rule strategy field; retain all other
    # rule matchers and actions, including rules that already declare action.
    match_keys = {
        "inbound", "action", "server", "strategy", "tag",
        "disable_cache", "rewrite_ttl", "client_subnet",
    }
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Invalid sing-box DNS rule")
        rule.pop("strategy", None)

    has_primary_response_check = any(
        isinstance(rule, dict)
        and str(rule.get("match_response") or "").startswith("gm-backend-primary-dns")
        for rule in rules
    )
    has_fallback_response_check = any(
        isinstance(rule, dict)
        and str(rule.get("match_response") or "").startswith("gm-backend-fallback-dns")
        for rule in rules
    )
    if has_primary_response_check and has_fallback_response_check:
        return

    catch_all = None
    catch_all_index = None
    for index, rule in enumerate(rules):
        raw_inbound = rule.get("inbound")
        if isinstance(raw_inbound, str):
            inbound_tags = [raw_inbound]
        elif isinstance(raw_inbound, list):
            inbound_tags = raw_inbound
        elif raw_inbound is None:
            inbound_tags = []
        else:
            raise ValueError("Invalid sing-box DNS rule inbound matcher")
        matches_inbound = not raw_inbound or inbound_tag in inbound_tags
        if matches_inbound and set(rule).issubset(match_keys):
            catch_all = rule
            catch_all_index = index
            break

    used_rule_tags = {
        rule.get("tag") for rule in rules
        if isinstance(rule, dict) and isinstance(rule.get("tag"), str)
    }
    primary_response_tag = _unique_probe_tag("gm-backend-primary-dns", used_rule_tags)
    fallback_response_tag = _unique_probe_tag(
        "gm-backend-fallback-dns", used_rule_tags | {primary_response_tag}
    )
    injection_cidrs = ["10.10.34.0/24", "2001:4188:2:600:10:10:34:0/120"]

    if catch_all is not None and catch_all.get("action") in {"route", "evaluate"}:
        # Keep the user's selected primary resolver and match scope, but make
        # carrier-injected responses eligible for the fallback chain. Move the
        # catch-all after split-DNS rules so it cannot shadow them.
        selected_primary = catch_all.get("server") or final_tag
        catch_all["action"] = "evaluate"
        catch_all["server"] = selected_primary
        catch_all["tag"] = primary_response_tag
        if catch_all_index is not None:
            rules.pop(catch_all_index)
            rules.append(catch_all)
    else:
        rules.append({
            "inbound": [inbound_tag],
            "action": "evaluate",
            "server": final_tag,
            "tag": primary_response_tag,
        })

    rules.extend([
        {
            "match_response": primary_response_tag,
            "ip_cidr": injection_cidrs,
            "action": "evaluate",
            "server": fallback_tag,
            "tag": fallback_response_tag,
        },
        {
            "match_response": fallback_response_tag,
            "ip_cidr": injection_cidrs,
            "action": "reject",
            "method": "drop",
        },
        {"match_response": fallback_response_tag, "action": "respond"},
        {
            "match_response": primary_response_tag,
            "ip_cidr": injection_cidrs,
            "action": "reject",
            "method": "drop",
        },
        {"match_response": primary_response_tag, "action": "respond"},
    ])


def _singbox_server_hostname(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if "://" in raw:
        host = urlsplit(raw).hostname
        return host.lower() if host else None
    if raw.startswith("[") and "]" in raw:
        return raw[1:raw.index("]")].lower()
    if raw.count(":") == 1:
        raw = raw.rsplit(":", 1)[0]
    return raw.rstrip(".").lower() or None


def _ensure_probe_domain_resolver(config: dict, route: dict) -> str:
    dns = config.setdefault("dns", {})
    servers = dns.setdefault("servers", [])
    if not isinstance(servers, list):
        raise ValueError("Invalid sing-box dns.servers")
    server_tags = {
        server.get("tag") for server in servers
        if isinstance(server, dict) and isinstance(server.get("tag"), str)
    }
    raw_default_resolver = route.get("default_domain_resolver")
    if isinstance(raw_default_resolver, dict):
        # Preserve supported DomainResolveOptions such as timeout and client_subnet.
        default_resolver = dict(raw_default_resolver)
        resolver_tag = default_resolver.get("server")
    elif isinstance(raw_default_resolver, str):
        # Older profiles may still use the legacy string form. sing-box 1.14.9
        # requires route.default_domain_resolver to be a DomainResolveOptions object.
        resolver_tag = raw_default_resolver
        default_resolver = {"strategy": "prefer_ipv4"}
    else:
        resolver_tag = None
        default_resolver = {"strategy": "prefer_ipv4"}

    if not isinstance(resolver_tag, str) or resolver_tag not in server_tags:
        local_server = next((
            server for server in servers
            if isinstance(server, dict) and server.get("type") == "local"
            and isinstance(server.get("tag"), str)
        ), None)
        if local_server:
            resolver_tag = local_server["tag"]
        else:
            resolver_tag = _unique_probe_tag("gm-backend-bootstrap-dns", server_tags)
            servers.append({"type": "local", "tag": resolver_tag})
            server_tags.add(resolver_tag)
    default_resolver["server"] = resolver_tag
    if not default_resolver.get("strategy"):
        default_resolver["strategy"] = "prefer_ipv4"
    route["default_domain_resolver"] = default_resolver

    def needs_resolver(item: dict) -> bool:
        host = _singbox_server_hostname(item.get("server"))
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                return True
        for peer in item.get("peers") or []:
            if not isinstance(peer, dict):
                continue
            endpoint = peer.get("server") or peer.get("endpoint") or peer.get("address")
            host = _singbox_server_hostname(endpoint)
            if host:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    return True
        return False

    for collection_name in ("outbounds", "endpoints"):
        for item in config.get(collection_name) or []:
            if isinstance(item, dict) and needs_resolver(item):
                current = item.get("domain_resolver")
                if not isinstance(current, str) or current not in server_tags:
                    item["domain_resolver"] = resolver_tag
    for server in servers:
        if isinstance(server, dict) and needs_resolver(server):
            current = server.get("domain_resolver")
            if not isinstance(current, str) or current not in server_tags:
                server["domain_resolver"] = resolver_tag
    return resolver_tag


def _remap_singbox_inbound_matchers(
    rules: object, original_inbound_tags: set[str], replacement_tag: str
) -> None:
    if rules is None or not original_inbound_tags:
        return
    if not isinstance(rules, list):
        raise ValueError("Invalid sing-box inbound matcher rules")
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Invalid sing-box rule while remapping inbound tags")
        raw = rule.get("inbound")
        if isinstance(raw, str):
            if raw in original_inbound_tags:
                rule["inbound"] = replacement_tag
        elif isinstance(raw, list):
            mapped = []
            for tag in raw:
                replacement = replacement_tag if tag in original_inbound_tags else tag
                if replacement not in mapped:
                    mapped.append(replacement)
            rule["inbound"] = mapped
        elif raw is not None:
            raise ValueError("Invalid sing-box inbound matcher")


def prepare_singbox_config(source: dict, local_port: int) -> dict:
    """Attach Probe's SOCKS inlet and endpoint selector without discarding config sections."""
    config = json.loads(json.dumps(source))
    original_inbounds = config.get("inbounds") or []
    if not isinstance(original_inbounds, list):
        raise ValueError("Invalid sing-box inbounds")
    original_inbound_tags = {
        item.get("tag") for item in original_inbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str) and item.get("tag")
    }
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
        if not isinstance(tag, str) or not tag.strip():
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
        if not isinstance(tag, str) or not tag.strip():
            tag = f"gm-native-endpoint-{index}"
            endpoint["tag"] = tag
        if tag in outbound_tags or tag in endpoint_tags:
            raise ValueError(f"Duplicate/colliding sing-box endpoint tag: {tag}")
        endpoint_tags.append(tag)
    endpoint_tag_set = set(endpoint_tags)
    _normalize_probe_singbox_groups(outbounds, endpoint_tag_set)
    route = config.setdefault("route", {})
    if not isinstance(route, dict):
        raise ValueError("Invalid sing-box route object")
    # Test the profile's actual default route when it is proxy-capable.
    # Choosing the first proxy outbound can benchmark an unused node instead
    # of the selector/urltest group configured as route.final.
    preferred_final = route.get("final")
    selected = (
        preferred_final
        if isinstance(preferred_final, str)
        and preferred_final in outbound_tags
        and _is_probe_singbox_proxy_tag(preferred_final, outbounds, endpoint_tag_set)
        else next((
            outbound["tag"] for outbound in outbounds
            if _is_probe_singbox_proxy_tag(outbound["tag"], outbounds, endpoint_tag_set)
        ), None)
    )
    if selected is None and endpoint_tags:
        direct_tag = "gm-backend-direct"
        suffix = 2
        while direct_tag in outbound_tags or direct_tag in endpoint_tag_set:
            direct_tag = f"gm-backend-direct-{suffix}"
            suffix += 1
        outbounds.append({"type": "direct", "tag": direct_tag})
        outbound_tags.add(direct_tag)
        selector_tag = "gm-backend-endpoint-selector"
        suffix = 2
        while selector_tag in outbound_tags or selector_tag in endpoint_tag_set:
            selector_tag = f"gm-backend-endpoint-selector-{suffix}"
            suffix += 1
        outbounds.append({
            "type": "selector", "tag": selector_tag,
            "outbounds": endpoint_tags, "default": endpoint_tags[0],
        })
        selected = selector_tag
    if selected is None:
        raise ValueError("sing-box config has no usable proxy outbound or endpoint")
    config["outbounds"] = outbounds
    config["endpoints"] = endpoints
    socks_inbound_tag = "gm-backend-socks-in"
    inbound_suffix = 2
    while socks_inbound_tag in outbound_tags or socks_inbound_tag in endpoint_tag_set:
        socks_inbound_tag = f"gm-backend-socks-in-{inbound_suffix}"
        inbound_suffix += 1
    config["inbounds"] = [{
        "type": "socks", "tag": socks_inbound_tag,
        "listen": "127.0.0.1", "listen_port": int(local_port),
    }]
    _ensure_probe_domain_resolver(config, route)
    rules = route.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid sing-box route.rules")
    _remap_singbox_inbound_matchers(rules, original_inbound_tags, socks_inbound_tag)
    rules.insert(0, {
        "inbound": [socks_inbound_tag],
        "action": "route",
        "outbound": selected,
    })
    dns = config.get("dns")
    if dns is None:
        dns = {}
    if not isinstance(dns, dict):
        raise ValueError("Invalid sing-box dns object")
    _remap_singbox_inbound_matchers(dns.get("rules"), original_inbound_tags, socks_inbound_tag)
    _ensure_probe_singbox_dns(dns, selected, socks_inbound_tag)
    config["dns"] = dns
    current_final = route.get("final")
    if not isinstance(current_final, str) or not _is_probe_singbox_proxy_tag(
        current_final, outbounds, endpoint_tag_set
    ):
        route["final"] = selected
    config.setdefault("log", {"disabled": False, "level": "warn"})
    return config


def prepare_xray_config(source: dict, local_port: int) -> dict:
    """Attach the backend SOCKS inbound and an inbound-scoped route to native Xray JSON."""
    config = json.loads(json.dumps(source))
    original_inbounds = config.get("inbounds") or []
    if not isinstance(original_inbounds, list):
        raise ValueError("Invalid Xray inbounds")
    original_inbound_tags = {
        item.get("tag") for item in original_inbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str) and item.get("tag")
    }
    outbounds = config.setdefault("outbounds", [])
    if not isinstance(outbounds, list) or not outbounds:
        raise ValueError("Native Xray config has no outbounds")
    outbound_tags = set()
    for index, outbound in enumerate(outbounds):
        if not isinstance(outbound, dict) or not outbound.get("protocol"):
            raise ValueError(f"Invalid Xray outbound at index {index}")
        tag = outbound.get("tag")
        if not isinstance(tag, str) or not tag.strip():
            tag = f"gm-native-out-{index}"
            outbound["tag"] = tag
        if tag in outbound_tags:
            raise ValueError(f"Duplicate Xray outbound tag: {tag}")
        outbound_tags.add(tag)
    selected = next((x["tag"] for x in outbounds
                     if x.get("protocol") not in {"freedom", "blackhole", "dns", "loopback"}), None)
    if selected is None:
        raise ValueError("Xray config has no proxy-capable outbound")

    dns = config.get("dns")
    if dns is not None and not isinstance(dns, dict):
        raise ValueError("Invalid Xray dns object")
    dns_tag = dns.get("tag") if isinstance(dns, dict) else None
    dns_tag = dns_tag.strip() if isinstance(dns_tag, str) and dns_tag.strip() else "dns-module"
    if dns_tag == "gm-backend-socks-in":
        dns_tag = "gm-backend-dns-module"
        if isinstance(dns, dict):
            dns["tag"] = dns_tag
    if dns_tag in original_inbound_tags:
        raise ValueError(f"Xray DNS inbound tag conflicts with imported inbound: {dns_tag}")
    config["inbounds"] = [{
        "tag": "gm-backend-socks-in", "listen": "127.0.0.1", "port": int(local_port),
        "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
    }]
    routing = config.setdefault("routing", {})
    if not isinstance(routing, dict):
        raise ValueError("Invalid Xray routing object")
    rules = routing.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Invalid Xray routing.rules")
    # The backend replaces imported inbounds with one isolated SOCKS inlet.
    # Preserve the internal DNS inbound tag, but remap all original app/TUN
    # inbound references to the backend inlet so no dangling tags survive.
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Invalid Xray routing rule")
        raw_tags = rule.get("inboundTag")
        if isinstance(raw_tags, str):
            if raw_tags != dns_tag:
                replacement = (
                    dns_tag if raw_tags in {"dns", "dns-module"} and raw_tags not in original_inbound_tags
                    else "gm-backend-socks-in"
                )
                rule["inboundTag"] = [replacement]
        elif isinstance(raw_tags, list):
            mapped = []
            for tag in raw_tags:
                if tag == dns_tag:
                    replacement = dns_tag
                elif tag in {"dns", "dns-module"} and tag not in original_inbound_tags:
                    replacement = dns_tag
                else:
                    replacement = "gm-backend-socks-in"
                if replacement not in mapped:
                    mapped.append(replacement)
            rule["inboundTag"] = mapped
        elif raw_tags is not None:
            raise ValueError("Invalid Xray inboundTag routing rule")
    _normalize_probe_xray_balancers(routing, outbounds, selected)
    probe_route_field, probe_route_tag = _select_probe_xray_route(
        routing, outbounds, selected, "gm-backend-socks-in"
    )
    _normalize_probe_xray_dns(
        config, selected,
        default_route_field=probe_route_field,
        default_route_tag=probe_route_tag,
    )
    normalized_routing = config["routing"]
    normalized_rules = normalized_routing["rules"]
    normalized_rules.insert(0, {
        "type": "field",
        "inboundTag": ["gm-backend-socks-in"],
        probe_route_field: probe_route_tag,
    })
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
            outbound["hop_interval"] = _normalize_hop_interval(proxy["hop-interval"])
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


def _native_outbound_engine(outbounds):
    """Classify every native outbound; mixed Sing-box/Xray arrays are ambiguous."""
    if not isinstance(outbounds, list):
        return None
    kinds = set()
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            continue
        has_type = bool(outbound.get("type"))
        has_protocol = bool(outbound.get("protocol"))
        if has_type and has_protocol:
            raise UnsupportedConfigFormatError(
                "Native outbound mixes sing-box type and Xray protocol fields"
            )
        if has_type:
            kinds.add("sing-box")
        if has_protocol:
            kinds.add("xray")
    if len(kinds) > 1:
        raise UnsupportedConfigFormatError(
            "Native outbound array mixes sing-box and Xray schemas"
        )
    return next(iter(kinds), None)


def _parse_yaml_config(text):
    try:
        import yaml
        value = yaml.safe_load(text)
    except Exception:
        return None
    if isinstance(value, list):
        if not value:
            return None
        engine = _native_outbound_engine(value)
        if engine:
            return {"engine": engine, "config": {"outbounds": value}}
        return None
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("outbounds"), list):
        engine = _native_outbound_engine(value["outbounds"])
        if engine:
            return {"engine": engine, "config": value}
    if isinstance(value.get("endpoints"), list):
        return {"engine": "sing-box", "config": value}
    if value.get("type"):
        return {"engine": "sing-box", "config": {"outbounds": [value]}}
    if value.get("protocol"):
        return {"engine": "xray", "config": {"outbounds": [value]}}
    proxies = value.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        return None

    # Policy sections are accepted only when this adapter can map them
    # without changing rule order or proxy selection. DNS/TUN/providers and
    # script policies remain fail-closed until dedicated converters exist.
    unsupported_sections = {
        key for key in (
            "rule-providers", "proxy-providers", "dns", "tun",
            "listeners", "script", "sub-rules",
        )
        if value.get(key) not in (None, [], {})
    }
    if unsupported_sections:
        raise UnsupportedConfigFormatError(
            "Clash sections are not yet losslessly mapped: "
            + ", ".join(sorted(unsupported_sections))
        )

    groups = value.get("proxy-groups", [])
    if groups is None:
        groups = []
    if not isinstance(groups, list):
        raise UnsupportedConfigFormatError("Clash proxy-groups must be a list")

    outbounds, endpoints, name_to_tag = [], [], {}
    for index, proxy in enumerate(proxies):
        try:
            built = _clash_proxy(proxy, index)
        except ValueError as exc:
            if str(exc).startswith("Unsupported Clash proxy type"):
                raise UnsupportedConfigFormatError(str(exc)) from exc
            raise
        item = built["value"]
        name = str(proxy.get("name") or f"clash-{index}")
        if name in name_to_tag:
            raise UnsupportedConfigFormatError(f"Duplicate Clash proxy name: {name}")
        name_to_tag[name] = item["tag"]
        (endpoints if built["endpoint"] else outbounds).append(item)

    group_definitions = []
    group_tags = {}
    for index, group in enumerate(groups):
        if not isinstance(group, dict):
            raise UnsupportedConfigFormatError("Invalid Clash proxy-group entry")
        name = str(group.get("name") or f"group-{index}")
        if name in name_to_tag or name in group_tags:
            raise UnsupportedConfigFormatError(f"Duplicate Clash proxy-group name: {name}")
        group_type = str(group.get("type") or "").lower()
        if group_type not in {"select", "selector"}:
            raise UnsupportedConfigFormatError(
                f"Unsupported Clash proxy-group type: {group_type or 'missing'}"
            )
        raw_members = group.get("proxies")
        if not isinstance(raw_members, list) or not raw_members:
            raise UnsupportedConfigFormatError(f"Clash proxy-group '{name}' has no members")
        tag = f"gm-backend-clash-group-{index}"
        group_tags[name] = tag
        group_definitions.append((name, tag, group, raw_members))

    direct_tag, block_tag = "gm-backend-clash-direct", "gm-backend-clash-block"
    direct_needed = block_needed = False

    def resolve_member(member):
        nonlocal direct_needed, block_needed
        name = str(member)
        if name in name_to_tag:
            return name_to_tag[name]
        if name in group_tags:
            return group_tags[name]
        if name.upper() == "DIRECT":
            direct_needed = True
            return direct_tag
        if name.upper() in {"REJECT", "REJECT-DROP", "BLOCK"}:
            block_needed = True
            return block_tag
        raise UnsupportedConfigFormatError(
            f"Clash proxy-group contains unresolved members: {name}"
        )

    group_outbounds = []
    referenced_groups = set()
    for name, tag, group, raw_members in group_definitions:
        members = list(dict.fromkeys(resolve_member(member) for member in raw_members))
        referenced_groups.update(
            str(member) for member in raw_members if str(member) in group_tags
        )
        selected = group.get("selected")
        default = resolve_member(selected) if selected is not None else members[0]
        if default not in members:
            raise UnsupportedConfigFormatError(
                f"Clash proxy-group '{name}' selected member is not in its member list"
            )
        group_outbounds.append({
            "type": "selector", "tag": tag, "outbounds": members, "default": default,
        })

    if group_definitions:
        group_members_by_name = {
            name: raw_members for name, _tag, _group, raw_members in group_definitions
        }
        visiting, visited = set(), set()

        def visit_group(name):
            if name in visiting:
                raise UnsupportedConfigFormatError(
                    f"Clash proxy-group cycle detected at: {name}"
                )
            if name in visited:
                return
            visiting.add(name)
            for member in group_members_by_name[name]:
                nested = str(member)
                if nested in group_members_by_name:
                    visit_group(nested)
            visiting.remove(name)
            visited.add(name)

        for group_name in group_members_by_name:
            visit_group(group_name)

        root_candidates = [
            item for item in group_definitions if item[0] not in referenced_groups
        ]
        if len(root_candidates) != 1:
            raise UnsupportedConfigFormatError(
                "Clash proxy-groups must form one rooted selector graph"
            )
        selected = root_candidates[0][1]
    else:
        members = list(name_to_tag.values())
        if not members:
            raise UnsupportedConfigFormatError("Clash config has no supported proxy entries")
        selected = "gm-backend-clash-selector"
        group_outbounds.append({
            "type": "selector", "tag": selected, "outbounds": members, "default": members[0],
        })

    route_rules = []
    raw_rules = value.get("rules", [])
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise UnsupportedConfigFormatError("Clash rules must be a list")
    for rule_index, raw_rule in enumerate(raw_rules):
        if not isinstance(raw_rule, str):
            raise UnsupportedConfigFormatError(f"Invalid Clash rule at index {rule_index}")
        parts = [part.strip() for part in raw_rule.split(",")]
        kind = parts[0].upper() if parts else ""
        if kind in {"MATCH", "FINAL"}:
            if len(parts) != 2 or rule_index != len(raw_rules) - 1:
                raise UnsupportedConfigFormatError("Clash MATCH/FINAL must be the final two-field rule")
            selected = resolve_member(parts[1])
            continue
        if len(parts) < 3:
            raise UnsupportedConfigFormatError(f"Invalid Clash rule at index {rule_index}")
        ip_rule = kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}
        if not ip_rule and len(parts) != 3:
            raise UnsupportedConfigFormatError(f"Unsupported Clash rule option: {raw_rule}")
        target_index = 2 if ip_rule else len(parts) - 1
        target = resolve_member(parts[target_index])
        value_part = parts[1]
        field_map = {
            "DOMAIN": "domain",
            "DOMAIN-SUFFIX": "domain_suffix",
            "DOMAIN-KEYWORD": "domain_keyword",
            "IP-CIDR": "ip_cidr",
            "IP-CIDR6": "ip_cidr",
            "SRC-IP-CIDR": "source_ip_cidr",
            "NETWORK": "network",
        }
        field = field_map.get(kind)
        if kind in {"DST-PORT", "SRC-PORT"}:
            port = value_part
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                raise UnsupportedConfigFormatError(f"Unsupported Clash port rule: {raw_rule}")
            field = "port" if kind == "DST-PORT" else "source_port"
            values = [int(port)]
        elif field:
            values = [value_part]
            if ip_rule:
                extra_flags = [flag.lower() for flag in parts[3:]]
                if any(flag != "no-resolve" for flag in extra_flags):
                    raise UnsupportedConfigFormatError(f"Unsupported Clash IP rule option: {raw_rule}")
        else:
            raise UnsupportedConfigFormatError(f"Unsupported Clash rule type: {kind}")
        route_rules.append({"action": "route", "outbound": target, field: values})

    if direct_needed:
        outbounds.append({"type": "direct", "tag": direct_tag})
    if block_needed:
        outbounds.append({"type": "block", "tag": block_tag})

    outbounds = group_outbounds + outbounds
    config = {"log": {"disabled": False, "level": "warn"},
              "outbounds": outbounds,
              "route": {"final": selected}}
    if route_rules:
        config["route"]["rules"] = route_rules
    if endpoints:
        config["endpoints"] = endpoints
    return {"engine": "sing-box", "config": config}
