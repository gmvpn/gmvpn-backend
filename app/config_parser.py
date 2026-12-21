import base64
import binascii
import json
from urllib.parse import (
    parse_qs,
    unquote,
    urlsplit,
)


PROTOCOL_FIELDS = {
    "vless": [
        "protocol", "uuid", "server", "port", "security",
        "pbk", "sid", "spx", "sni", "flow", "type", "host",
        "path", "serviceName", "alpn", "fp", "headerType", "seed",
    ],
    "vmess": [
        "protocol", "uuid", "server", "port", "aid",
        "cipher", "network", "tls", "sni", "fp", "alpn",
        "host", "path", "headerType", "serviceName", "seed",
        "mode", "authority",
    ],
    "trojan": [
        "protocol", "password", "server", "port",
        "security", "sni", "fp", "alpn", "type",
        "host", "path", "serviceName", "mode",
        "authority", "flow",
    ],
    "ss": [
        "protocol", "server", "port", "method",
        "password", "plugin", "plugin_opts",
    ],
    "ssr": [
        "protocol", "server", "port", "password",
        "method", "protocol_param_type", "protocol_param",
        "obfs", "obfs_param",
    ],
    "hysteria2": [
        "protocol", "server", "port", "auth", "sni",
        "alpn", "fp", "pcs", "vcn", "insecure", "pinSHA256", "ech",
        "obfs", "obfs-password", "congestion", "up", "down",
    ],
}


def _decode_base64(value: str) -> str:
    """Strictly decode standard or URL-safe Base64 with optional padding."""
    normalized = value.strip()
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
        raise ValueError("Invalid Base64/UTF-8 data") from exc


def _first(query: dict, *names: str):
    """Return the first non-empty query parameter."""
    for name in names:
        values = query.get(name)
        if values:
            for value in values:
                if value != "":
                    return value
    return None


def _normalize_server(server):
    if server is None:
        return None

    server = unquote(str(server)).strip()

    if not server:
        return None

    # DNS names are case-insensitive.
    # IPv6 addresses are also safe to lowercase.
    return server.rstrip(".").lower()


def _normalize_port(port):
    if port is None or port == "":
        return None

    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid server port") from exc

    if not 1 <= port <= 65535:
        raise ValueError("Server port is out of range")

    return port


def _normalize_uuid(value):
    if value is None:
        return None
    return str(value).strip().lower()


def _normalize_alpn(value):
    if value is None or value == "":
        return None

    if isinstance(value, list):
        items = value
    else:
        items = str(value).split(",")

    # ALPN order is meaningful and must be preserved.
    return [item.strip() for item in items if item.strip()]


def _normalize_bool(value):
    if value is None:
        return None

    value = str(value).strip().lower()

    if value in {"1", "true", "yes"}:
        return True

    if value in {"0", "false", "no"}:
        return False

    raise ValueError("Invalid boolean value")


def _decode_ss_userinfo(userinfo):
    """
    Decode SIP002 userinfo.

    It may be:
        method:password
    or:
        BASE64(method:password)
    """
    userinfo = unquote(userinfo)

    if ":" not in userinfo:
        userinfo = _decode_base64(userinfo)

    if ":" not in userinfo:
        raise ValueError("Invalid Shadowsocks userinfo")

    method, password = userinfo.split(":", 1)

    if not method or not password:
        raise ValueError("Incomplete Shadowsocks credentials")

    return method, password


def _normalize_plugin_options(value):
    if not value:
        return None

    # Plugin options are semicolon-separated.
    # Sort options to make their order irrelevant.
    parts = [part.strip() for part in value.split(";") if part.strip()]
    return ";".join(sorted(parts))


def _decode_ssr_parameter(value):
    if not value:
        return None

    try:
        return _decode_base64(value)
    except ValueError:
        # Some SSR links contain plain-text parameters.
        return unquote(value)


def _parse_vmess(link):
    payload = link.split("://", 1)[1].split("#", 1)[0]
    data = json.loads(_decode_base64(payload))

    if not isinstance(data, dict):
        raise ValueError("Invalid VMess JSON payload")

    network = data.get("net") or "tcp"

    return {
        "protocol": "vmess",
        "uuid": _normalize_uuid(data.get("id")),
        "server": _normalize_server(data.get("add")),
        "port": _normalize_port(data.get("port")),
        "aid": data.get("aid") or 0,
        "cipher": data.get("scy") or "auto",
        "network": str(network).lower(),
        "tls": (data.get("tls") or "none").lower(),
        "sni": _normalize_server(data.get("sni")),
        "fp": data.get("fp"),
        "alpn": _normalize_alpn(data.get("alpn")),
        "host": data.get("host"),
        "path": data.get("path"),
        "headerType": data.get("headerType"),
        "serviceName": data.get("serviceName"),
        "mode": data.get("mode"),
        "authority": data.get("authority"),
        "seed": data.get("seed"),
    }


def _parse_ss(link):
    payload = link.split("://", 1)[1]

    # Legacy format:
    # ss://BASE64(method:password@server:port)
    if "@" not in payload:
        decoded = _decode_base64(payload.split("#", 1)[0])
        payload = decoded

    parsed = urlsplit("ss://" + payload)

    if not parsed.hostname or not parsed.port:
        raise ValueError("Invalid Shadowsocks server address")

    method, password = _decode_ss_userinfo(parsed.netloc.rsplit("@", 1)[0])

    query = parse_qs(parsed.query, keep_blank_values=True)
    plugin = _first(query, "plugin")

    plugin_opts = None
    if plugin:
        if ";" in plugin:
            plugin, plugin_options = plugin.split(";", 1)
            plugin_opts = _normalize_plugin_options(plugin_options)

    return {
        "protocol": "ss",
        "server": _normalize_server(parsed.hostname),
        "port": _normalize_port(parsed.port),
        "method": method.lower(),
        "password": password,
        "plugin": plugin.lower() if plugin else None,
        "plugin_opts": plugin_opts,
    }


def _parse_ssr(link):
    payload = link.split("://", 1)[1]
    decoded = _decode_base64(payload.split("#", 1)[0])

    main_part, separator, query_part = decoded.partition("/?")

    parts = main_part.split(":", 5)

    if len(parts) != 6:
        raise ValueError("Invalid SSR payload")

    server, port, protocol_type, method, obfs, encoded_password = parts

    password = _decode_base64(encoded_password)

    query = parse_qs(query_part, keep_blank_values=True) if separator else {}

    return {
        "protocol": "ssr",
        "server": _normalize_server(server),
        "port": _normalize_port(port),
        "password": password,
        "method": method.lower(),
        "protocol_param_type": protocol_type.lower(),
        "protocol_param": _decode_ssr_parameter(
            _first(query, "protoparam")
        ),
        "obfs": obfs.lower(),
        "obfs_param": _decode_ssr_parameter(
            _first(query, "obfsparam")
        ),
    }


def _parse_standard_link(link, protocol):
    parsed = urlsplit(link)
    query = parse_qs(parsed.query, keep_blank_values=True)

    server = _normalize_server(parsed.hostname)
    port = _normalize_port(parsed.port)

    if not server or port is None:
        raise ValueError("Missing server or port")

    if protocol == "vless":
        return {
            "protocol": "vless",
            "uuid": _normalize_uuid(parsed.username),
            "server": server,
            "port": port,
            "security": _first(query, "security") or "none",
            "pbk": _first(query, "pbk", "publicKey"),
            "sid": _first(query, "sid", "shortId"),
            "spx": _first(query, "spx", "spiderX"),
            "sni": _normalize_server(_first(query, "sni", "serverName")),
            "flow": _first(query, "flow"),
            "type": (_first(query, "type", "network") or "tcp").lower(),
            "host": _first(query, "host"),
            "path": _first(query, "path"),
            "serviceName": _first(query, "serviceName", "service_name"),
            "alpn": _normalize_alpn(_first(query, "alpn")),
            "fp": _first(query, "fp"),
            "headerType": _first(query, "headerType", "header_type"),
            "seed": _first(query, "seed"),
        }

    if protocol == "trojan":
        return {
            "protocol": "trojan",
            "password": unquote(parsed.username or ""),
            "server": server,
            "port": port,
            "security": _first(query, "security") or "tls",
            "sni": _normalize_server(
                _first(query, "sni", "peer", "serverName")
            ),
            "fp": _first(query, "fp"),
            "alpn": _normalize_alpn(_first(query, "alpn")),
            "type": (_first(query, "type", "network") or "tcp").lower(),
            "host": _first(query, "host"),
            "path": _first(query, "path"),
            "serviceName": _first(query, "serviceName", "service_name"),
            "mode": _first(query, "mode"),
            "authority": _first(query, "authority"),
            "flow": _first(query, "flow"),
        }

    if protocol == "hysteria2":
        auth = parsed.username or parsed.password

        return {
            "protocol": "hysteria2",
            "server": server,
            "port": port,
            "auth": unquote(auth or ""),
            "sni": _normalize_server(_first(query, "sni")),
            "alpn": _normalize_alpn(_first(query, "alpn")),
            "fp": _first(query, "fp"),
            "pcs": _first(query, "pcs", "pinnedPeerCertSha256"),
            "vcn": _first(query, "vcn", "verifyPeerCertByName"),
            "insecure": _normalize_bool(_first(query, "insecure")),
            "pinSHA256": _first(query, "pinSHA256"),
            "ech": _first(query, "ech"),
            "obfs": _first(query, "obfs"),
            "obfs-password": _first(query, "obfs-password", "obfsPassword"),
            "congestion": _first(query, "congestion"),
            "up": _first(query, "up"),
            "down": _first(query, "down"),
        }

    raise ValueError(f"Unsupported protocol: {protocol}")


def parse_config(link: str) -> dict:
    """
    Parse a supported proxy link and return its normalized identity.

    Raises ValueError when the link cannot be parsed safely.
    """
    if not isinstance(link, str):
        raise ValueError("Config link must be a string")

    link = link.strip()

    if "://" not in link:
        raise ValueError("Invalid config link")

    protocol = link.split("://", 1)[0].lower()

    if protocol == "hy2":
        protocol = "hysteria2"

    if protocol not in PROTOCOL_FIELDS:
        raise ValueError(f"Unsupported protocol: {protocol}")

    if protocol == "vmess":
        identity = _parse_vmess(link)
    elif protocol == "ss":
        identity = _parse_ss(link)
    elif protocol == "ssr":
        identity = _parse_ssr(link)
    else:
        identity = _parse_standard_link(link, protocol)

    required_fields = {
        "vless": ["uuid", "server", "port"],
        "vmess": ["uuid", "server", "port"],
        "trojan": ["password", "server", "port"],
        "ss": ["server", "port", "method", "password"],
        "ssr": ["server", "port", "password", "method"],
        "hysteria2": ["server", "port"],
    }
    missing = [
        field for field in required_fields[protocol]
        if identity.get(field) in (None, "")
    ]
    if missing:
        raise ValueError(
            f"Incomplete {protocol} config. Missing: {', '.join(missing)}"
        )
    # Ensure the parser returns exactly the approved fields.
    fields = PROTOCOL_FIELDS[protocol]

    return {
        field: identity.get(field)
        for field in fields
    }