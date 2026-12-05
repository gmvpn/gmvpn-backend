"""
Semantic deduplication for supported proxy configuration links.

This module is intentionally independent from tester.py and the database.
It computes a stable SHA-256 fingerprint from connection-relevant fields.

Public API:
    calculate_dedup_hash(link) -> str | None
    build_dedup_signature(link) -> dict | None

If parsing or validation is uncertain, these functions return None.
Callers should then fall back to the existing exact-link hash.
"""

import hashlib
import json

from app.config_parser import parse_config


# Keep this allowlist explicit. Hysteria2 is intentionally not included,
# even if config_parser.py still knows how to parse it.
SIGNATURE_FIELDS = {
    "vless": (
        "protocol", "uuid", "server", "port", "security",
        "pbk", "sid", "sni", "flow", "type", "host",
        "path", "serviceName", "alpn", "fp",
    ),
    "vmess": (
        "protocol", "uuid", "server", "port", "aid",
        "cipher", "network", "tls", "sni", "fp", "alpn",
        "host", "path", "headerType", "serviceName",
        "mode", "authority",
    ),
    "trojan": (
        "protocol", "password", "server", "port",
        "security", "sni", "fp", "alpn", "type",
        "host", "path", "serviceName", "mode",
        "authority", "flow",
    ),
    "ss": (
        "protocol", "server", "port", "method",
        "password", "plugin", "plugin_opts",
    ),
    "ssr": (
        "protocol", "server", "port", "password",
        "method", "protocol_param_type", "protocol_param",
        "obfs", "obfs_param",
    ),
}

# Minimum fields needed to identify a usable endpoint/credential set.
REQUIRED_FIELDS = {
    "vless": ("uuid", "server", "port"),
    "vmess": ("uuid", "server", "port"),
    "trojan": ("password", "server", "port"),
    "ss": ("server", "port", "method", "password"),
    "ssr": ("server", "port", "password", "method"),
}

SIGNATURE_VERSION = "goatvpn-dedup-v1"


def _is_missing(value):
    return value is None or value == ""


def _validate_identity(identity):
    if not isinstance(identity, dict):
        return False

    protocol = identity.get("protocol")
    if protocol not in SIGNATURE_FIELDS:
        return False

    # The parser must provide every field in its protocol schema.
    # Missing keys indicate a parser/schema mismatch; do not hash partially.
    fields = SIGNATURE_FIELDS[protocol]
    if any(field not in identity for field in fields):
        return False

    for field in REQUIRED_FIELDS[protocol]:
        if _is_missing(identity.get(field)):
            return False

    # Port must be a valid TCP/UDP port number.
    try:
        port = int(identity["port"])
    except (TypeError, ValueError):
        return False

    if not 1 <= port <= 65535:
        return False

    # Reject values that JSON cannot serialize deterministically.
    try:
        json.dumps(identity, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return False

    return True


def build_dedup_signature(link):
    """
    Return the canonical semantic signature dictionary, or None.

    Cosmetic information such as URL fragments/display names and query
    parameter ordering is excluded by the parser and by this field allowlist.
    """
    if not isinstance(link, str) or not link.strip():
        return None

    try:
        identity = parse_config(link.strip())
    except Exception:
        # Fail closed: malformed or unsupported links are not semantically hashed.
        return None

    if not _validate_identity(identity):
        return None

    protocol = identity["protocol"]
    signature = {
        field: identity[field]
        for field in SIGNATURE_FIELDS[protocol]
    }

    # Normalize the port to an integer so "443" and 443 are equivalent.
    signature["port"] = int(signature["port"])

    return {
        "version": SIGNATURE_VERSION,
        "protocol": protocol,
        "identity": signature,
    }


def calculate_dedup_hash(link):
    """
    Calculate a deterministic SHA-256 semantic hash, or return None.

    None means the caller must use exact-link deduplication only.
    """
    signature = build_dedup_signature(link)
    if signature is None:
        return None

    try:
        canonical_json = json.dumps(
            signature,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    except (TypeError, ValueError, UnicodeError):
        return None
