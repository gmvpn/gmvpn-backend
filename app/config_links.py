import base64
import json
import re


# HTTP(S) is deliberately limited to credential-bearing proxy URIs so ordinary
# web links in Telegram/GitHub posts are not ingested as proxy candidates.
CONFIG_REGEX = re.compile(
    r"(?:vless|vmess|trojan|ss|shadowsocks|hysteria2|hy2|tuic|anytls|shadowtls|"
    r"hysteria|socks|socks4|socks5|ssh|naive|naive\+https|wg|wireguard|masque)"
    r"://[^\s]+|https?://[^\s:@]+:[^\s@]+@[^\s]+",
    re.IGNORECASE,
)
TRAILING_LINK_PUNCTUATION = ".,;:!?)]}>\"'`|،؛؟»）】"


def normalize_config_link(link: str) -> str:
    normalized = link.strip()
    # Native JSON/YAML and WireGuard documents are complete payloads, not
    # prose-embedded URLs. Never strip closing braces/brackets from them.
    native_document = (
        normalized.startswith("{") or normalized.startswith("[") or
        re.match(r"(?is)^(?:proxies|outbounds|endpoints)\\s*:", normalized) is not None or
        re.match(r"(?is)^-\\s*(?:type|protocol)\\s*:", normalized) is not None
    )
    if not native_document:
        normalized = normalized.rstrip(TRAILING_LINK_PUNCTUATION)
    # "shadowsocks://" is a common non-canonical alias for the standard
    # "ss://" share-link format. Normalize only the scheme; preserve payload.
    if normalized.lower().startswith("shadowsocks://"):
        normalized = "ss://" + normalized[len("shadowsocks://"):]
    return normalized


def canonical_protocol(link: str) -> str:
    value = (link or "").strip()
    lower = value.lower()
    if lower.startswith("[interface]"):
        return "wireguard"
    if re.match(r"(?is)^-\s*type\s*:", value):
        return "sing-box"
    if re.match(r"(?is)^-\s*protocol\s*:", value):
        return "xray"
    if lower.startswith("{") or lower.startswith("["):
        try:
            parsed = json.loads(value)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            if parsed.get("proxies") is not None:
                return "clash"
            if parsed.get("outbounds") is not None or parsed.get("endpoints") is not None:
                outbounds = parsed.get("outbounds") or []
                first = next((x for x in outbounds if isinstance(x, dict)), {})
                return "xray" if first.get("protocol") else "sing-box"
            if parsed.get("protocol"):
                return "xray"
            if parsed.get("type"):
                return "sing-box"
        elif isinstance(parsed, list) and parsed:
            first = next((x for x in parsed if isinstance(x, dict)), {})
            if first.get("protocol"):
                return "xray"
            if first.get("type"):
                return "sing-box"
    if re.search(r"(?im)^\s*proxies\s*:", value):
        return "clash"
    if re.search(r"(?im)^\s*(?:outbounds|endpoints)\s*:", value):
        return "sing-box"
    protocol = value.split("://", 1)[0].lower()
    if protocol == "hy2":
        return "hysteria2"
    if protocol == "shadowsocks":
        return "ss"
    return protocol



def extract_config_candidates(text: str):
    """Extract share URIs or retain a complete native JSON/YAML/WireGuard config."""
    if not isinstance(text, str):
        return []
    source = text.replace("\x00", "").strip()
    if not source:
        return []

    # Native documents are normalized to one compact JSON line before
    # storage/publication. This keeps multi-line YAML/JSON from being split
    # into unrelated entries in the shared subscription feed.
    def native_candidate(value):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            from app.extended_protocols import parse_extended_config
            parsed = parse_extended_config(stripped)
            if parsed is None:
                return None
            return json.dumps(parsed["config"], ensure_ascii=False, separators=(",", ":"))
        except Exception:
            return None

    native_hint = (
        source.startswith("{") or source.startswith("[") or
        re.search(r"(?im)^\s*(?:proxies|outbounds|endpoints)\s*:", source) is not None or
        re.search(r"(?im)^\s*-\s*(?:type|protocol)\s*:", source) is not None or
        re.search(r"(?im)^\s*\[Interface\]\s*$", source) is not None
    )
    candidates = []
    if native_hint:
        normalized = native_candidate(source)
        if normalized:
            return [normalized]

    # Posts and README files often wrap native JSON/YAML/WireGuard documents
    # in prose or fenced code blocks. Parse each block independently.
    for block in re.findall(r"```[^\r\n]*\r?\n(.*?)```", source, re.DOTALL):
        normalized = native_candidate(block)
        if normalized:
            candidates.append(normalized)

    matches = [normalize_config_link(m.group()) for m in CONFIG_REGEX.finditer(source)]
    matches = [item for item in matches if item]
    candidates.extend(matches)
    if candidates:
        return list(dict.fromkeys(candidates))

    # Subscription providers commonly publish base64 bodies with whitespace
    # and optional padding. Decode only when the result is a recognized config.
    compact = "".join(source.split())
    if compact and len(compact) >= 16:
        try:
            padded = compact + "=" * (-len(compact) % 4)
            decoded = base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            decoded = ""
        if decoded and decoded.strip() != source:
            normalized = native_candidate(decoded)
            if normalized:
                return [normalized]
        if decoded:
            decoded_matches = [normalize_config_link(m.group()) for m in CONFIG_REGEX.finditer(decoded)]
            decoded_matches = [item for item in decoded_matches if item]
            if decoded_matches:
                return list(dict.fromkeys(decoded_matches))
    return []
