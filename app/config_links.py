import re


# HTTP(S) is deliberately limited to credential-bearing proxy URIs so ordinary
# web links in Telegram/GitHub posts are not ingested as proxy candidates.
CONFIG_REGEX = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|anytls|shadowtls|"
    r"hysteria|socks|socks4|socks5|ssh|naive|naive\+https|wg|wireguard|masque)"
    r"://[^\s]+|https?://[^\s:@]+:[^\s@]+@[^\s]+",
    re.IGNORECASE,
)
TRAILING_LINK_PUNCTUATION = ".,;:!?)]}>\"'`|،؛؟»）】"


def normalize_config_link(link: str) -> str:
    return link.strip().rstrip(TRAILING_LINK_PUNCTUATION)


def canonical_protocol(link: str) -> str:
    protocol = link.split("://", 1)[0].lower()
    return "hysteria2" if protocol == "hy2" else protocol
