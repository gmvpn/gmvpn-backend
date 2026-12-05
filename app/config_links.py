import re


CONFIG_REGEX = re.compile(
    r"(vmess|vless|trojan|ss|ssr|hysteria2|hy2)://[^\s]+",
    re.IGNORECASE,
)
TRAILING_LINK_PUNCTUATION = ".,;:!?)]}>\"'`|،؛؟»）】"


def normalize_config_link(link: str) -> str:
    return link.strip().rstrip(TRAILING_LINK_PUNCTUATION)


def canonical_protocol(link: str) -> str:
    protocol = link.split("://", 1)[0].lower()
    return "hysteria2" if protocol == "hy2" else protocol