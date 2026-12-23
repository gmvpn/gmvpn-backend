import os
from dataclasses import dataclass, field
from typing import List, Optional

from dotenv import load_dotenv

load_dotenv(override=True)

DEFAULT_CHANNELS = [
    "vpnplusee_free", "proxymtprotoir", "myseaproxy", "ProxyNP",
    "v2rayngvpn", "Vpn_Sky", "oneclickvpnkeys", "ettehad_vpn",
    "freakconfig", "arvand_soul", "proxydotnet", "nap_v2ray",
    "v2rayngseven",
]

DEFAULT_SUBSCRIPTION_URLS = [
    "https://raw.githubusercontent.com/alireza786786/V2RAY-BREACHING-THE-BARRIERS/refs/heads/main/sub/normal/0xRadikal-Free-v2ray-fast.txt",
    "https://raw.githubusercontent.com/Andrejewild/happ-v2rayng-configs/refs/heads/main/sub.txt",
    "https://raw.githubusercontent.com/cbusifabcap/daily_free_vpn/refs/heads/main/Z.txt",
    "https://raw.githubusercontent.com/Andrejewild/hiddify-singbox-configs-ru/refs/heads/main/sub.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/refs/heads/main/configtg.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/merged.txt",
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/raw",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/a11",
    "https://raw.githubusercontent.com/Alirewa/v2ray-configs/main/config.txt",
    "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/drmikecrypto/PulseConfigs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/main/configs/proxy_configs_tested.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_1.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_2.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_3.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_4.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_1.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_2.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_3.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_4.txt",
    "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt",
]


@dataclass
class Settings:
    telegram_api_id: int
    telegram_api_hash: str
    telegram_session: str
    telegram_session_string: str = ""
    telegram_proxy_host: str = "127.0.0.1"
    telegram_proxy_port: int = 10809
    telegram_proxy_user: Optional[str] = None
    telegram_proxy_pass: Optional[str] = None
    telegram_proxy_rdns: bool = True
    channel_names: List[str] = field(default_factory=list)
    publish_channel: str = ""
    sqlite_path: str = "data/backend.sqlite3"
    check_interval_seconds: int = 3600
    max_recent_messages: int = 300
    batch_size: int = 200
    max_fail_streak: int = 3
    publish_limit: int = 50
    github_token: str = ""
    github_search_interval_seconds: int = 3600
    github_search_target_configs: int = 500
    github_search_timeout_seconds: int = 300
    github_subscription_url: str = ""
    github_subscription_urls: List[str] = field(default_factory=list)
    github_subscription_interval_seconds: int = 3600
    idle_sleep_seconds: int = 30
    config_retest_interval_seconds: int = 3600
    test_workers: int = 1

    @classmethod
    def from_env(cls) -> "Settings":
        channels = [ch.strip() for ch in os.getenv("TG_CHANNELS", "").split(",") if ch.strip()]
        if not channels:
            channels = DEFAULT_CHANNELS
        subscription_urls = list(DEFAULT_SUBSCRIPTION_URLS)
        subscription_urls.extend(
            url.strip() for url in os.getenv("GITHUB_SUBSCRIPTION_URLS", "").split(",")
            if url.strip()
        )
        legacy_url = os.getenv("GITHUB_SUBSCRIPTION_URL", "").strip()
        if legacy_url:
            subscription_urls.append(legacy_url)
        subscription_urls = list(dict.fromkeys(subscription_urls))
        proxy_host = (os.getenv("TG_PROXY_HOST") or "").strip()
        proxy_port = (os.getenv("TG_PROXY_PORT") or "").strip()

        return cls(
            telegram_api_id=int(os.getenv("TG_API_ID", "0")),
            telegram_api_hash=os.getenv("TG_API_HASH", ""),
            telegram_session=os.getenv("TG_SESSION", "tg_proxy_scraper"),
            telegram_session_string=os.getenv("TG_SESSION_STRING", "").strip(),
            telegram_proxy_host=proxy_host or "127.0.0.1",
            telegram_proxy_port=int(proxy_port) if proxy_port.isdigit() else 0,
            telegram_proxy_user=os.getenv("TG_PROXY_USER") or None,
            telegram_proxy_pass=os.getenv("TG_PROXY_PASS") or None,
            telegram_proxy_rdns=os.getenv("TG_PROXY_RDNS", "true").lower() not in {"0", "false", "no"},
            channel_names=list(dict.fromkeys(channels)),
            publish_channel=os.getenv("PUBLISH_CHANNEL", ""),
            sqlite_path=os.getenv("SQLITE_PATH", "data/backend.sqlite3").strip(),
            check_interval_seconds=int(os.getenv("CHECK_INTERVAL_SECONDS", "3600")),
            max_recent_messages=int(os.getenv("MAX_RECENT_MESSAGES", "300")),
            batch_size=int(os.getenv("BATCH_SIZE", "200")),
            max_fail_streak=int(os.getenv("MAX_FAIL_STREAK", "3")),
            publish_limit=int(os.getenv("PUBLISH_LIMIT", "50")),
            github_token=os.getenv("GITHUB_TOKEN", "").strip(),
            github_search_interval_seconds=int(os.getenv("GITHUB_SEARCH_INTERVAL_SECONDS", "3600")),
            github_search_target_configs=max(1, int(os.getenv("GITHUB_SEARCH_TARGET_CONFIGS", "500"))),
            github_search_timeout_seconds=max(30, int(os.getenv("GITHUB_SEARCH_TIMEOUT_SECONDS", "300"))),
            github_subscription_url=os.getenv("GITHUB_SUBSCRIPTION_URL", "").strip(),
            github_subscription_urls=subscription_urls,
            github_subscription_interval_seconds=int(os.getenv("GITHUB_SUBSCRIPTION_INTERVAL_SECONDS", "3600")),
            idle_sleep_seconds=max(0, int(os.getenv("IDLE_SLEEP_SECONDS", "30"))),
            config_retest_interval_seconds=int(os.getenv("CONFIG_RETEST_INTERVAL_SECONDS", "3600")),
            test_workers=max(1, min(32, int(os.getenv("PROXY_TEST_WORKERS") or os.getenv("TEST_WORKERS", "1")))),
        )
