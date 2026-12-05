import base64
import json
from urllib.parse import quote, urlsplit, urlunsplit

from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.tl.types import (
    MessageEntityBold,
    MessageEntityPre,
    MessageEntityTextUrl,
)

from app.config import Settings
from app.db import Database
try:
    import socks
except Exception:
    socks = None

PUBLISHED_CONFIG_NAME = "@Gmconfig کانفیگ رایگان"
ABOUT_LINK = "https://t.me/Gmconfig/1343"
TUTORIAL_LINK = "https://t.me/Gmconfig/1348"


class TelegramPublisher:
    def __init__(
        self,
        settings: Settings,
        database: Database,
        internet_monitor,
    ):
        self.settings = settings
        self.database = database
        self.internet_monitor = internet_monitor
        self.max_message_chars = 3000

    def _client(self) -> TelegramClient:
        client_kwargs = dict(
            timeout=60,
            retry_delay=5,
        )

        if self.settings.telegram_proxy_host and self.settings.telegram_proxy_port:
            if socks is None:
                raise RuntimeError(
                    "PySocks is required. Install it with: pip install pysocks"
                )

            client_kwargs["proxy"] = (
                socks.SOCKS5,
                self.settings.telegram_proxy_host,
                self.settings.telegram_proxy_port,
                self.settings.telegram_proxy_rdns,
                self.settings.telegram_proxy_user,
                self.settings.telegram_proxy_pass,
            )

        session = (
            StringSession(self.settings.telegram_session_string)
            if self.settings.telegram_session_string
            else self.settings.telegram_session
        )
        return TelegramClient(
            session,
            self.settings.telegram_api_id,
            self.settings.telegram_api_hash,
            **client_kwargs,
        )
    
    @staticmethod
    def named_link(link: str) -> str:
        scheme, separator, body = link.partition("://")
        if not separator:
            return link

        if scheme.lower() == "vmess":
            encoded = body.split("#", 1)[0]
            padded = encoded + "=" * ((4 - len(encoded) % 4) % 4)
            config = json.loads(base64.urlsafe_b64decode(padded))
            config["ps"] = PUBLISHED_CONFIG_NAME
            payload = base64.urlsafe_b64encode(
                json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).decode("ascii").rstrip("=")
            return f"{scheme}://{payload}"

        parsed = urlsplit(link)
        return urlunsplit((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.query,
            quote(PUBLISHED_CONFIG_NAME, safe=""),
        ))

    @staticmethod
    def _format_post(entries) -> str:
        links = "\n".join(named_link for _, named_link in entries)

        return "\n".join((
            "✅ کانفیگ‌های سالم و تست‌شده",
            f"📦 تعداد: {len(entries)}",
            "━━━━━━━━━━━━━━━━━━",
            links,
            "━━━━━━━━━━━━━━━━━━",
            "📌 راهنمای GM CONFIG",
            "🔰 معرفی کانال",
            "📱 آموزش تست و اتصال",
            "━━━━━━━━━━━━━━━━━━",
            "🚀 GM CONFIG | Find. Test. Connect.",
            "📡 @Gmconfig",
        ))

    @classmethod
    def _format_post_entities(cls, entries):
        message = cls._format_post(entries)

        title = "✅ کانفیگ‌های سالم و تست‌شده"
        about_label = "🔰 معرفی کانال"
        tutorial_label = "📱 آموزش تست و اتصال"

        pre_start = (
            message.index(
                "\n",
                message.index("━━━━━━━━━━━━━━━━━━")
                + len("━━━━━━━━━━━━━━━━━━")
            ) + 1
        )

        pre_end = message.index("\n━━━━━━━━━━━━━━━━━━", pre_start)

        about_start = message.index(about_label)
        tutorial_start = message.index(tutorial_label)

        entities = [
            MessageEntityBold(
                offset=0,
                length=cls._telegram_text_length(title),
            ),  

            MessageEntityPre(
                offset=cls._telegram_text_length(message[:pre_start]),
                length=cls._telegram_text_length(
                    message[pre_start:pre_end]
                ),
                language="",
            ),

            MessageEntityTextUrl(
                offset=cls._telegram_text_length(message[:about_start]),
                length=cls._telegram_text_length(about_label),
                url=ABOUT_LINK,
            ),

            MessageEntityTextUrl(
                offset=cls._telegram_text_length(message[:tutorial_start]),
                length=cls._telegram_text_length(tutorial_label),
                url=TUTORIAL_LINK,
            ),
        ]

        return message, entities

    @staticmethod
    def _telegram_text_length(text: str) -> int:
        return len(text.encode("utf-16-le")) // 2

    def _format_chunks(self, links):
        chunks = []
        current = []
        for link in links:
            entry = (link, self.named_link(link))
            candidate = current + [entry]
            if current and self._telegram_text_length(self._format_post(candidate)) > self.max_message_chars:
                chunks.append(current)
                current = [entry]
            else:
                current = candidate
        if current:
            chunks.append(current)
        return chunks

    async def publish_batch(self, links):
        if not links:
            return 0

        client = self._client()
        await client.start()
        total_sent = 0
        try:
            for chunk in self._format_chunks(links):

                message, entities = self._format_post_entities(chunk)
                try:
                    await client.send_message(
                        self.settings.publish_channel,
                        message,
                        formatting_entities=entities,
                        parse_mode=None,
                    )
                except Exception as exc:
                    print(
                        f"⚠️ Publish failed; remaining chunks postponed: {exc}",
                        flush=True
                    )
                    break
                self.database.mark_configs_published([original for original, _ in chunk])
                total_sent += len(chunk)
                print(f"📣 published formatted post with {len(chunk)} configs")

            return total_sent
        finally:
            await client.disconnect()

    async def publish_pending(self, limit: int = 50):
        links = self.database.get_publish_candidates(limit=limit)
        if not links:
            return 0
        published = await self.publish_batch(links)
        return published
