import asyncio
import hashlib
import os

from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.network.connection.tcpfull import ConnectionTcpFull
from telethon.tl.types import MessageMediaDocument

try:
    import socks
except Exception:
    socks = None

from app.config import Settings
from app.config_links import canonical_protocol, extract_config_candidates
from app.db import Database


MAX_CONFIG_ATTACHMENT_BYTES = 2 * 1024 * 1024
CONFIG_ATTACHMENT_EXTENSIONS = {".txt", ".json", ".yaml", ".yml", ".conf", ".ini", ".wg", ".config"}


class TelegramScraper:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database
        self.txt_tmp_dir = "txt_tmp"
        os.makedirs(self.txt_tmp_dir, exist_ok=True)

    def _build_client(self) -> TelegramClient:
        client_kwargs = dict(
            connection=ConnectionTcpFull,
            timeout=60,
            retry_delay=5,
        )

        if self.settings.telegram_proxy_host and self.settings.telegram_proxy_port:
            if socks is None:
                raise RuntimeError("PySocks is required. Install it with: pip install pysocks")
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

    async def scrape_channel(self, client: TelegramClient, channel: str):
        last_id = self.database.load_channel_state(channel)
        max_recent = self.settings.max_recent_messages

        latest = await client.get_messages(channel, limit=1)
        latest_id = latest[0].id if latest else 0
        gap = latest_id - last_id

        if gap > max_recent:
            limit = max_recent
            min_id = max(latest_id - max_recent, last_id)
        else:
            limit = None
            min_id = last_id

        buffer = []
        max_id = last_id
        max_date = None
        processed = 0
        seen_hashes = set()

        async for msg in client.iter_messages(channel, min_id=min_id, limit=limit):
            processed += 1
            max_id = max(max_id, msg.id)
            if msg.date:
                max_date = msg.date

            text_chunks = []
            if msg.text:
                text_chunks.append(msg.text)

            if msg.media and isinstance(msg.media, MessageMediaDocument):
                document = msg.media.document
                filenames = [
                    getattr(attribute, "file_name", "")
                    for attribute in (getattr(document, "attributes", None) or [])
                ]
                extension = os.path.splitext(next((name for name in filenames if name), ""))[1].lower()
                mime_type = (getattr(document, "mime_type", "") or "").lower()
                is_config_document = (
                    mime_type.startswith("text/")
                    or mime_type in {"application/json", "application/yaml", "application/x-yaml"}
                    or extension in CONFIG_ATTACHMENT_EXTENSIONS
                )
                file_size = int(getattr(document, "size", 0) or 0)
                if is_config_document and 0 < file_size <= MAX_CONFIG_ATTACHMENT_BYTES:
                    safe_name = f"{channel}_{msg.id}{extension or '.txt'}"
                    path = await msg.download_media(file=os.path.join(self.txt_tmp_dir, safe_name))
                    if path and os.path.exists(path):
                        try:
                            if os.path.getsize(path) <= MAX_CONFIG_ATTACHMENT_BYTES:
                                with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                                    text_chunks.append(handle.read())
                        finally:
                            try:
                                os.remove(path)
                            except OSError:
                                pass

            for text in text_chunks:
                for link in extract_config_candidates(text):
                    if not link:
                        continue
                    protocol = canonical_protocol(link)
                    link_hash = hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()
                    if link_hash in seen_hashes:
                        continue
                    seen_hashes.add(link_hash)
                    buffer.append((link, link_hash, protocol, channel, msg.id, msg.date))

            if len(buffer) >= self.settings.batch_size:
                self.database.batch_insert_configs(buffer)
                buffer.clear()

            if processed % 50 == 0:
                await asyncio.sleep(0.3)

        if buffer:
            self.database.batch_insert_configs(buffer)

        self.database.save_channel_state(channel, max_id, max_date)
        print(f"✅ {channel} processed={processed}")
        return processed

    async def run_once(self):
        client = self._build_client()
        total_processed = 0
        try:
            await client.start()
            for channel in self.settings.channel_names:
                try:
                    total_processed += await self.scrape_channel(client, channel)
                except Exception as exc:
                    print(f"⚠️ {channel} error: {exc}")
        finally:
            await client.disconnect()
        return total_processed
