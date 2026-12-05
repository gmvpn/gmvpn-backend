import asyncio
import socks

from telethon import TelegramClient
from app.config import Settings


async def main():
    settings = Settings.from_env()

    proxy = (
        socks.SOCKS5,
        settings.telegram_proxy_host,
        settings.telegram_proxy_port,
        settings.telegram_proxy_rdns,
        settings.telegram_proxy_user,
        settings.telegram_proxy_pass,
    )

    client = TelegramClient(
        settings.telegram_session,
        settings.telegram_api_id,
        settings.telegram_api_hash,
        proxy=proxy,
        timeout=30,
        retry_delay=3,
    )

    try:
        await client.connect()

        if not await client.is_user_authorized():
            print("❌ Session is not authorized")
            return

        me = await client.get_me()

        print("✅ Telegram connection successful")
        print("User ID:", me.id)
        print("Username:", me.username)

    except Exception as exc:
        print("❌ Telegram connection failed:", repr(exc))

    finally:
        await client.disconnect()


if __name__ == "__main__":
    asyncio.run(main())