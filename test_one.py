import asyncio

from app.config import Settings
from app.db import Database
from app.tester import ConfigTester, DirectInternetMonitor
from app.publisher import TelegramPublisher


def main():
    # --------------------------------------------------
    # Initialization
    # --------------------------------------------------
    settings = Settings.from_env()
    database = Database(settings)

    internet_monitor = DirectInternetMonitor()
    tester = ConfigTester(database)
    publisher = TelegramPublisher(settings, database, internet_monitor)

    # --------------------------------------------------
    # Config link
    # --------------------------------------------------
    link = (
        "vless://7d1a74fd-8a38-4a29-863f-5da53a9e557e@api.ferrin.uk:443?encryption=none&security=tls&sni=7d1a74fd.ferrin.uk&fp=firefox&alpn=h2&insecure=0&allowInsecure=0&type=xhttp&path=%2Fes%2F%3F%40MARAMBASHI---MARAMBASHI---MARAMBASHI---MARAMBASHI%3Fed%3D2048&mode=stream-one&extra=%7B%22xmux%22%3A%2B%7B%22maxConnections%22%3A%2B3%2C%2B%22hMaxReusableSecs%22%3A%2B%221140-1260%22%7D%7D#%F0%9F%87%AA%F0%9F%87%B8%20Spain%2C%20Valencia%20%7C%20%5BBL%5D"
    )

    # --------------------------------------------------
    # Detect protocol and persist config exactly once
    # --------------------------------------------------
    protocol = link.split("://", 1)[0].lower()

    link_hash = database.insert_or_update_config(
        link=link,
        protocol=protocol,
        channel="test",
        message_id=0,
        message_date=None,
    )

    if not link_hash:
        raise RuntimeError(
            "insert_or_update_config returned an empty link_hash; "
            "cannot safely save the test result."
        )

    # --------------------------------------------------
    # Test config
    # --------------------------------------------------
    print("Starting config test...")
    print("Protocol:", protocol)

    result = tester.test_link(link)

    print("\nTest result:")
    print(result)

    # --------------------------------------------------
    # Save test result in PostgreSQL using the canonical hash
    # --------------------------------------------------
    database.mark_config_result(
        link_hash=link_hash,
        status=result["status"],
        latency_ms=result.get("latency_ms"),
        details=result.get("details", ""),
        probe_latency_ms=result.get("probe_latency_ms"),
        download_speed_kbps=result.get("download_speed_kbps"),
        test_duration_ms=result.get("test_duration_ms"),
    )

    print("\nDatabase updated.")

    # --------------------------------------------------
    # Publish only if test passed
    # --------------------------------------------------
    if result["status"] == "pass":
        print("\nConfig is healthy. Publishing...")

        published = asyncio.run(
            publisher.publish_batch([link])
        )

        print("Published:", published)
    else:
        print("\nConfig is not healthy. Nothing published.")


if __name__ == "__main__":
    main()
