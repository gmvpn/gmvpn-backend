import asyncio
import time

from app.github_subscription import GitHubSubscriptionCollector
from app.config import Settings
from app.db import Database
from app.github_scraper import GitHubCollector
from app.publisher import TelegramPublisher
from app.scraper import TelegramScraper
from app.tester import ConfigTester

TEST_BATCH_SIZE = 100


class Worker:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database
        self.scraper = TelegramScraper(settings, database)
        self.tester = ConfigTester(database)
        self.publisher = TelegramPublisher(
            settings,
            database,
            self.tester.internet_monitor,
        )
        self.github_collector = GitHubCollector(settings, database)
        self.github_subscription = GitHubSubscriptionCollector(
            settings, database
        )

    async def run_test_publish_batches(self, publish: bool = True):
        total_tested = 0
        total_published = 0

        deleted = self.database.delete_expired_configs(
            max_age_hours=24
        )

        if deleted:
            print(f"🧹 deleted {deleted} configs older than 24 hours")

        # Testing depends on direct internet.
        if self.tester.internet_monitor.confirm_online():

            while True:
                if not self.tester.internet_monitor.confirm_online():
                    print(
                        "⏸️ Internet lost; stopping current test batches",
                        flush=True
                    )
                    break

                tested = await asyncio.to_thread(
                    self.tester.run_pending_tests,
                    limit=TEST_BATCH_SIZE,
                    cycle_started_at=await asyncio.to_thread(self.database.get_config_refresh_cycle_started_at),
                )

                total_tested += tested

                print(
                    f"🧪 tested batch: {tested} (total={total_tested})",
                    flush=True
                )

                if tested < TEST_BATCH_SIZE:
                    break

        else:
            print(
                "⏸️ Direct internet unavailable; testing paused",
                flush=True
            )

        # Publishing depends on the Telegram SOCKS5 connection,
        # not on direct internet availability.
        if publish:
            while True:
                published = await self.publisher.publish_pending(
                    limit=TEST_BATCH_SIZE
                )

                total_published += published

                if published < TEST_BATCH_SIZE:
                    break

            if total_published:
                print(
                    f"📤 published: {total_published} configs",
                    flush=True
                )

        return total_tested, total_published

    async def _wait_for_direct_internet(self):
        monitor = self.tester.internet_monitor
        while not monitor.confirm_online():
            print(
                "⏸️ Direct internet unavailable; waiting for reconnection",
                flush=True,
            )
            await asyncio.sleep(5)
        print("🌐 Direct internet restored; resuming pending tests", flush=True)

    async def run_forever(self):
        last_github_subscription = float("-inf")
        last_github_search = float("-inf")
        subscription_interval = max(self.settings.github_subscription_interval_seconds, 60)
        github_interval = max(self.settings.github_search_interval_seconds, 60)
        if not self.settings.github_token:
            print("ℹ️ GitHub search disabled; set GITHUB_TOKEN to enable it")
        while True:
            try:
                print("\\n⏰ worker cycle started")
                cycle_started_at = await asyncio.to_thread(self.database.get_config_refresh_cycle_started_at)
                cycle_pending = (cycle_started_at is not None and await asyncio.to_thread(self.database.has_configs_pending_since, cycle_started_at))
                scraped_messages = 0
                if cycle_pending:
                    print("⏸️ All scrapers paused: waiting for every active config to be tested in the current refresh cycle", flush=True)
                else:
                    # Persist the marker before ingestion. All active configs, old and new,
                    # must have a stored test result after this point before scraping resumes.
                    cycle_started_at = await asyncio.to_thread(self.database.start_config_refresh_cycle)
                    scraped_messages = await self.scraper.run_once()
                    now = time.monotonic()
                    if self.settings.github_token and now - last_github_search >= github_interval:
                        await asyncio.to_thread(self.github_collector.run_once)
                        last_github_search = time.monotonic()
                    if self.settings.github_subscription_urls and time.monotonic() - last_github_subscription >= subscription_interval:
                        await asyncio.to_thread(self.github_subscription.run_once)
                        last_github_subscription = time.monotonic()
                tested, published = await self.run_test_publish_batches()
                has_work = scraped_messages > 0 or tested > 0 or published > 0
                cycle_pending = await asyncio.to_thread(self.database.has_configs_pending_since, cycle_started_at)
                online = self.tester.internet_monitor.confirm_online()
                if not online:
                    await self._wait_for_direct_internet()
                    # Re-enter the cycle immediately after connectivity returns.
                    continue
                if cycle_pending:
                    delay = 300
                    print("💤 refresh cycle incomplete; retrying in 300s", flush=True)
                elif self.settings.check_interval_seconds > 0:
                    delay = self.settings.check_interval_seconds
                elif has_work:
                    delay = 0
                else:
                    delay = max(self.settings.idle_sleep_seconds, 15)
                    print(f"💤 no new work; polling again in {delay}s")
                await asyncio.sleep(delay)
            except Exception as exc:
                delay = max(self.settings.idle_sleep_seconds, 15)
                print(f"⚠️ worker cycle error: {exc}; retrying in {delay}s")
                await asyncio.sleep(delay)
    def run_blocking(self):
        asyncio.run(self.run_forever())
