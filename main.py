import argparse
import asyncio
import logging
import os
import time

from app.config import Settings
from app.config_cli import format_config_stats
from app.db import Database
from app.publisher import TelegramPublisher
from app.scraper import TelegramScraper
from app.tester import ConfigTester
from app.worker import Worker
from app.github_subscription import GitHubSubscriptionCollector


def main():
    parser = argparse.ArgumentParser(description="GMVPN config collector and tester")
    parser.add_argument("--init-db", action="store_true", help="Initialize SQLite database schema")
    parser.add_argument("--stats", action="store_true", help="Show stored config counts by status")
    parser.add_argument("--scrape-only", action="store_true", help="Scrape Telegram channels once")
    parser.add_argument("--test-only", action="store_true", help="Test configs already stored in the database")
    parser.add_argument("--publish-only", action="store_true", help="Publish stored healthy configs")
    parser.add_argument("--run-once", action="store_true", help="Scrape, test, and publish once")
    args = parser.parse_args()

    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    settings = Settings.from_env()
    database = Database(settings)

    if args.init_db:
        database.init_schema()
        print("Database schema initialized")
        return

    if args.stats:
        print(format_config_stats(database.get_config_stats()))
        return

    if args.test_only:
        worker = Worker(settings, database)
        tested, _ = asyncio.run(worker.run_test_publish_batches(publish=False))
        print(f"Tested {tested} stored configs")
        return

    if args.publish_only:
        if not settings.telegram_api_id or not settings.telegram_api_hash:
            raise RuntimeError("Set TG_API_ID and TG_API_HASH in the environment or .env file")
        if not settings.publish_channel:
            raise RuntimeError("Set PUBLISH_CHANNEL in the environment or .env file")
        tester = ConfigTester(database)
        publisher = TelegramPublisher(settings, database, tester.internet_monitor)
        async def _run_publish():
            return await publisher.publish_pending(limit=settings.publish_limit)
        published = asyncio.run(_run_publish())
        print(f"Published {published} configs")
        return

    if args.scrape_only:
        cycle_started_at = database.get_config_refresh_cycle_started_at()
        if cycle_started_at is not None and database.has_configs_pending_since(cycle_started_at):
            print("Scraping paused: previous refresh cycle still has configs awaiting a test")
            return
        if not settings.telegram_api_id or not settings.telegram_api_hash:
            raise RuntimeError("Set TG_API_ID and TG_API_HASH in the environment or .env file")
        database.start_config_refresh_cycle()
        scraper = TelegramScraper(settings, database)
        asyncio.run(scraper.run_once())
        return

    if args.run_once:
        if not settings.telegram_api_id or not settings.telegram_api_hash:
            raise RuntimeError("Set TG_API_ID and TG_API_HASH in the environment or .env file")
        if not settings.publish_channel:
            raise RuntimeError("Set PUBLISH_CHANNEL in the environment or .env file")
        scraper = TelegramScraper(settings, database)
        subscription = GitHubSubscriptionCollector(settings, database)
        tester = ConfigTester(database)
        publisher = TelegramPublisher(settings, database, tester.internet_monitor)
        async def _run_cycle():
            # Start a new cycle only after every active config from the previous
            # cycle has a persisted test result.
            cycle_started_at = database.get_config_refresh_cycle_started_at()
            if cycle_started_at is not None and database.has_configs_pending_since(cycle_started_at):
                print("Scrapers paused: previous refresh cycle is incomplete")
            else:
                cycle_started_at = database.start_config_refresh_cycle()
                await scraper.run_once()
                subscription.run_once()
            tested = 0
            batch_number = 0
            # Keep a 30-minute margin before GitHub Actions' six-hour hard timeout.
            try:
                configured_budget = int(os.getenv("BACKEND_RUN_BUDGET_SECONDS", "19800"))
            except (TypeError, ValueError):
                configured_budget = 19800
            run_budget_seconds = max(300, min(configured_budget, 19800))
            run_deadline = time.monotonic() + run_budget_seconds
            print(f"Backend run budget: {run_budget_seconds}s (max 5h30m)", flush=True)

            # Drain the eligible queue in 100-config batches. Stop promptly
            # if direct internet becomes unavailable; CANCEL results are not
            # counted as completed tests by ConfigTester.
            if tester.internet_monitor.confirm_online():
                while True:
                    if not tester.internet_monitor.confirm_online():
                        print("Direct internet unavailable; stopping one-shot testing")
                        break

                    if time.monotonic() >= run_deadline:
                        print("Backend run budget exhausted; stopping cleanly before GitHub hard timeout", flush=True)
                        break
                    batch_tested = tester.run_pending_tests(
                        limit=100, cycle_started_at=cycle_started_at,
                        deadline_monotonic=run_deadline,
                    )
                    batch_number += 1
                    tested += batch_tested
                    print(
                        f"Tested batch {batch_number}: {batch_tested} "
                        f"(total={tested})"
                    )

                    if batch_tested < 100:
                        break
            else:
                print("Direct internet unavailable; testing skipped")

            published = await publisher.publish_pending(limit=settings.publish_limit)
            print(f"One cycle finished: tested={tested}, published={published}")
        asyncio.run(_run_cycle())
        return

    if not settings.telegram_api_id or not settings.telegram_api_hash:
        raise RuntimeError("Set TG_API_ID and TG_API_HASH in the environment or .env file")
    if not settings.publish_channel:
        raise RuntimeError("Set PUBLISH_CHANNEL in the environment or .env file")
    worker = Worker(settings, database)
    worker.run_blocking()


if __name__ == "__main__":
    main()
