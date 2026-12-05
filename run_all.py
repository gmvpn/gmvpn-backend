import argparse
import asyncio

from app.config import Settings
from app.db import Database
from app.github_scraper import GitHubCollector
from app.worker import Worker


async def run_all_once(test_only: bool = False):
    settings = Settings.from_env()
    db = Database(settings)
    worker = Worker(settings, db)
    github = GitHubCollector(settings, db)

    print("\n🚀 Starting pipeline")

    if not test_only:
        await worker.scraper.run_once()
        if settings.github_token:
            await asyncio.to_thread(github.run_once)
        else:
            print("ℹ️ GitHub search disabled; set GITHUB_TOKEN to enable it")

    tested, published = await worker.run_test_publish_batches(publish=not test_only)
    print(f"🧪 Tested configs: {tested}")
    if not test_only:
        print(f"📤 Published configs: {published}")

    print("✅ Pipeline finished")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the proxy pipeline once")
    parser.add_argument("--test-only", action="store_true", help="Only test configs already in the database")
    args = parser.parse_args()
    asyncio.run(run_all_once(test_only=args.test_only))
