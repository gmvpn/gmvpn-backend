import argparse
import asyncio
import os
import subprocess
from pathlib import Path

from app.config import Settings
from app.db import Database
from app.github_scraper import GitHubCollector
from app.github_subscription import GitHubSubscriptionCollector
from app.scraper import TelegramScraper
from app.subscription_publisher import GitHubSubscriptionPublisher
from app.probe_queue import ProbeGitHubQueue
from app.deduplicator import calculate_dedup_hash
from app.tester import ConfigTester
from publish_scheduler_status import publish_scheduler_status


BATCH_SIZE = 100


def checkpoint_database(database: Database):
    """Checkpoint SQLite WAL and persist the snapshot on the data-only branch."""
    database.checkpoint()
    state_dir = Path(os.getenv("BACKEND_DATA_DIR", "../state")).resolve()
    db_path = Path(database.db_path).resolve()
    if not (state_dir / ".git").exists():
        print("ℹ️ Data branch checkout not found; SQLite checkpoint kept on local disk")
        return
    try:
        relative = db_path.relative_to(state_dir)
    except ValueError as exc:
        raise RuntimeError("SQLITE_PATH must point inside BACKEND_DATA_DIR on scheduled runs") from exc

    def git(*args, check=True):
        return subprocess.run(
            ["git", "-C", str(state_dir), *args],
            check=check,
            text=True,
            capture_output=True,
        )

    git("add", str(relative))
    staged = git("diff", "--cached", "--quiet", check=False)
    if staged.returncode == 0:
        return
    git("config", "user.name", "github-actions[bot]")
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("commit", "-m", "Checkpoint backend SQLite state")
    git("push", "origin", "HEAD:main")


def enqueue_probe_jobs_until_empty(probe_queue, limit):
    """Queue all currently eligible Probe candidates without waiting for results.

    enqueue() returns the number of GitHub Issue batches created, not the
    number of configs. Keep requesting bounded candidate chunks until it
    returns zero; a positive result is not a reason to wait for Probe.
    """
    total_issue_batches = 0
    while True:
        created = probe_queue.enqueue(limit=limit)
        if created <= 0:
            return total_issue_batches
        total_issue_batches += created


def refill_subscription_pool(database, settings, target=None):
    """Fetch fresh upstream subscription entries whenever the backend pool has vacancies."""
    target = target if target is not None else max(
        1, min(int(os.getenv("MIN_BACKEND_CONFIG_POOL", "50")), 500)
    )
    active = int(database.get_config_stats().get("active", 0))
    needed = max(0, target - active)
    if needed <= 0:
        return 0

    print(
        f"📥 Backend config pool below target: active={active}, "
        f"target={target}, vacancies={needed}; requesting subscriptions",
        flush=True,
    )
    collector = GitHubSubscriptionCollector(settings, database)
    try:
        rows = collector.collect_rows()
    except Exception as exc:
        print(
            f"⚠️ Subscription pool refill failed: {type(exc).__name__}: {exc}",
            flush=True,
        )
        return 0
    if not rows:
        print("⚠️ Subscription pool refill returned no configs", flush=True)
        return 0

    hashes = [database.hash_link(row[0]) for row in rows]
    dedup_hashes = [
        value for value in (calculate_dedup_hash(row[0]) for row in rows) if value
    ]
    existing_exact, existing_semantic = database.get_existing_config_identities(
        hashes, dedup_hashes
    )
    selected = []
    for row in rows:
        link = row[0]
        link_hash = database.hash_link(link)
        dedup_hash = calculate_dedup_hash(link)
        if link_hash in existing_exact or (
            dedup_hash is not None and dedup_hash in existing_semantic
        ):
            continue
        selected.append(row)
        existing_exact.add(link_hash)
        if dedup_hash:
            existing_semantic.add(dedup_hash)
        if len(selected) >= needed:
            break

    if selected:
        database.batch_insert_configs(selected)
    print(
        f"📥 Subscription pool refill inserted={len(selected)} "
        f"active_before={active} target={target}",
        flush=True,
    )
    return len(selected)


def replace_failed_configs(database, settings, tester, attempted_old_hashes=None):
    """Fetch the source subscriptions and replace only after a new Xray Health PASS."""
    attempted_old_hashes = attempted_old_hashes if attempted_old_hashes is not None else set()
    due = [
        item for item in database.get_replacement_candidates(limit=50)
        if item["link_hash"] not in attempted_old_hashes
    ]
    if not due:
        return 0
    if not tester.internet_monitor.confirm_online():
        print("⏸️ Subscription replacement paused; direct internet is unavailable", flush=True)
        return 0

    # This is deliberately a fresh source fetch, not the public output feed.
    # No failed row is deleted unless one of these fetched entries passes Xray Health.
    collector = GitHubSubscriptionCollector(settings, database)
    try:
        feed_rows = collector.collect_rows()
    except Exception as exc:
        print(
            f"⚠️ Subscription replacement fetch failed; failed configs retained: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )
        return 0

    if not feed_rows:
        print(
            f"⚠️ Subscription replacement returned no candidates; "
            f"retaining {len(due)} failed configs",
            flush=True,
        )
        attempted_old_hashes.update(item["link_hash"] for item in due)
        return 0

    max_candidates = max(
        1, min(int(os.getenv("REPLACEMENT_MAX_CANDIDATES_PER_FAILED_CONFIG", "5")), 20)
    )
    attempted_feed_hashes = set()
    replaced_count = 0

    for old in due:
        old_hash = old["link_hash"]
        attempted_old_hashes.add(old_hash)
        attempts = 0
        replacement_found = False

        for link, _source_hash, protocol, source, message_id, message_date in feed_rows:
            candidate_hash = database.hash_link(link)
            if candidate_hash in attempted_feed_hashes:
                continue
            if not database.is_subscription_replacement_candidate(link, old_hash):
                continue

            attempted_feed_hashes.add(candidate_hash)
            attempts += 1
            if not tester.internet_monitor.confirm_online():
                print("⏸️ Subscription replacement stopped; direct internet was lost", flush=True)
                return replaced_count

            print(
                f"🔁 Replacement candidate test: old={old_hash[:12]} "
                f"protocol={protocol} source={source}",
                flush=True,
            )
            try:
                result = tester.test_link(link, stage="health")
            except Exception as exc:
                result = {
                    "status": "inconclusive",
                    "details": f"Replacement health test error: {type(exc).__name__}: {exc}",
                }

            status = str(result.get("status", "inconclusive")).lower()
            print(
                f"🔎 Replacement candidate result: old={old_hash[:12]} "
                f"candidate={candidate_hash[:12]} status={status}",
                flush=True,
            )
            if status != "pass":
                if attempts >= max_candidates:
                    break
                continue

            committed = database.replace_failed_config(
                old_link_hash=old_hash,
                new_link=link,
                protocol=protocol,
                channel=source,
                message_id=message_id,
                message_date=message_date,
                result=result,
                test_core=tester.test_core,
            )
            if committed:
                replaced_count += 1
                replacement_found = True
                print(
                    f"✅ Replacement committed: old={old_hash[:12]} "
                    f"new={candidate_hash[:12]}; old config deleted after new PASS",
                    flush=True,
                )
                break

            print(
                f"⚠️ Replacement candidate could not be committed; "
                f"old={old_hash[:12]} remains in database",
                flush=True,
            )
            if attempts >= max_candidates:
                break

        if not replacement_found:
            print(
                f"⏳ No verified replacement found for {old_hash[:12]} "
                f"after {attempts} candidates; old config retained for next cycle",
                flush=True,
            )

    return replaced_count


def publish_after_probe_sync(probe_queue, publisher, limit):
    """Import the latest mobile results immediately before reading publish candidates."""
    if probe_queue.enabled:
        try:
            synced = probe_queue.sync_claims_and_results()
            print(f"📱 Probe results synchronized immediately before publish: {synced}", flush=True)
        except Exception as exc:
            # A transient GitHub/API failure must never be interpreted as an
            # empty Probe result set: leave the currently published feed intact.
            print(
                f"⚠️ Probe result sync failed; subscription publication skipped: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
            return False, None

    commit_sha = publisher.publish(limit=limit)
    return True, commit_sha


def run_telegram_discovery(database: Database, since: str):
    """Run the bounded new-only MTProto discovery worker before backend testing."""
    required = (
        os.getenv("TG_API_ID", "").strip(),
        os.getenv("TG_API_HASH", "").strip(),
        os.getenv("TG_SESSION_STRING", "").strip(),
    )
    if not all(required):
        print("ℹ️ Telegram Discovery skipped; existing TG_API_ID, TG_API_HASH and TG_SESSION_STRING are not configured", flush=True)
        return 0

    script = (Path.cwd() / "../telegram-discovery/run_scraper.py").resolve()
    if not script.is_file():
        print(f"⚠️ Telegram Discovery script missing: {script}; continuing existing ingestion", flush=True)
        return 0

    env = os.environ.copy()
    backend_root = str(Path.cwd().resolve())
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = backend_root + (os.pathsep + existing_pythonpath if existing_pythonpath else "")
    env["SQLITE_PATH"] = database.db_path
    command = [
        os.getenv("PYTHON", "python"),
        str(script),
        "--mode", "automatic",
        "--since", since,
        "--lookback-minutes", "60",
        "--max-messages", os.getenv("TG_DISCOVERY_MAX_MESSAGES", "700"),
        "--per-query-limit", os.getenv("TG_DISCOVERY_PER_QUERY_LIMIT", "100"),
        "--max-configs", os.getenv("TG_DISCOVERY_MAX_CONFIGS", "1000"),
        "--timeout-seconds", os.getenv("TG_DISCOVERY_TIMEOUT_SECONDS", "60"),
    ]
    hard_timeout = max(15, int(os.getenv("TG_DISCOVERY_HARD_TIMEOUT_SECONDS", "75")))
    try:
        completed = subprocess.run(
            command, cwd=backend_root, env=env, text=True,
            capture_output=False, timeout=hard_timeout, check=False,
        )
        if completed.returncode != 0:
            print(
                f"⚠️ Telegram Discovery exited with code {completed.returncode}; "
                "existing ingestion and backend tests will continue",
                flush=True,
            )
        return completed.returncode
    except subprocess.TimeoutExpired:
        print(
            f"⚠️ Telegram Discovery exceeded hard timeout ({hard_timeout}s); "
            "existing ingestion and backend tests will continue",
            flush=True,
        )
        return -1
    except Exception as exc:
        print(
            f"⚠️ Telegram Discovery failed: {type(exc).__name__}: {exc}; "
            "existing ingestion and backend tests will continue",
            flush=True,
        )
        return -1


async def run_operation(settings: Settings, database: Database):
    probe_queue = ProbeGitHubQueue(database)

    cycle_started_at = database.get_config_refresh_cycle_started_at()
    cycle_pending = (
        cycle_started_at is not None
        and database.has_configs_pending_since(cycle_started_at)
    )

    if cycle_pending:
        print("⏸️ Previous refresh cycle is incomplete; ingestion is paused")
    else:
        cycle_started_at = database.start_config_refresh_cycle()

        # The existing 13-channel scraper runs first and fully disconnects its
        # Telethon client before global discovery reuses the same StringSession.
        # This avoids concurrent use of one Telegram authorization session.
        if settings.telegram_api_id and settings.telegram_api_hash and settings.telegram_session_string:
            scraper = TelegramScraper(settings, database)
            await scraper.run_once()
        else:
            print("ℹ️ Telegram ingestion skipped; TG_API_ID, TG_API_HASH and TG_SESSION_STRING are required")

        # Bounded new-only global discovery reuses the existing Telegram secrets.
        # It runs sequentially after the 13-channel scraper and before Xray testing.
        run_telegram_discovery(database, cycle_started_at)

        if settings.github_token:
            await __import__("asyncio").to_thread(GitHubCollector(settings, database).run_once)
        else:
            print("ℹ️ GitHub code search collector skipped; GITHUB_TOKEN is not configured")

        if settings.github_subscription_urls:
            await __import__("asyncio").to_thread(
                GitHubSubscriptionCollector(settings, database).run_once
            )

    database.delete_expired_configs(max_age_hours=24)
    refill_subscription_pool(database, settings)
    tester = ConfigTester(database)
    publisher = GitHubSubscriptionPublisher(settings, database)
    replacement_attempted_old_hashes = set()
    replaced_at_start = replace_failed_configs(
        database, settings, tester, replacement_attempted_old_hashes
    )
    if replaced_at_start:
        checkpoint_database(database)
    total_tested = 0
    batch_number = 0
    published_sha = None
    publish_attempted = False

    if tester.internet_monitor.confirm_online():
        while tester.internet_monitor.confirm_online():
            tested = await __import__("asyncio").to_thread(
                tester.run_pending_tests,
                limit=BATCH_SIZE,
                cycle_started_at=cycle_started_at,
            )
            batch_number += 1
            total_tested += tested
            print(f"🧪 batch={batch_number}, tested={tested}, total={total_tested}", flush=True)

            replaced = replace_failed_configs(
                database, settings, tester, replacement_attempted_old_hashes
            )
            if replaced:
                checkpoint_database(database)

            # Persist the completed batch before publishing it. If publication fails,
            # the database checkpoint remains durable and the next run can retry.
            checkpoint_database(database)

            # Feed every currently eligible Xray-PASS config to the mobile Probe
            # immediately after this batch, rather than waiting for the full run.
            # enqueue() is idempotent for queued/claimed jobs; repeat in bounded
            # chunks because the database candidate query caps each call at 50.
            if probe_queue.enabled and tester.internet_monitor.confirm_online():
                try:
                    probe_limit = max(
                        1, min(int(os.getenv("PROBE_QUEUE_LIMIT", "50")), 50)
                    )
                    queued_total = enqueue_probe_jobs_until_empty(
                        probe_queue, limit=probe_limit
                    )
                    print(
                        f"📱 Probe issue batches queued after batch={batch_number}: "
                        f"{queued_total}; queue dispatch complete",
                        flush=True,
                    )
                except Exception as exc:
                    # Do not start the next backend batch until every currently
                    # eligible candidate has been safely published to the Probe queue.
                    # The completed backend batch is already checkpointed and can
                    # be resumed on the next scheduled run.
                    print(
                        f"🛑 Probe enqueue failed after batch={batch_number}; "
                        f"stopping before the next batch: {type(exc).__name__}: {exc}",
                        flush=True,
                    )
                    raise RuntimeError(
                        f"Probe queue dispatch incomplete after backend batch {batch_number}"
                    ) from exc

            if tester.internet_monitor.confirm_online():
                sync_ok, batch_publish_sha = publish_after_probe_sync(
                    probe_queue,
                    publisher,
                    limit=int(os.getenv("SUBSCRIPTION_LIMIT", "500")),
                )
                if sync_ok:
                    published_sha = batch_publish_sha
                    publish_attempted = True
                    if published_sha:
                        print(
                            f"📦 subscription updated after batch={batch_number}, "
                            f"commit={published_sha}",
                            flush=True,
                        )
                    else:
                        print(
                            f"ℹ️ subscription unchanged after batch={batch_number}; "
                            "no Xray-verified configs available",
                            flush=True,
                        )
                else:
                    print(
                        f"⏸️ subscription publish skipped after batch={batch_number}; "
                        "Probe sync failed (will retry before the next publish)",
                        flush=True,
                    )
            else:
                print(
                    f"⏸️ subscription publish skipped after batch={batch_number}; "
                    "direct internet was lost",
                    flush=True,
                )

            if tested < BATCH_SIZE:
                break
    else:
        print("⏸️ Direct internet unavailable; test queue preserved for the next run")

    if probe_queue.enabled and tester.internet_monitor.confirm_online():
        final_probe_limit = max(
            1, min(int(os.getenv("PROBE_QUEUE_LIMIT", "20")), 50)
        )
        try:
            queued = enqueue_probe_jobs_until_empty(
                probe_queue, limit=final_probe_limit
            )
            print(
                f"📱 Final Probe queue drain complete; issue batches queued={queued}",
                flush=True,
            )
        except Exception as exc:
            # This final pass is best-effort (all completed batches already
            # performed a mandatory queue dispatch before advancing).
            print(
                f"⚠️ Final Probe queue dispatch deferred: {type(exc).__name__}: {exc}",
                flush=True,
            )
    elif probe_queue.enabled:
        print("⏸️ Final Probe queue dispatch skipped; direct internet is unavailable", flush=True)

    # Preserve the previous behavior for runs that had no test batch (for example,
    # when direct internet is unavailable or there was nothing pending to test).
    if not publish_attempted and tester.internet_monitor.confirm_online():
        sync_ok, published_sha = publish_after_probe_sync(
            probe_queue,
            publisher,
            limit=int(os.getenv("SUBSCRIPTION_LIMIT", "500")),
        )
        if not sync_ok:
            print("⏸️ Final subscription publish skipped; Probe sync failed")
    elif not publish_attempted:
        print("⏸️ Subscription publish skipped because direct internet is unavailable")

    return total_tested, published_sha


def main():
    parser = argparse.ArgumentParser(description="Run one scheduled GMVPN backend operation")
    parser.add_argument("--force", action="store_true", help="Run even if the one-hour cooldown has not elapsed")
    parser.add_argument(
        "--request-created-at",
        help="GitHub issue creation time for idempotent Probe-triggered execution",
    )
    args = parser.parse_args()

    settings = Settings.from_env()
    database = Database(settings)
    database.init_schema()

    state = database.get_scheduler_state()
    if state["run_status"] == "running":
        print("⏸️ A backend operation is already marked running; refusing to steal its SQLite lease")
        return

    # This is the authoritative guard. It checks cooldown and acquires the
    # SQLite scheduler lease in one BEGIN IMMEDIATE transaction, so two
    # independent workflow entrypoints cannot both start the backend.
    if not database.try_mark_run_started(
        force=args.force, request_created_at=args.request_created_at
    ):
        state = database.get_scheduler_state()
        if state["run_status"] == "running":
            print("⏸️ Another backend operation is already running; this invocation will exit")
        else:
            print(f"⏳ Not due yet; next run at {state['next_run_at']}")
        return

    checkpoint_database(database)
    try:
        publish_scheduler_status()
    except Exception as exc:
        print(f"⚠️ Scheduler status publish at start failed: {type(exc).__name__}: {exc}", flush=True)
    try:
        tested, subscription_commit = asyncio.run(run_operation(settings, database))
        database.mark_run_finished(success=True)
        checkpoint_database(database)
        try:
            publish_scheduler_status()
        except Exception as exc:
            print(f"⚠️ Scheduler status publish at completion failed: {type(exc).__name__}: {exc}", flush=True)
        print(f"✅ Operation complete: tested={tested}, subscription_commit={subscription_commit}")
    except Exception:
        database.mark_run_finished(success=False)
        checkpoint_database(database)
        try:
            publish_scheduler_status()
        except Exception as exc:
            print(f"⚠️ Scheduler status publish after failure failed: {type(exc).__name__}: {exc}", flush=True)
        raise


if __name__ == "__main__":
    main()
