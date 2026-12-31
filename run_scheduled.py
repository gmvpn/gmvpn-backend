import argparse
import asyncio
import os
import subprocess
import time
from pathlib import Path

from app.config import Settings
from app.db import Database
from app.github_scraper import GitHubCollector
from app.github_subscription import GitHubSubscriptionCollector
from app.scraper import TelegramScraper
from app.subscription_publisher import GitHubSubscriptionPublisher
from app.probe_queue import ProbeGitHubQueue
from app.tester import ConfigTester
from publish_scheduler_status import publish_scheduler_status


# Ten configs at the 120s per-config ceiling keep each batch near 20 minutes.
BATCH_SIZE = 10
DEFAULT_RUN_BUDGET_SECONDS = 18900  # 5h15m; reserve 45m for checkpoint/publish/exit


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
        completed = subprocess.run(
            ["git", "-C", str(state_dir), *args],
            check=False,
            text=True,
            capture_output=True,
        )
        if check and completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            raise RuntimeError(
                f"git {' '.join(args)} failed with exit={completed.returncode}: "
                f"{detail[-4000:]}"
            )
        return completed

    git("add", str(relative))
    staged = git("diff", "--cached", "--quiet", check=False)
    if staged.returncode == 0:
        print("💾 SQLite checkpoint unchanged; no data-repo commit needed", flush=True)
        return
    if staged.returncode != 1:
        raise RuntimeError(
            f"Unable to inspect staged SQLite checkpoint: "
            f"{(staged.stderr or staged.stdout or '').strip()[-2000:]}"
        )

    git("config", "user.name", "github-actions[bot]")
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("commit", "-m", "Checkpoint backend SQLite state")
    try:
        git("push", "origin", "HEAD:main")
    except RuntimeError as push_error:
        message = str(push_error).lower()
        rejected = any(token in message for token in (
            "non-fast-forward", "fetch first", "[rejected]", "fetching",
        ))
        if not rejected:
            # Permission, authentication, branch-protection and network errors
            # are not retried as if they were a race. Preserve the actual stderr.
            raise

        print(
            "⚠️ SQLite checkpoint push was non-fast-forward; checking whether "
            "the remote database changed before a safe retry",
            flush=True,
        )
        git("fetch", "origin", "main")
        remote_db_changed = git(
            "diff", "--quiet", "HEAD^", "origin/main", "--", str(relative),
            check=False,
        )
        if remote_db_changed.returncode == 1:
            raise RuntimeError(
                "Refusing to overwrite a newer remote SQLite database snapshot. "
                "The data repository was updated concurrently; the scheduler "
                "must reload the remote database before continuing."
            ) from push_error
        if remote_db_changed.returncode != 0:
            raise RuntimeError(
                "Unable to determine whether the remote SQLite snapshot changed: "
                f"{(remote_db_changed.stderr or remote_db_changed.stdout or '').strip()}"
            ) from push_error

        git("rebase", "origin/main")
        git("push", "origin", "HEAD:main")
        print("✅ SQLite checkpoint pushed after safe non-fast-forward retry", flush=True)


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


def publish_after_probe_sync(probe_queue, publisher, limit=None):
    """Import the latest mobile results immediately before reading publish candidates."""
    if probe_queue.enabled:
        try:
            synced = probe_queue.sync_claims_and_results()
            print(f"📱 Probe results synchronized immediately before publish: {synced}", flush=True)
            try:
                publish_scheduler_status()
            except Exception as exc:
                print(f"⚠️ Probe queue status refresh after sync failed: {type(exc).__name__}: {exc}", flush=True)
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


async def run_operation(settings: Settings, database: Database, deadline_monotonic=None):
    probe_queue = ProbeGitHubQueue(database)

    # Bound GitHub/Probe test history and expire terminal operations after 24h.
    # Queued, pending-publish and claimed Probe jobs are never deleted.
    cleanup_retention = getattr(database, "cleanup_retained_history", None)
    if cleanup_retention is not None:
        cleanup_retention(max_age_hours=24)

    cycle_started_at = database.get_config_refresh_cycle_started_at()
    cycle_pending = (
        cycle_started_at is not None
        and database.has_configs_pending_since(cycle_started_at)
    )

    if cycle_started_at is None:
        cycle_started_at = database.start_config_refresh_cycle()
        print(f"🆕 Started config refresh cycle: {cycle_started_at}", flush=True)
    elif cycle_pending:
        print(
            f"🔄 Resuming config refresh cycle: {cycle_started_at}; "
            "ingestion will continue incrementally while pending configs are tested",
            flush=True,
        )
    else:
        # The previous cycle is complete. Start a fresh marker before ingestion
        # so every newly discovered config is eligible for this cycle's test pass.
        cycle_started_at = database.start_config_refresh_cycle()
        print(f"🆕 Started config refresh cycle: {cycle_started_at}", flush=True)

    # Ingestion is deliberately not gated by cycle_pending. A partially completed
    # test cycle must not permanently starve all collectors: each source is
    # incremental/idempotent, and newly discovered configs join the same cycle.
    # Keep Telegram clients strictly sequential because both workers may reuse
    # the same StringSession.
    if settings.telegram_api_id and settings.telegram_api_hash and settings.telegram_session_string:
        print("📥 Collector start: Telegram 13-channel scraper", flush=True)
        scraper = TelegramScraper(settings, database)
        await scraper.run_once()
        print("📥 Collector complete: Telegram 13-channel scraper", flush=True)
    else:
        print("ℹ️ Telegram ingestion skipped; TG_API_ID, TG_API_HASH and TG_SESSION_STRING are required")

    print("📥 Collector start: Telegram global discovery", flush=True)
    run_telegram_discovery(database, cycle_started_at)
    print("📥 Collector complete: Telegram global discovery", flush=True)

    if settings.github_token:
        print("📥 Collector start: GitHub code search", flush=True)
        await __import__("asyncio").to_thread(GitHubCollector(settings, database).run_once)
        print("📥 Collector complete: GitHub code search", flush=True)
    else:
        print("ℹ️ GitHub code search collector skipped; GITHUB_TOKEN is not configured")

    if settings.github_subscription_urls:
        print("📥 Collector start: GitHub subscription sources", flush=True)
        await __import__("asyncio").to_thread(
            GitHubSubscriptionCollector(settings, database).run_once
        )
        print("📥 Collector complete: GitHub subscription sources", flush=True)
    else:
        print("ℹ️ GitHub subscription collector skipped; GITHUB_SUBSCRIPTION_URLS is empty")

    database.delete_expired_configs(max_age_hours=24)
    tester = ConfigTester(database)
    publisher = GitHubSubscriptionPublisher(settings, database)
    total_tested = 0
    batch_number = 0
    published_sha = None
    publish_attempted = False

    if deadline_monotonic is None:
        deadline_monotonic = time.monotonic() + DEFAULT_RUN_BUDGET_SECONDS
    print(
        "⏱️ Backend resumable run budget: "
        f"{max(0, int(deadline_monotonic - time.monotonic()))}s; "
        f"batch_limit={BATCH_SIZE}; "
        f"per_config_timeout={os.getenv('PROXY_TEST_HARD_TIMEOUT', '60')}s",
        flush=True,
    )

    if tester.internet_monitor.confirm_online():
        while tester.internet_monitor.confirm_online():
            # Yield before starting a batch that cannot finish inside the safety budget.
            remaining_seconds = deadline_monotonic - time.monotonic()
            batch_budget_seconds = BATCH_SIZE * 120 + 120
            if remaining_seconds <= batch_budget_seconds:
                print(
                    "⏸️ Backend cycle yielded for resume: "
                    f"remaining_seconds={max(0, int(remaining_seconds))}; "
                    f"next_batch_budget_seconds={batch_budget_seconds}",
                    flush=True,
                )
                break
            tested = tester.run_pending_tests(
                limit=BATCH_SIZE,
                cycle_started_at=cycle_started_at,
            )
            batch_number += 1
            total_tested += tested
            print(f"🧪 batch={batch_number}, tested={tested}, total={total_tested}", flush=True)

            # Persist the completed batch before publishing it. If publication fails,
            # the database checkpoint remains durable and the next run can retry.
            checkpoint_database(database)

            # Feed every currently eligible sing-box-PASS config to the mobile Probe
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
                    try:
                        publish_scheduler_status()
                    except Exception as exc:
                        print(f"⚠️ Probe queue status refresh after enqueue failed: {type(exc).__name__}: {exc}", flush=True)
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
                            "no sing-box-verified configs available",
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
            try:
                publish_scheduler_status()
            except Exception as exc:
                print(f"⚠️ Probe queue status refresh after final enqueue failed: {type(exc).__name__}: {exc}", flush=True)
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
        )
        if not sync_ok:
            print("⏸️ Final subscription publish skipped; Probe sync failed")
    elif not publish_attempted:
        print("⏸️ Subscription publish skipped because direct internet is unavailable")

    cycle_pending = database.has_configs_pending_since(cycle_started_at)
    yielded_for_resume = cycle_pending
    if yielded_for_resume:
        print(
            "⏸️ Backend cycle remains incomplete; checkpointed progress will "
            "resume in the next scheduled run",
            flush=True,
        )
    return total_tested, published_sha, yielded_for_resume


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

    try:
        # Everything after acquiring the SQLite lease is guarded. In particular,
        # a failure in the initial checkpoint must not bypass failure-state
        # recording and leave the scheduler marked running indefinitely.
        checkpoint_database(database)
        try:
            publish_scheduler_status()
        except Exception as exc:
            print(f"⚠️ Scheduler status publish at start failed: {type(exc).__name__}: {exc}", flush=True)

        try:
            configured_budget = int(os.getenv(
                "BACKEND_RUN_BUDGET_SECONDS", str(DEFAULT_RUN_BUDGET_SECONDS)
            ))
        except (TypeError, ValueError):
            configured_budget = DEFAULT_RUN_BUDGET_SECONDS
        run_budget_seconds = max(600, min(configured_budget, DEFAULT_RUN_BUDGET_SECONDS))
        run_deadline = time.monotonic() + run_budget_seconds
        print(f"⏱️ Enforced backend run budget: {run_budget_seconds}s", flush=True)
        tested, subscription_commit, yielded_for_resume = asyncio.run(
            run_operation(settings, database, deadline_monotonic=run_deadline)
        )
        if yielded_for_resume:
            database.mark_run_yielded()
        else:
            database.mark_run_finished(success=True)
        checkpoint_database(database)
        try:
            publish_scheduler_status()
        except Exception as exc:
            print(f"⚠️ Scheduler status publish at completion failed: {type(exc).__name__}: {exc}", flush=True)
        if yielded_for_resume:
            print(
                f"⏸️ Backend operation yielded: tested={tested}, "
                f"subscription_commit={subscription_commit}; next run resumes the same cycle",
                flush=True,
            )
        else:
            print(f"✅ Backend cycle complete: tested={tested}, subscription_commit={subscription_commit}", flush=True)
    except Exception:
        try:
            # A yielded run has already released its lease without completing
            # the refresh cycle. Never convert that checkpoint into a fake
            # completed timestamp if a later persistence step fails.
            if database.get_scheduler_state().get("run_status") != "yielded":
                database.mark_run_finished(success=False)
        except Exception as state_error:
            print(
                f"❌ Could not persist failed scheduler state: "
                f"{type(state_error).__name__}: {state_error}",
                flush=True,
            )
        try:
            checkpoint_database(database)
        except Exception as checkpoint_error:
            # Preserve the original operation exception; the next scheduled
            # invocation will recover this row only after the hard job limit.
            print(
                f"❌ Failed-state checkpoint deferred: "
                f"{type(checkpoint_error).__name__}: {checkpoint_error}",
                flush=True,
            )
        try:
            publish_scheduler_status()
        except Exception as exc:
            print(f"⚠️ Scheduler status publish after failure failed: {type(exc).__name__}: {exc}", flush=True)
        raise


if __name__ == "__main__":
    main()
