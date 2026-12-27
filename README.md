# GMVPN Backend

Independent backend repository for collecting, testing, ranking and publishing V2Ray-compatible proxy configurations.

The source repository `mahdishouryabi/codespaces-blank` is only the import origin. This repository has its own source history, SQLite database branch and scheduled workflows. No runtime dependency on the source repository remains.

## Live Probe queue status

The open issue labeled `gmvpn:scheduler-status` publishes a `probe_queue` snapshot
inside the `GMVPN_SCHEDULER_STATUS` marker. It reports the number of open
`probe:queued` batch issues, the number of open `probe:claimed` batch issues,
the oldest queued issue timestamp and its age, and the observation timestamp.
The snapshot is refreshed by the scheduled workflow (every five minutes) and
after Probe queue dispatch/result synchronization during a backend run. If the
GitHub queue read fails, `available` is false; a failed read is never reported
as an empty queue.

## Repository layout

- `main`: Python source, tests and GitHub Actions workflows.
- `backend-data`: persistent SQLite database only; the scheduled runner checkpoints it after each test batch.
- `gh-pages`: ranked base64 subscription output (`subscription.txt`), created by the publisher when there are healthy configurations.

## Runtime architecture

1. A GitHub Actions workflow checks every five minutes whether the persisted `next_run_at` is due.
2. A repository-wide Actions concurrency group prevents overlap and never cancels a running operation.
3. The next operation is scheduled one hour after the previous operation finishes. A manual workflow dispatch can optionally bypass the cooldown.
4. SQLite uses WAL, a 60-second busy timeout, foreign keys, NORMAL synchronous mode and serialized write transactions.
5. The runner checks out `backend-data` and stores the database on the runner's local disk. It checkpoints the WAL and commits the database after every test batch.
6. A config enters the public subscription only when its latest definitive Backend attempt (sing-box or Xray) is PASS within 24 hours, its latest Probe Health result is PASS within 24 hours, and at least one of its two latest Probe speed measurements is at least 40 KB/s. Speed verdict remains separate from Health: a valid partial measurement can meet the threshold even when the transfer did not complete. Probe evidence must prove a process-bound, Android-validated direct Wi-Fi or cellular Internet route with VPN bypass; legacy verified IranCell reports remain accepted. If no config satisfies every gate, the public feed is cleared; if GitHub result synchronization or publication fails, no new feed is published.

The five-minute cron is only a due-check. It does not mean that tests run every five minutes; normal execution begins at the first check after the one-hour cooldown expires.

### Backend test core

The Backend uses the pinned Hiddify Core revision `aabc19ac44a7137f9f809ca781a1a086116dd999` as its primary parser and test engine. Its bridge calls the official Core Parse, StartService, OutboundsInfo and 512 KiB DownloadTest APIs; the existing HTTPS 204 and 8 KiB health checks run through the Core's loopback mixed inbound. sing-box 1.14.9 and the pinned Xray auxiliary core are capability-only fallbacks: they are used only when the preceding parser explicitly rejects a config representation, never after startup, DNS, connectivity or download failures. The actual engine is persisted with each Backend result. A config is eligible for Probe queueing only after its latest definitive Backend PASS from one of these engines. Unsupported protocols/features remain INCONCLUSIVE rather than being silently converted. See [Backend Hiddify Core execution](docs/BACKEND_SINGBOX_SHADOW.md).

## GitHub Actions configuration

The scheduled workflow uses the repository's built-in `GITHUB_TOKEN` with `contents: write`. Configure these repository secrets:

- `TG_API_ID`
- `TG_API_HASH`
- `TG_SESSION_STRING` — Telethon StringSession; do not upload a local `.session` file.
- Optional Telegram SOCKS proxy: `TG_PROXY_HOST`, `TG_PROXY_PORT`, `TG_PROXY_USER`, `TG_PROXY_PASS`.

Optional repository variables:

- `TG_CHANNELS` — comma-separated Telegram channel names.
- `GITHUB_SUBSCRIPTION_URLS` — comma-separated input subscription URLs.
- `SUBSCRIPTION_REPOSITORY` — destination repository in `owner/repo` format; set to `gmvpn/gmvpn-subscription`.

For publishing to the separate public repository, configure the repository secret `SUBSCRIPTION_TOKEN` with a fine-grained token that has **Contents: Read and write** access only to `gmvpn/gmvpn-subscription`. The built-in `GITHUB_TOKEN` is used for same-repository publishing and does not automatically grant write access to a different repository.

GitHub code search uses the built-in token. Due scheduled runs download the checksum-verified sing-box 1.14.9 Linux build at runtime; no core binaries are stored in this repository.

## Mobile Probe queue

The scheduled backend creates mobile verification jobs as GitHub Issues in this private repository. Only configs whose latest definitive Backend attempt is PASS, from sing-box or Xray, are queued. Each job is bound to the exact config hash and requires the Android Probe to run Health followed by Speed on a validated direct Wi-Fi or cellular Internet connection (including IranCell and MCI/همراه اول). A previous Probe result cannot authorize a newer Backend test: the Probe result timestamp must be at or after the latest Backend PASS.

- Queue labels: `probe:queued`, `probe:claimed`, `probe:completed`, and `probe:job`.
- Probe claims one issue at a time and posts a structured result comment.
- Claims have a 15-minute lease; expired claims return to the queue on the next backend run.
- Verdict contract is tri-state: **PASS**, **FAIL**, or **INCONCLUSIVE**. Health PASS requires proxied HTTP 204 plus a complete 8 KiB transfer. Both proxy targets failing while direct internet is healthy is FAIL; an unavailable direct control, lost route, infrastructure error, or 120-second total Health+Speed budget per config is INCONCLUSIVE.
- Speed is independent of Health acceptance: a complete 256 KiB proxy transfer is Speed PASS; incomplete transfer is Speed FAIL when direct internet is healthy. The public feed requires at least 40 KB/s in one of the two latest measured speeds, even if that measurement is partial; latest Probe Health must independently PASS.
- INCONCLUSIVE/ERROR checks are kept in immutable history but do not overwrite the last definitive verdict or increment the FAIL streak. Only definitive FAILs advance that streak; a PASS resets it. A config is deleted when its latest three recorded attempts contain no PASS; INCONCLUSIVE counts as an attempt in this rolling three-result window, but not as a FAIL.
- Backend imports completed results into separate `probe_jobs` and `probe_results` SQLite tables. It validates job/config identity, the winning unexpired claim and Probe ID, schema/version, verdict consistency, timestamps, and process-bound direct-network evidence: validated Wi-Fi or cellular Internet with VPN bypass; legacy verified IranCell reports remain accepted. Invalid reports are rejected and the issue is closed for a fresh job. Mobile DPI results do not overwrite the GitHub sing-box test result.
- The Probe credential must be a fine-grained token restricted to this private repository with **Issues: Read and write** only. Do not put the built-in Actions token or a full repository token in the APK.
- The Probe app encrypts its replaceable credential with Android Keystore. Configure the token once on the phone; rotate/revoke it from GitHub if needed.

The scheduled workflow grants its own `GITHUB_TOKEN` the `issues: write` permission to create and reconcile queue issues. The Probe queue is enabled only when both `GITHUB_REPOSITORY` and `GITHUB_TOKEN` are present. `PROBE_QUEUE_LIMIT` defaults to 10 jobs per backend run.

## SQLite

The database path is supplied as `SQLITE_PATH`. Scheduled runs use `../state/backend.sqlite3`, which is committed only to `backend-data`. Do not commit the database, WAL files, session strings, or credentials to `main`.

## Public subscription visibility

The subscription publisher writes a base64 feed containing only fresh, independently verified configs to `gh-pages/subscription.txt` in the repository configured by `SUBSCRIPTION_REPOSITORY`. The public feed repository is `https://github.com/gmvpn/gmvpn-subscription`.

This backend repository is **private** so its source and SQLite data remain private. Do not make it public: repository visibility applies to every branch, including `backend-data`, which contains the full database.

If `SUBSCRIPTION_REPOSITORY` and `SUBSCRIPTION_TOKEN` are absent, the publisher falls back to this repository. That fallback is private and therefore does not produce a public subscription URL.

## Local development

```bash
python -m pip install -r requirements.txt
cp .env.example .env
python main.py --init-db
python -m unittest discover -s tests -v
```

For a local scheduled-operation dry run, configure Telegram/GitHub credentials and core executable paths, then run `python run_scheduled.py`.
