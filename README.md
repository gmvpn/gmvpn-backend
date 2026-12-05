# GMVPN Backend

Independent backend repository for collecting, testing, ranking and publishing V2Ray-compatible proxy configurations.

The source repository \`mahdishouryabi/codespaces-blank\` is only the import origin. This repository has its own source history, SQLite database branch and scheduled workflows. No runtime dependency on the source repository remains.

## Repository layout

- \`main\`: Python source, tests and GitHub Actions workflows.
- \`backend-data\`: persistent SQLite database only; the scheduled runner checkpoints it after each test batch.
- \`gh-pages\`: ranked base64 subscription output (\`subscription.txt\`), created by the publisher when there are healthy configurations.

## Runtime architecture

1. A GitHub Actions workflow checks every five minutes whether the persisted \`next_run_at\` is due.
2. A repository-wide Actions concurrency group prevents overlap and never cancels a running operation.
3. The next operation is scheduled one hour after the previous operation finishes. A manual workflow dispatch can optionally bypass the cooldown.
4. SQLite uses WAL, a 60-second busy timeout, foreign keys, NORMAL synchronous mode and serialized write transactions.
5. The runner checks out \`backend-data\` and stores the database on the runner's local disk. It checkpoints the WAL and commits the database after every test batch.
6. Only configs whose current status is PASS are included in the ranked subscription. If there are no healthy configs or publishing fails, the previous subscription is retained.

The five-minute cron is only a due-check. It does not mean that tests run every five minutes; normal execution begins at the first check after the one-hour cooldown expires.

## GitHub Actions configuration

The scheduled workflow uses the repository's built-in \`GITHUB_TOKEN\` with \`contents: write\`. Configure these repository secrets:

- \`TG_API_ID\`
- \`TG_API_HASH\`
- \`TG_SESSION_STRING\` — Telethon StringSession; do not upload a local \`.session\` file.
- Optional Telegram SOCKS proxy: \`TG_PROXY_HOST\`, \`TG_PROXY_PORT\`, \`TG_PROXY_USER\`, \`TG_PROXY_PASS\`.

Optional repository variables:

- \`TG_CHANNELS\` — comma-separated Telegram channel names.
- \`GITHUB_SUBSCRIPTION_URLS\` — comma-separated input subscription URLs.

GitHub code search uses the built-in token. The workflow downloads pinned Linux builds of sing-box 1.14.4 and Xray 26.10.31 at runtime; no Windows executables are stored in this repository.

## SQLite

The database path is supplied as \`SQLITE_PATH\`. Scheduled runs use \`../state/backend.sqlite3\`, which is committed only to \`backend-data\`. Do not commit the database, WAL files, session strings, or credentials to \`main\`.

## Public subscription visibility

The subscription publisher writes to \`gh-pages/subscription.txt\`. This repository is currently **private**, so the raw GitHub URL is not publicly readable yet. Making this repository public would expose its source code as well; do not change visibility until that trade-off is explicitly approved. A separate public static host can be configured if the source repository must remain private.

## Local development

\`\`\`bash
python -m pip install -r requirements.txt
cp .env.example .env
python main.py --init-db
python -m unittest discover -s tests -v
\`\`\`

For a local scheduled-operation dry run, configure Telegram/GitHub credentials and core executable paths, then run \`python run_scheduled.py\`.
