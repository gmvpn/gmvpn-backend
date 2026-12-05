# GMVPN Backend

Independent backend repository for the GMVPN configuration collection, testing, ranking and subscription publishing pipeline.

## Migration status

This repository is an independent source snapshot imported from `mahdishouryabi/codespaces-blank` branch `fix/backend-test-speed-and-dns`. The PostgreSQL-to-SQLite migration, scheduled GitHub Actions runner, and public subscription publisher are being implemented here. The source repository is not modified.

## Security

Do not commit `.env`, Telegram session files, tokens, credentials, or the SQLite database to the source branch. Runtime secrets belong in GitHub Actions Secrets. Persistent SQLite data will be stored separately from source code.
