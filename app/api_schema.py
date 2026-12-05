from app.config import Settings
from app.db import Database


def init_api_schema() -> None:
    """
    Additive API-only schema initialization.
    Does not call Database.init_schema() and does not alter/delete existing scraper data.
    """
    db = Database(Settings.from_env())
    with db.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS api_devices (
                    device_id UUID PRIMARY KEY,
                    token_hash CHAR(64) NOT NULL UNIQUE,
                    app_version VARCHAR(40) NOT NULL DEFAULT 'unknown',
                    platform VARCHAR(30) NOT NULL DEFAULT 'android',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    is_active BOOLEAN NOT NULL DEFAULT TRUE
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS api_reports (
                    id BIGSERIAL PRIMARY KEY,
                    device_id UUID NOT NULL REFERENCES api_devices(device_id) ON DELETE CASCADE,
                    config_hash VARCHAR(64),
                    report_type VARCHAR(40) NOT NULL,
                    details VARCHAR(1000) NOT NULL DEFAULT '',
                    app_version VARCHAR(40) NOT NULL DEFAULT 'unknown',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_api_reports_created_at ON api_reports(created_at DESC)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_api_reports_config_hash ON api_reports(config_hash)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_api_devices_last_seen ON api_devices(last_seen_at DESC)"
            )
