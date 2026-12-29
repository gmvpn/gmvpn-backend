import hashlib
import math
import os
import sqlite3
import shutil
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from app.config import Settings
from app.deduplicator import calculate_dedup_hash


def _db_timestamp(value=None) -> str:
    if value is None:
        value = datetime.now(timezone.utc)
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        value = value.astimezone(timezone.utc)
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    raw = str(value).strip()
    if not raw:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return raw


class _Cursor:
    def __init__(self, cursor):
        self._cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self._cursor.close()
        return False

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _ClosingConnection(sqlite3.Connection):
    def cursor(self, *args, **kwargs):
        return _Cursor(super().cursor(*args, **kwargs))

    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


class Database:
    """SQLite persistence layer. Each operation owns its connection.

    WAL permits readers while a writer is active. SQLite still has one writer,
    so write transactions use BEGIN IMMEDIATE (via isolation_level) and wait
    up to busy_timeout instead of racing or sharing connections across threads.
    """

    def __init__(self, settings: Settings):
        self.settings = settings
        configured = getattr(settings, "sqlite_path", None) if settings else None
        self.db_path = str(configured or "data/backend.sqlite3")
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

    def connect(self):
        conn = sqlite3.connect(
            self.db_path,
            timeout=60,
            isolation_level="IMMEDIATE",
            factory=_ClosingConnection,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=60000")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @staticmethod
    def _columns(cur, table: str):
        return {row["name"] for row in cur.execute(f"PRAGMA table_info({table})").fetchall()}

    def _add_column(self, cur, table: str, name: str, declaration: str):
        if name not in self._columns(cur, table):
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")

    def init_schema(self):
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS channel_state (
                        channel TEXT PRIMARY KEY,
                        last_msg_id INTEGER NOT NULL DEFAULT 0,
                        last_msg_date TEXT,
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS raw_configs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        link TEXT NOT NULL UNIQUE,
                        link_hash TEXT NOT NULL UNIQUE,
                        config_sha256 TEXT,
                        dedup_hash TEXT,
                        protocol TEXT NOT NULL,
                        channel TEXT NOT NULL,
                        message_id INTEGER,
                        message_date TEXT,
                        first_seen TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        last_seen TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        last_status TEXT NOT NULL DEFAULT 'unknown',
                        last_test_core TEXT NOT NULL DEFAULT 'unknown',
                        pass_streak INTEGER NOT NULL DEFAULT 0,
                        fail_streak INTEGER NOT NULL DEFAULT 0,
                        latency_ms INTEGER,
                        probe_latency_ms INTEGER,
                        download_speed_kbps REAL,
                        test_duration_ms INTEGER,
                        is_active INTEGER NOT NULL DEFAULT 1,
                        published_count INTEGER NOT NULL DEFAULT 0,
                        last_published_at TEXT
                    )
                """)
                # Safe, additive migrations for databases created by earlier builds.
                raw_columns = [
                    ("dedup_hash", "TEXT"),
                    ("config_sha256", "TEXT"),
                    ("first_seen", "TEXT"),
                    ("last_seen", "TEXT"),
                    ("last_status", "TEXT NOT NULL DEFAULT 'unknown'"),
                    ("last_test_core", "TEXT NOT NULL DEFAULT 'unknown'"),
                    ("pass_streak", "INTEGER NOT NULL DEFAULT 0"),
                    ("fail_streak", "INTEGER NOT NULL DEFAULT 0"),
                    ("latency_ms", "INTEGER"),
                    ("probe_latency_ms", "INTEGER"),
                    ("download_speed_kbps", "REAL"),
                    ("test_duration_ms", "INTEGER"),
                    ("is_active", "INTEGER NOT NULL DEFAULT 1"),
                    ("published_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("last_published_at", "TEXT"),
                ]
                for name, declaration in raw_columns:
                    self._add_column(cur, "raw_configs", name, declaration)
                # Preserve legacy MD5 foreign keys while introducing a SHA-256
                # fingerprint over the exact UTF-8 bytes stored in raw_configs.link.
                for row in cur.execute("SELECT id,link,config_sha256 FROM raw_configs").fetchall():
                    expected_sha = hashlib.sha256(str(row["link"]).encode("utf-8")).hexdigest()
                    if row["config_sha256"] is None:
                        cur.execute("UPDATE raw_configs SET config_sha256=? WHERE id=?", (expected_sha, row["id"]))
                    elif row["config_sha256"] != expected_sha:
                        raise RuntimeError(
                            f"CONFIG_INTEGRITY_MISMATCH during migration raw_config_id={row['id']}"
                        )
                cur.execute("""
                    CREATE TRIGGER IF NOT EXISTS trg_raw_configs_link_immutable
                    BEFORE UPDATE OF link ON raw_configs
                    WHEN NEW.link IS NOT OLD.link
                    BEGIN SELECT RAISE(ABORT,'CONFIG_LINK_IMMUTABLE'); END
                """)
                cur.execute("""
                    CREATE TRIGGER IF NOT EXISTS trg_raw_configs_link_hash_immutable
                    BEFORE UPDATE OF link_hash ON raw_configs
                    WHEN NEW.link_hash IS NOT OLD.link_hash
                    BEGIN SELECT RAISE(ABORT,'CONFIG_LINK_HASH_IMMUTABLE'); END
                """)
                cur.execute("""
                    CREATE TRIGGER IF NOT EXISTS trg_raw_configs_sha256_immutable
                    BEFORE UPDATE OF config_sha256 ON raw_configs
                    WHEN OLD.config_sha256 IS NOT NULL AND NEW.config_sha256 IS NOT OLD.config_sha256
                    BEGIN SELECT RAISE(ABORT,'CONFIG_SHA256_IMMUTABLE'); END
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS config_checks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        link_hash TEXT NOT NULL REFERENCES raw_configs(link_hash) ON DELETE CASCADE,
                        status TEXT NOT NULL,
                        latency_ms INTEGER,
                        probe_latency_ms INTEGER,
                        download_speed_kbps REAL,
                        test_duration_ms INTEGER,
                        details TEXT,
                        checked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    )
                """)
                for name, declaration in [
                    ("probe_latency_ms", "INTEGER"),
                    ("download_speed_kbps", "REAL"),
                    ("test_duration_ms", "INTEGER"),
                    ("test_core", "TEXT NOT NULL DEFAULT 'sing-box'"),
                ]:
                    self._add_column(cur, "config_checks", name, declaration)
                # Backfill the latest legacy check with the engine identity
                # already persisted on raw_configs before test_core existed.
                cur.execute("""
                    WITH latest AS (
                        SELECT link_hash,MAX(id) AS latest_id
                        FROM config_checks GROUP BY link_hash
                    )
                    UPDATE config_checks
                    SET test_core=COALESCE((
                        SELECT CASE
                            WHEN r.last_test_core IN ('hiddify-core','sing-box','xray') THEN r.last_test_core
                            ELSE config_checks.test_core
                        END
                        FROM raw_configs r
                        WHERE r.link_hash=config_checks.link_hash
                    ),test_core)
                    WHERE id IN (SELECT latest_id FROM latest)
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS probe_jobs (
                        job_id TEXT PRIMARY KEY,
                        link_hash TEXT NOT NULL REFERENCES raw_configs(link_hash) ON DELETE CASCADE,
                        config_sha256 TEXT,
                        issue_number INTEGER UNIQUE,
                        status TEXT NOT NULL DEFAULT 'queued',
                        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        probe_id TEXT,
                        result_json TEXT
                    )
                """)
                self._add_column(cur, "probe_jobs", "config_sha256", "TEXT")
                cur.execute("""
                    UPDATE probe_jobs SET config_sha256=(
                        SELECT config_sha256 FROM raw_configs
                        WHERE raw_configs.link_hash=probe_jobs.link_hash
                    ) WHERE config_sha256 IS NULL
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_probe_jobs_status
                    ON probe_jobs(status, created_at)
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS probe_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        job_id TEXT NOT NULL UNIQUE,
                        link_hash TEXT NOT NULL REFERENCES raw_configs(link_hash) ON DELETE CASCADE,
                        config_sha256 TEXT,
                        probe_id TEXT NOT NULL,
                        overall_status TEXT NOT NULL,
                        health_status TEXT,
                        speed_status TEXT,
                        speed_kbps REAL,
                        speed_bytes INTEGER,
                        direct_speed_kbps REAL,
                        health_ttfb_ms INTEGER,
                        speed_ttfb_ms INTEGER,
                        duration_ms INTEGER,
                        failure_reason TEXT,
                        network_json TEXT,
                        submitted_at TEXT NOT NULL,
                        received_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    )
                """)
                # Additive migration for databases created before partial-speed
                # publication started relying on the diagnostic failure reason.
                self._add_column(cur, "probe_results", "failure_reason", "TEXT")
                self._add_column(cur, "probe_results", "speed_bytes", "INTEGER")
                self._add_column(cur, "probe_results", "config_sha256", "TEXT")
                cur.execute("""
                    UPDATE probe_results SET config_sha256=(
                        SELECT config_sha256 FROM raw_configs
                        WHERE raw_configs.link_hash=probe_results.link_hash
                    ) WHERE config_sha256 IS NULL
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_probe_results_link_time
                    ON probe_results(link_hash, received_at DESC)
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS backend_test_progress (
                        link_hash TEXT NOT NULL REFERENCES raw_configs(link_hash) ON DELETE CASCADE,
                        cycle_started_at TEXT NOT NULL,
                        stage TEXT NOT NULL CHECK(stage IN ('health','speed')),
                        result_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        PRIMARY KEY(link_hash,cycle_started_at,stage)
                    )
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_backend_test_progress_cycle
                    ON backend_test_progress(cycle_started_at,updated_at)
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS config_refresh_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        cycle_started_at TEXT NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS scheduler_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        last_run_started_at TEXT,
                        last_test_finished_at TEXT,
                        next_run_at TEXT,
                        run_status TEXT NOT NULL DEFAULT 'idle',
                        github_run_id TEXT
                    )
                """)
                self._add_column(cur, "scheduler_state", "github_run_id", "TEXT")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_raw_configs_active_status ON raw_configs(is_active, last_status, last_seen DESC)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_raw_configs_fail_streak ON raw_configs(fail_streak, is_active)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_checks_link_time ON config_checks(link_hash, checked_at DESC, id DESC)")
                # Permanent audit history is deliberately independent of raw_configs:
                # deleting an unusable config must not erase its past test outcomes.
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS backend_test_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        link_hash TEXT NOT NULL,
                        status TEXT NOT NULL,
                        speed_status TEXT,
                        latency_ms INTEGER,
                        probe_latency_ms INTEGER,
                        download_speed_kbps REAL,
                        test_duration_ms INTEGER,
                        test_core TEXT,
                        details TEXT,
                        checked_at TEXT NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_backend_test_history_link_time
                    ON backend_test_history(link_hash, checked_at DESC, id DESC)
                """)
                # Reconstruct the streak/status cache from immutable check history.
                rows = cur.execute("SELECT link_hash FROM raw_configs").fetchall()
                for item in rows:
                    link_hash = item["link_hash"]
                    checks = cur.execute(
                        "SELECT status FROM config_checks WHERE link_hash=? ORDER BY checked_at DESC,id DESC",
                        (link_hash,),
                    ).fetchall()
                    if not checks:
                        cur.execute(
                            "UPDATE raw_configs SET last_status='unknown',fail_streak=0,pass_streak=0,is_active=1 WHERE link_hash=?",
                            (link_hash,),
                        )
                        continue
                    latest_status = next(
                        (check["status"] for check in checks
                         if check["status"] in {"pass", "fail"}),
                        "unknown",
                    )
                    fail_streak = 0
                    for check in checks:
                        if check["status"] == "pass":
                            break
                        if check["status"] == "fail":
                            fail_streak += 1
                    cur.execute(
                        "UPDATE raw_configs SET last_status=?,fail_streak=?,pass_streak=0,is_active=1 WHERE link_hash=?",
                        (latest_status, fail_streak, link_hash),
                    )
                # Config removal is governed exclusively by the three latest
                # mobile Probe Proxy Download verdicts, never GitHub test results.
                cur.execute("""
                    WITH recent AS (
                        SELECT link_hash,speed_status,
                               ROW_NUMBER() OVER (
                                   PARTITION BY link_hash
                                   ORDER BY submitted_at DESC,received_at DESC,id DESC
                               ) AS rn
                        FROM probe_results
                    )
                    DELETE FROM raw_configs
                    WHERE link_hash IN (
                        SELECT link_hash FROM recent
                        WHERE rn<=3
                        GROUP BY link_hash
                        HAVING COUNT(*)=3 AND
                               SUM(CASE WHEN speed_status='PASS' THEN 1 ELSE 0 END)=0
                    )
                """)

    def ensure_dedup_schema(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                self._add_column(cur, "raw_configs", "dedup_hash", "TEXT")

    def load_channel_state(self, channel: str) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT last_msg_id FROM channel_state WHERE channel=?", (channel,)).fetchone()
            return int(row["last_msg_id"]) if row else 0

    def save_channel_state(self, channel: str, msg_id: int, msg_date):
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO channel_state(channel,last_msg_id,last_msg_date,updated_at)
                VALUES(?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                ON CONFLICT(channel) DO UPDATE SET
                    last_msg_id=excluded.last_msg_id,
                    last_msg_date=excluded.last_msg_date,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            """, (channel, msg_id, _db_timestamp(msg_date) if msg_date else None))

    @staticmethod
    def hash_link(link: str) -> str:
        # Legacy identity retained for existing database relations and queued jobs.
        return hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()

    @staticmethod
    def sha256_link(link: str) -> str:
        return hashlib.sha256(link.encode("utf-8")).hexdigest()

    def get_existing_config_identities(self, link_hashes, dedup_hashes=()):
        """Return exact-link and semantic hashes already present in raw_configs."""
        exact = set()
        semantic = set()
        link_values = list(dict.fromkeys(value for value in link_hashes if value))
        dedup_values = list(dict.fromkeys(value for value in dedup_hashes if value))

        with self.connect() as conn:
            # Stay below SQLite's traditional 999-parameter limit.
            for offset in range(0, len(link_values), 800):
                chunk = link_values[offset:offset + 800]
                marks = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT link_hash,dedup_hash FROM raw_configs WHERE link_hash IN ({marks})",
                    tuple(chunk),
                ).fetchall()
                for row in rows:
                    exact.add(row["link_hash"])
                    if row["dedup_hash"]:
                        semantic.add(row["dedup_hash"])

            for offset in range(0, len(dedup_values), 800):
                chunk = dedup_values[offset:offset + 800]
                marks = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT link_hash,dedup_hash FROM raw_configs WHERE dedup_hash IN ({marks})",
                    tuple(chunk),
                ).fetchall()
                for row in rows:
                    exact.add(row["link_hash"])
                    if row["dedup_hash"]:
                        semantic.add(row["dedup_hash"])

        return exact, semantic

    def _upsert_config_cursor(self, cur, link, protocol, channel, message_id, message_date):
        if not isinstance(link, str) or not link or link != link.strip() or "\n" in link or "\r" in link:
            raise ValueError("Config link must be a non-empty, single-line immutable value")
        link_hash = self.hash_link(link)
        config_sha256 = self.sha256_link(link)
        dedup_hash = calculate_dedup_hash(link)
        if dedup_hash is not None:
            cur.execute("""
                SELECT link_hash FROM raw_configs
                WHERE dedup_hash=? ORDER BY first_seen ASC,id ASC LIMIT 1
            """, (dedup_hash,))
            semantic_match = cur.fetchone()
            if semantic_match:
                canonical_hash = semantic_match["link_hash"] if hasattr(semantic_match, "keys") else semantic_match[0]
                cur.execute("""
                    UPDATE raw_configs SET protocol=?,channel=?,message_id=?,message_date=?,
                        last_seen=strftime('%Y-%m-%dT%H:%M:%fZ','now'),is_active=1
                    WHERE link_hash=?
                """, (protocol, channel, message_id, _db_timestamp(message_date) if message_date else None, canonical_hash))
                return canonical_hash
        cur.execute("""
            INSERT INTO raw_configs(
                link,link_hash,config_sha256,dedup_hash,protocol,channel,message_id,message_date,
                first_seen,last_seen,last_status,pass_streak,fail_streak,is_active
            ) VALUES(?,?,?,?,?,?,?, ?,strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                     strftime('%Y-%m-%dT%H:%M:%fZ','now'),'unknown',0,0,1)
            ON CONFLICT(link_hash) DO UPDATE SET
                protocol=excluded.protocol,channel=excluded.channel,
                message_id=excluded.message_id,message_date=excluded.message_date,
                last_seen=strftime('%Y-%m-%dT%H:%M:%fZ','now'),is_active=1,
                dedup_hash=COALESCE(raw_configs.dedup_hash,excluded.dedup_hash)
        """, (link, link_hash, config_sha256, dedup_hash, protocol, channel, message_id,
              _db_timestamp(message_date) if message_date else None))
        return link_hash

    def insert_or_update_config(self, link, protocol, channel, message_id, message_date):
        with self.connect() as conn:
            with conn.cursor() as cur:
                return self._upsert_config_cursor(cur, link, protocol, channel, message_id, message_date)

    def batch_insert_configs(self, rows: Iterable[Tuple[str, str, str, str, int, object]]) -> int:
        rows = list(rows)
        if not rows:
            return 0
        with self.connect() as conn:
            with conn.cursor() as cur:
                for link, _, proto, channel, msg_id, msg_date in rows:
                    self._upsert_config_cursor(cur, link, proto, channel, msg_id, msg_date)
        return len(rows)

    def _ensure_config_refresh_state(self):
        with self.connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS config_refresh_state(
                    id INTEGER PRIMARY KEY CHECK(id=1),cycle_started_at TEXT NOT NULL
                )
            """)

    def start_config_refresh_cycle(self):
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO config_refresh_state(id,cycle_started_at)
                VALUES(1,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                ON CONFLICT(id) DO UPDATE SET cycle_started_at=excluded.cycle_started_at
            """)
            row = conn.execute("SELECT cycle_started_at FROM config_refresh_state WHERE id=1").fetchone()
            return row["cycle_started_at"]

    def get_config_refresh_cycle_started_at(self):
        self._ensure_config_refresh_state()
        with self.connect() as conn:
            row = conn.execute("SELECT cycle_started_at FROM config_refresh_state WHERE id=1").fetchone()
            return row["cycle_started_at"] if row else None

    def has_configs_pending_since(self, cycle_started_at) -> bool:
        if cycle_started_at is None:
            return False
        with self.connect() as conn:
            row = conn.execute("""
                SELECT EXISTS(
                    SELECT 1 FROM raw_configs r
                    WHERE r.is_active=1 AND NOT EXISTS(
                        SELECT 1 FROM config_checks c
                        WHERE c.link_hash=r.link_hash AND c.checked_at>=?
                    )
                ) AS pending
            """, (_db_timestamp(cycle_started_at),)).fetchone()
            return bool(row["pending"])

    def save_backend_test_stage(self, link_hash, cycle_started_at, stage, result):
        """Persist a completed Health or Speed stage before moving to the next."""
        import json
        cycle_key = _db_timestamp(cycle_started_at) if cycle_started_at is not None else "adhoc"
        if stage not in {"health", "speed"}:
            raise ValueError(f"Unsupported backend test stage: {stage}")
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO backend_test_progress(link_hash,cycle_started_at,stage,result_json,updated_at)
                VALUES(?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                ON CONFLICT(link_hash,cycle_started_at,stage) DO UPDATE SET
                    result_json=excluded.result_json,updated_at=excluded.updated_at
            """, (link_hash,cycle_key,stage,
                  json.dumps(result,ensure_ascii=False,default=str)))

    def get_backend_test_progress(self, link_hash, cycle_started_at):
        import json
        cycle_key = _db_timestamp(cycle_started_at) if cycle_started_at is not None else "adhoc"
        with self.connect() as conn:
            rows=conn.execute("""
                SELECT stage,result_json FROM backend_test_progress
                WHERE link_hash=? AND cycle_started_at=?
            """,(link_hash,cycle_key)).fetchall()
        output={}
        for row in rows:
            try: output[row["stage"]]=json.loads(row["result_json"])
            except (TypeError,ValueError): pass
        return output

    def clear_backend_test_progress(self, link_hash, cycle_started_at):
        cycle_key = _db_timestamp(cycle_started_at) if cycle_started_at is not None else "adhoc"
        with self.connect() as conn:
            conn.execute("""
                DELETE FROM backend_test_progress WHERE link_hash=? AND cycle_started_at=?
            """,(link_hash,cycle_key))

    def fetch_pending_configs(self, limit=100, status=None, max_age_seconds=None, cycle_started_at=None) -> List[dict]:
        # Outside a refresh cycle, avoid retesting configs checked within
        # the previous hour. Inside a cycle, however, every active config must
        # be tested once regardless of its previous check age; the cycle
        # timestamp prevents duplicate tests when a run resumes after failure.
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        params = []
        age_filter = ""
        cycle_filter = ""
        if cycle_started_at:
            cycle_filter = " AND (l.checked_at IS NULL OR l.checked_at < ?)"
            params.append(_db_timestamp(cycle_started_at))
        else:
            age_filter = " AND (l.checked_at IS NULL OR l.checked_at<=?)"
            params.append(cutoff)
        params.append(max(0, min(int(limit), 100)))
        with self.connect() as conn:
            rows = conn.execute("""
                WITH ranked AS (
                    SELECT link_hash,status,checked_at,
                           ROW_NUMBER() OVER(PARTITION BY link_hash ORDER BY checked_at DESC,id DESC) AS rn
                    FROM config_checks
                ), latest AS (
                    SELECT link_hash,status,checked_at FROM ranked WHERE rn=1
                ), latest_probe AS (
                    SELECT link_hash,speed_status,submitted_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash
                               ORDER BY submitted_at DESC,received_at DESC,id DESC
                           ) AS rn
                    FROM probe_results
                )
                SELECT r.link,r.link_hash,r.protocol,r.channel,r.last_seen,r.message_date,
                       r.last_status,COALESCE(r.fail_streak,0) AS fail_streak,
                       l.checked_at AS last_test_at
                FROM raw_configs r
                LEFT JOIN latest l ON l.link_hash=r.link_hash
                LEFT JOIN latest_probe p ON p.link_hash=r.link_hash AND p.rn=1
                WHERE r.is_active=1
                """ + age_filter + cycle_filter + """
                ORDER BY CASE
                    WHEN UPPER(COALESCE(p.speed_status,''))='PASS' THEN 0
                    WHEN l.checked_at IS NULL OR r.last_status='unknown' THEN 1
                    WHEN l.status='pass' THEN 2
                    WHEN COALESCE(r.fail_streak,0)>=2 AND r.last_status IN('fail','inconclusive','error') THEN 3
                    ELSE 4 END,
                    COALESCE(l.checked_at,'') ASC,r.first_seen ASC,r.id ASC
                LIMIT ?
            """, tuple(params)).fetchall()
            return [{
                "link": row["link"], "link_hash": row["link_hash"],
                "protocol": row["protocol"], "channel": row["channel"],
                "last_seen": row["last_seen"], "message_date": row["message_date"],
                "last_status": row["last_status"], "fail_streak": row["fail_streak"],
                "last_test_at": row["last_test_at"],
            } for row in rows]

    def has_untested_configs(self) -> bool:
        with self.connect() as conn:
            row = conn.execute("""
                SELECT EXISTS(SELECT 1 FROM raw_configs r WHERE r.is_active=1
                    AND NOT EXISTS(SELECT 1 FROM config_checks c WHERE c.link_hash=r.link_hash)
                ) AS pending
            """).fetchone()
            return bool(row["pending"])

    def has_eligible_configs(self) -> bool:
        with self.connect() as conn:
            row = conn.execute("""
                SELECT EXISTS(
                    SELECT 1 FROM raw_configs r
                    LEFT JOIN (
                        SELECT link_hash,MAX(checked_at) AS checked_at
                        FROM config_checks GROUP BY link_hash
                    ) latest ON latest.link_hash=r.link_hash
                    WHERE r.is_active=1 AND (
                        latest.checked_at IS NULL OR latest.checked_at<=
                        strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 hour')
                    )
                ) AS eligible
            """).fetchone()
            return bool(row["eligible"])

    def get_config_stats(self) -> dict:
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT r.last_status AS definitive_status,
                       COALESCE(latest.status,r.last_status,'unknown') AS last_status,
                       r.is_active,COUNT(*) AS total,
                       SUM(CASE WHEN r.published_count>0 THEN 1 ELSE 0 END) AS published
                FROM raw_configs r
                LEFT JOIN config_checks latest
                  ON latest.id=(
                    SELECT c.id FROM config_checks c
                    WHERE c.link_hash=r.link_hash
                    ORDER BY c.checked_at DESC,c.id DESC LIMIT 1
                  )
                GROUP BY definitive_status,last_status,r.is_active
            """).fetchall()
            history_rows = conn.execute("""
                SELECT status,COUNT(*) AS total
                FROM backend_test_history GROUP BY status
            """).fetchall()
            speed_history_rows = conn.execute("""
                SELECT COALESCE(speed_status,'NOT_RECORDED') AS status,COUNT(*) AS total
                FROM backend_test_history GROUP BY speed_status
            """).fetchall()
        stats = {
            "total": 0, "active": 0, "inactive": 0, "published": 0,
            "statuses": {}, "definitive_statuses": {},
            "historical_attempt_statuses": {
                row["status"]: row["total"] for row in history_rows
            },
            "historical_speed_statuses": {
                row["status"]: row["total"] for row in speed_history_rows
            },
        }
        for row in rows:
            status = row["last_status"] or "unknown"
            definitive = row["definitive_status"] or "unknown"
            count = row["total"]
            stats["total"] += count
            stats["active" if row["is_active"] else "inactive"] += count
            stats["published"] += row["published"] or 0
            stats["statuses"][status] = stats["statuses"].get(status, 0) + count
            stats["definitive_statuses"][definitive] = (
                stats["definitive_statuses"].get(definitive, 0) + count
            )
        return stats

    def delete_expired_configs(self, max_age_hours: int = 24) -> int:
        """Deprecated compatibility hook; age/GitHub verdicts never delete configs.

        Config removal is exclusively governed by the latest three mobile Probe
        Proxy Download results. Keep this method as a no-op because older
        scheduler code still calls it during startup.
        """
        with self.connect() as conn:
            total = int(conn.execute(
                "SELECT COUNT(*) AS n FROM raw_configs"
            ).fetchone()["n"])
        print(
            "🧹 age-based config deletion disabled; "
            f"retained={total}; removal requires three latest Probe results "
            "without Proxy Download PASS",
            flush=True,
        )
        return 0

    def mark_config_result(self, link_hash, status, latency_ms=None, details="",
                           probe_latency_ms=None, download_speed_kbps=None,
                           test_duration_ms=None, test_core="sing-box",
                           direct_internet_online=False):
        history_status = str(status or "unknown").strip().lower()
        status = history_status
        # Tooling/runtime errors and cancellations are not proxy verdicts.
        # Keep their original labels in the permanent audit history, but expose
        # them as INCONCLUSIVE to operational ranking and latest-result queries.
        if status in {"error", "cancel"}:
            status = "inconclusive"
        if status not in {"pass", "fail", "inconclusive"}:
            raise ValueError(f"Unsupported config test status: {status}")
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO config_checks(
                    link_hash,status,latency_ms,probe_latency_ms,
                    download_speed_kbps,test_duration_ms,details,checked_at,test_core
                ) VALUES(?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'),?)
            """, (link_hash,status,latency_ms,probe_latency_ms,download_speed_kbps,test_duration_ms,details,test_core))
            if status in {"pass", "fail"}:
                conn.execute("""
                    UPDATE raw_configs SET last_status=?,last_test_core=?,
                        latency_ms=?,probe_latency_ms=?,download_speed_kbps=?,
                        test_duration_ms=?,
                        pass_streak=CASE WHEN ?='pass' THEN pass_streak+1 ELSE 0 END,
                        fail_streak=CASE WHEN ?='pass' THEN 0 ELSE fail_streak+1 END
                    WHERE link_hash=?
                """, (
                    status,test_core,latency_ms,probe_latency_ms,download_speed_kbps,
                    test_duration_ms,status,status,link_hash
                ))
            # Keep every attempt in a non-cascading audit table. This survives
            # config cleanup and supports historical status/speed distributions.
            details_text = str(details or "")
            details_upper = details_text.upper()
            speed_status = next(
                (value for value in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "CANCEL")
                 if f"SPEED={value}" in details_upper),
                None,
            )
            conn.execute("""
                INSERT INTO backend_test_history(
                    link_hash,status,speed_status,latency_ms,probe_latency_ms,
                    download_speed_kbps,test_duration_ms,test_core,details,checked_at
                ) VALUES(?,?,?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            """, (
                link_hash,history_status,speed_status,latency_ms,probe_latency_ms,
                download_speed_kbps,test_duration_ms,test_core,details_text
            ))
            # Keep the operational table bounded to the three latest attempts;
            # the non-cascading backend_test_history remains the audit source.
            conn.execute("""
                DELETE FROM config_checks
                WHERE id IN (
                    SELECT id FROM (
                        SELECT id,ROW_NUMBER() OVER (
                            PARTITION BY link_hash ORDER BY checked_at DESC,id DESC
                        ) AS rn
                        FROM config_checks WHERE link_hash=?
                    ) WHERE rn>3
                )
            """, (link_hash,))

            # Delete immediately only for a definitive Backend proxy failure
            # while the independent direct Internet route is confirmed online.
            # This covers Health FAIL and Health PASS + Proxy Download FAIL.
            # INCONCLUSIVE results and failures during direct-route outages are
            # retained because they cannot prove that the config itself is bad.
            speed_failed = "SPEED=FAIL" in str(details or "").upper()
            if direct_internet_online and (status == "fail" or speed_failed):
                conn.execute(
                    "DELETE FROM raw_configs WHERE link_hash=?",
                    (link_hash,),
                )

    def _seal_missing_config_sha256(self, conn):
        """One-time seal for legacy/external rows inserted before SHA-256 existed."""
        rows = conn.execute(
            "SELECT id,link FROM raw_configs WHERE config_sha256 IS NULL"
        ).fetchall()
        for row in rows:
            conn.execute(
                "UPDATE raw_configs SET config_sha256=? WHERE id=? AND config_sha256 IS NULL",
                (self.sha256_link(row["link"]), row["id"]),
            )

    def get_probe_candidates(self, limit: int = 10) -> List[dict]:
        """Select configs whose latest Backend attempt is PASS and which need a fresh mobile result."""
        with self.connect() as conn:
            self._seal_missing_config_sha256(conn)
            rows = conn.execute("""
                WITH latest_check AS (
                    SELECT link_hash,status,checked_at,test_core,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash ORDER BY checked_at DESC,id DESC
                           ) AS rn
                    FROM config_checks
                    WHERE status IN ('pass','fail')
                ),
                latest_probe AS (
                    SELECT link_hash,submitted_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash ORDER BY submitted_at DESC,received_at DESC,id DESC
                           ) AS rn
                    FROM probe_results
                )
                SELECT r.link,r.link_hash,r.config_sha256,r.protocol,r.download_speed_kbps,
                       c.test_core AS backend_test_core
                FROM raw_configs r
                JOIN latest_check c ON c.link_hash=r.link_hash AND c.rn=1 AND c.status='pass'
                AND c.test_core IN ('hiddify-core','sing-box','xray')
                LEFT JOIN latest_probe p ON p.link_hash=r.link_hash AND p.rn=1
                WHERE r.is_active=1 AND r.last_status='pass'
                  AND c.checked_at>=strftime('%Y-%m-%dT%H:%M:%fZ','now','-24 hours')
                  AND (p.link_hash IS NULL OR p.submitted_at < c.checked_at)
                  AND NOT EXISTS (
                    SELECT 1 FROM probe_jobs j
                    WHERE j.link_hash=r.link_hash
                      AND j.status IN ('pending_publish','queued','claimed')
                  )
                ORDER BY COALESCE(r.download_speed_kbps,0) DESC,
                         r.last_seen DESC,r.id ASC
                LIMIT ?
            """, (max(0,min(int(limit),50)),)).fetchall()
            return [dict(row) for row in rows]

    def save_probe_job(
        self, job_id: str, link_hash: str, issue_number: Optional[int],
        created_at=None, status="queued", config_sha256=None,
    ):
        """Persist a Probe job before publishing its Issue to avoid a claim/result race.

        When importing legacy Issues, their server-created timestamp is used as
        the lower bound. MIN preserves an earlier pre-enqueue timestamp while
        repairing rows that were historically persisted after the Probe result.
        """
        if (
            not job_id or not link_hash
            or (issue_number is not None and int(issue_number) <= 0)
            or status not in {"pending_publish", "queued"}
        ):
            raise ValueError("Probe job identity/status is invalid")
        timestamp = _db_timestamp(created_at) if created_at is not None else None
        with self.connect() as conn:
            config = conn.execute(
                "SELECT config_sha256 FROM raw_configs WHERE link_hash=?", (link_hash,)
            ).fetchone()
            if not config:
                raise ValueError("Probe job references an unknown config hash")
            expected_sha = config["config_sha256"]
            if not expected_sha:
                raise ValueError("Probe job config has no immutable SHA-256 identity")
            if config_sha256 is not None and config_sha256 != expected_sha:
                raise ValueError("CONFIG_INTEGRITY_MISMATCH: Probe job SHA-256 does not match stored config")
            existing = conn.execute(
                "SELECT link_hash,config_sha256,issue_number FROM probe_jobs WHERE job_id=?", (job_id,)
            ).fetchone()
            if existing and (
                existing["link_hash"] != link_hash or
                existing["config_sha256"] not in (None, expected_sha) or
                (issue_number is not None and existing["issue_number"] not in (None, int(issue_number)))
            ):
                raise ValueError("Probe job identity conflicts with the persisted job")
            conn.execute("""
                INSERT INTO probe_jobs(job_id,link_hash,config_sha256,issue_number,status,created_at)
                VALUES(?,?,?,?,?,COALESCE(?,strftime('%Y-%m-%dT%H:%M:%fZ','now')))
                ON CONFLICT(job_id) DO UPDATE SET
                    config_sha256=COALESCE(probe_jobs.config_sha256,excluded.config_sha256),
                    issue_number=COALESCE(probe_jobs.issue_number,excluded.issue_number),
                    created_at=CASE
                        WHEN excluded.created_at < probe_jobs.created_at THEN excluded.created_at
                        ELSE probe_jobs.created_at
                    END,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            """, (
                job_id, link_hash, expected_sha, int(issue_number) if issue_number is not None else None,
                status, timestamp,
            ))

    def activate_probe_job(self, job_id: str):
        """Move a pre-published job to the visible queue without overwriting a claim."""
        with self.connect() as conn:
            conn.execute("""
                UPDATE probe_jobs SET status='queued',
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id=? AND status='pending_publish'
            """, (job_id,))

    def expire_unpublished_probe_jobs(self, max_age_minutes: int = 15) -> int:
        """Release orphaned pre-publish rows left by a crashed enqueue operation."""
        minutes = max(1, int(max_age_minutes))
        with self.connect() as conn:
            cur = conn.execute("""
                UPDATE probe_jobs SET status='error',
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE status='pending_publish'
                  AND created_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now',?)
            """, (f"-{minutes} minutes",))
            return int(cur.rowcount)

    def get_active_probe_jobs(self) -> List[dict]:
        """Return active jobs for GitHub/SQLite reconciliation, including batch siblings."""
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT job_id,link_hash,issue_number,status,created_at,updated_at
                FROM probe_jobs
                WHERE status IN ('pending_publish','queued','claimed')
                ORDER BY created_at ASC,job_id ASC
            """).fetchall()
            return [dict(row) for row in rows]

    def release_orphaned_probe_jobs(self, job_ids, older_than_minutes: int = 120) -> int:
        """Release only explicitly identified jobs whose owning Issue disappeared/closed."""
        ids = sorted({str(value) for value in (job_ids or []) if str(value)})
        if not ids:
            return 0
        minutes = max(1, int(older_than_minutes))
        marks = ",".join("?" for _ in ids)
        with self.connect() as conn:
            cur = conn.execute(f"""
                UPDATE probe_jobs SET status='error',
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id IN ({marks})
                  AND status IN ('pending_publish','queued','claimed')
                  AND updated_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now',?)
            """, (*ids, f"-{minutes} minutes"))
            return int(cur.rowcount)

    def reconcile_probe_job_state(self, job_id: str, status: str, probe_id=None) -> bool:
        """Apply the authoritative GitHub Issue state without retaining stale claim ownership.

        Only active rows are reconciled. A delayed queue/claim scan must never
        downgrade a completed result or resurrect a terminal job.
        """
        if status not in {"queued", "claimed"}:
            raise ValueError(f"Unsupported reconciled Probe job status: {status}")
        with self.connect() as conn:
            cur = conn.execute("""
                UPDATE probe_jobs SET status=?,probe_id=?,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id=? AND status IN ('pending_publish','queued','claimed')
            """, (status, probe_id, job_id))
            return cur.rowcount > 0

    def update_probe_job(self, job_id: str, status: str, probe_id=None, result_json=None):
        if status not in {"pending_publish", "queued", "claimed", "completed", "expired", "error"}:
            raise ValueError(f"Unsupported Probe job status: {status}")
        with self.connect() as conn:
            conn.execute("""
                UPDATE probe_jobs SET status=?,probe_id=COALESCE(?,probe_id),
                    result_json=COALESCE(?,result_json),
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id=?
            """, (status, probe_id, result_json, job_id))

    def save_probe_result(self, job_id: str, link_hash: str, result: dict) -> bool:
        required = ("job_id","link_hash","probe_id","status","health_status","speed_status","submitted_at")
        if not isinstance(result,dict) or any(result.get(key) in (None,"") for key in required):
            raise ValueError("Probe result is missing required identity/status/timestamp fields")
        if result["job_id"] != job_id or result["link_hash"] != link_hash:
            raise ValueError("Probe result identity does not match its queued job")
        schema_version = result.get("schema_version")
        if schema_version not in (1, 2):
            raise ValueError("Unsupported Probe result schema_version")
        if schema_version == 2 and not result.get("config_sha256"):
            raise ValueError("Probe result schema_version 2 requires config_sha256")

        overall = str(result["status"]).upper()
        health = str(result["health_status"]).upper()
        speed = str(result["speed_status"]).upper()
        allowed = {"PASS","FAIL","INCONCLUSIVE"}
        if overall not in allowed:
            raise ValueError("Unsupported overall Probe verdict")
        if health not in allowed | {"SKIPPED"}:
            raise ValueError("Unsupported Health Probe verdict")
        # Health-skipped clients use a Speed-led overall verdict. Clients that
        # report Health preserve it as overall_status, while Speed is independent
        # and may PASS/FAIL/INCONCLUSIVE regardless of the Health result.
        if health == "SKIPPED":
            if speed not in allowed:
                raise ValueError("Unsupported Speed Probe verdict when Health is skipped")
            if overall != speed:
                raise ValueError("Overall Probe verdict must match the Speed verdict when Health is skipped")
        else:
            if speed not in allowed | {"SKIPPED"}:
                raise ValueError("Unsupported Speed Probe verdict")
            if overall != health:
                raise ValueError("Overall Probe verdict must preserve the Health verdict")

        for key in ("speed_kbps","direct_speed_kbps"):
            value=result.get(key)
            if value is not None and (
                isinstance(value,bool) or not isinstance(value,(int,float))
                or not math.isfinite(float(value)) or value < 0
            ):
                raise ValueError(f"Probe result field {key} must be a finite non-negative number or null")

        speed_bytes=result.get("speed_bytes")
        if speed_bytes is not None and (
            isinstance(speed_bytes,bool) or not isinstance(speed_bytes,int) or speed_bytes < 0
        ):
            raise ValueError("Probe result field speed_bytes must be a non-negative integer or null")
        if speed == "PASS" and (speed_bytes is None or speed_bytes <= 0):
            raise ValueError("A passing Probe Speed result must record positive proxy download bytes")
        for key in ("health_ttfb_ms","speed_ttfb_ms","duration_ms"):
            value=result.get(key)
            if value is not None and (
                isinstance(value,bool) or not isinstance(value,int) or value < 0
            ):
                raise ValueError(f"Probe result field {key} must be a non-negative integer or null")

        network=result.get("network")
        if not isinstance(network,dict):
            raise ValueError("Probe result is missing network metadata")

        transport=str(network.get("transport") or "").upper()
        process_bound=network.get("process_bound") is True
        # New Probe builds explicitly attest that the selected Network is
        # validated Internet and NOT_VPN. Accept both Wi-Fi and cellular,
        # without requiring a carrier/PLMN. Keep the former strict IranCell
        # tuple as a backwards-compatible path for already-installed builds.
        if transport in {"WIFI","CELLULAR"} and process_bound:
            if "vpn_bypassed" in network or "internet_validated" in network:
                network_verified=(
                    network.get("vpn_bypassed") is True and
                    network.get("internet_validated") is True
                )
            else:
                network_verified=(
                    transport == "CELLULAR" and str(network.get("plmn")) == "43235"
                )
        else:
            network_verified=False

        # INCONCLUSIVE may describe a lost/unverified route, but it can never
        # authorize publication. PASS/FAIL require a process-bound direct route.
        if overall != "INCONCLUSIVE" and not network_verified:
            raise ValueError(
                "Probe result lacks verified process-bound direct Wi-Fi/cellular "
                "Internet evidence with VPN bypass"
            )

        try:
            submitted=datetime.fromisoformat(str(result["submitted_at"]).replace("Z","+00:00"))
            if submitted.tzinfo is None:
                submitted=submitted.replace(tzinfo=timezone.utc)
            submitted=submitted.astimezone(timezone.utc)
        except (TypeError,ValueError):
            raise ValueError("Probe submitted_at must be a valid ISO-8601 timestamp")
        now=datetime.now(timezone.utc)
        if submitted > now + timedelta(minutes=5):
            raise ValueError("Probe result timestamp is too far in the future")

        with self.connect() as conn:
            exists=conn.execute(
                "SELECT 1 FROM probe_results WHERE job_id=?", (job_id,)
            ).fetchone()
            if exists:
                return False
            job=conn.execute(
                "SELECT link_hash,config_sha256,status,probe_id,created_at FROM probe_jobs WHERE job_id=?",
                (job_id,)
            ).fetchone()
            if not job or job["link_hash"] != link_hash:
                raise ValueError("Probe result does not belong to a persisted job")
            expected_sha = job["config_sha256"]
            supplied_sha = result.get("config_sha256")
            if schema_version == 2 and supplied_sha != expected_sha:
                raise ValueError("CONFIG_INTEGRITY_MISMATCH: Probe result SHA-256 does not match queued config")
            if supplied_sha is not None and supplied_sha != expected_sha:
                raise ValueError("CONFIG_INTEGRITY_MISMATCH: Probe result SHA-256 does not match queued config")
            if job["status"] != "claimed" or job["probe_id"] != result["probe_id"]:
                raise ValueError("Probe result was not submitted by the device holding the job claim")
            created=datetime.fromisoformat(job["created_at"].replace("Z","+00:00"))
            if created.tzinfo is None:
                created=created.replace(tzinfo=timezone.utc)
            if submitted < created.astimezone(timezone.utc):
                raise ValueError("Probe result predates its queued job")
            conn.execute("""
                INSERT INTO probe_results(
                    job_id,link_hash,config_sha256,probe_id,overall_status,health_status,speed_status,
                    speed_kbps,speed_bytes,direct_speed_kbps,health_ttfb_ms,speed_ttfb_ms,
                    duration_ms,failure_reason,network_json,submitted_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,(
                job_id,link_hash,expected_sha,result["probe_id"],overall,health,speed,
                result.get("speed_kbps"),speed_bytes,result.get("direct_speed_kbps"),
                result.get("health_ttfb_ms"),result.get("speed_ttfb_ms"),
                result.get("duration_ms"),result.get("failure_reason"),
                __import__("json").dumps(network,ensure_ascii=False),
                submitted.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            ))
            conn.execute("""
                UPDATE probe_jobs SET status='completed',probe_id=?,result_json=?,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id=?
            """,(result["probe_id"],__import__("json").dumps(result,ensure_ascii=False),job_id))
            # Retain only the three newest mobile Probe results for this config.
            conn.execute("""
                DELETE FROM probe_results
                WHERE id IN (
                    SELECT id FROM (
                        SELECT id, ROW_NUMBER() OVER (
                            PARTITION BY link_hash
                            ORDER BY submitted_at DESC,received_at DESC,id DESC
                        ) AS rn
                        FROM probe_results WHERE link_hash=?
                    ) WHERE rn>3
                )
            """, (link_hash,))

            # Delete only after three Probe results exist and none reports a
            # successful Proxy Download. A single PASS in that window keeps it.
            recent_probe = conn.execute("""
                SELECT speed_status
                FROM probe_results
                WHERE link_hash=?
                ORDER BY submitted_at DESC,received_at DESC,id DESC
                LIMIT 3
            """, (link_hash,)).fetchall()
            if len(recent_probe) == 3 and not any(
                row["speed_status"] == "PASS" for row in recent_probe
            ):
                # ON DELETE CASCADE removes all dependent checks, jobs and results.
                conn.execute("DELETE FROM raw_configs WHERE link_hash=?", (link_hash,))
            return True

    def cleanup_retained_history(self, max_age_hours: int = 24) -> dict:
        """Bound test history and remove terminal operation rows older than the TTL.

        This data-only cleanup does not alter tables, columns, indexes,
        constraints, or migration versions. Active Probe jobs are preserved.
        """
        hours = max(1, int(max_age_hours))
        with self.connect() as conn:
            checks = conn.execute("""
                DELETE FROM config_checks
                WHERE id IN (
                    SELECT id FROM (
                        SELECT id, ROW_NUMBER() OVER (
                            PARTITION BY link_hash ORDER BY checked_at DESC,id DESC
                        ) AS rn
                        FROM config_checks
                    ) WHERE rn>3
                )
            """).rowcount
            probes = conn.execute("""
                DELETE FROM probe_results
                WHERE id IN (
                    SELECT id FROM (
                        SELECT id, ROW_NUMBER() OVER (
                            PARTITION BY link_hash
                            ORDER BY submitted_at DESC,received_at DESC,id DESC
                        ) AS rn
                        FROM probe_results
                    ) WHERE rn>3
                )
            """).rowcount
            jobs = conn.execute("""
                DELETE FROM probe_jobs
                WHERE status IN ('completed','expired','error')
                  AND datetime(updated_at) < datetime('now', ?)
            """, (f"-{hours} hours",)).rowcount
        summary = {
            "github_test_rows_pruned": int(checks),
            "probe_test_rows_pruned": int(probes),
            "terminal_operation_rows_deleted": int(jobs),
            "operation_retention_hours": hours,
            "test_history_per_config": 3,
        }
        print("🧹 retention cleanup: " + __import__("json").dumps(summary, ensure_ascii=False), flush=True)
        return summary

    def has_probe_result(self, job_id: str, link_hash: str, probe_id: str) -> bool:
        """Return whether an identical result was already committed for this job.

        Probe batch synchronization is retried from GitHub comments. This
        identity check makes a previously committed row count as accepted on
        retry without allowing a conflicting result to be silently treated as
        idempotent.
        """
        with self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM probe_results WHERE job_id=? AND link_hash=? AND probe_id=?",
                (job_id, link_hash, probe_id),
            ).fetchone()
            return row is not None

    def get_probe_result_count(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM probe_results").fetchone()
            return int(row["n"])

    def get_publish_candidates(self, limit: int = 50) -> List[str]:
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT r.link FROM raw_configs r
                WHERE r.is_active=1 AND r.last_status='pass' AND r.last_test_core IN ('hiddify-core','sing-box','xray')
                  AND EXISTS(
                    SELECT 1 FROM config_checks c
                    WHERE c.link_hash=r.link_hash AND c.status='pass'
                      AND (r.last_published_at IS NULL OR c.checked_at>r.last_published_at)
                  )
                ORDER BY COALESCE(r.download_speed_kbps,0) DESC,
                         COALESCE(r.probe_latency_ms,999999) ASC,
                         r.pass_streak DESC,r.last_seen DESC
                LIMIT ?
            """, (max(0,int(limit)),)).fetchall()
            return [row["link"] for row in rows]

    def mark_configs_published(self, links: List[str]):
        if not links:
            return
        hashes = [self.hash_link(link) for link in links]
        marks = ",".join("?" for _ in hashes)
        with self.connect() as conn:
            conn.execute(f"""
                UPDATE raw_configs SET last_published_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                    published_count=published_count+1
                WHERE link_hash IN ({marks})
            """, hashes)

    def archive_failed(self):
        """Remove configs with three latest Probe results lacking Proxy Download PASS."""
        with self.connect() as conn:
            conn.execute("""
                WITH recent AS (
                    SELECT link_hash,speed_status,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash
                               ORDER BY submitted_at DESC,received_at DESC,id DESC
                           ) AS rn
                    FROM probe_results
                )
                DELETE FROM raw_configs
                WHERE link_hash IN (
                    SELECT link_hash FROM recent
                    WHERE rn<=3
                    GROUP BY link_hash
                    HAVING COUNT(*)=3 AND
                           SUM(CASE WHEN speed_status='PASS' THEN 1 ELSE 0 END)=0
                )
            """)

    def clean_duplicate_links(self):
        # link_hash and link are unique in the SQLite schema; this is retained
        # as a compatibility method for the existing maintenance workflow.
        with self.connect() as conn:
            conn.execute("""
                DELETE FROM raw_configs
                WHERE id NOT IN (SELECT MIN(id) FROM raw_configs GROUP BY link_hash)
            """)


    def get_ranked_subscription_configs(self, limit: Optional[int] = None) -> List[str]:
        """Return configs whose latest Probe and latest Backend results both meet publication policy.

        Every Probe requirement is checked against the same newest row:
        Speed PASS, positive proxy download bytes, proxy speed strictly above
        40 KB/s, at least 512 KiB transferred, and age <=24 hours. Health is diagnostic only;
        Health may fail while Speed passes independently. The newest Backend check must
        independently be PASS and age <=24 hours. Direct-network diagnostic
        speed is never used for publication.
        The optional limit parameter is accepted for older callers but ignored:
        publication is intentionally unbounded.
        """
        with self.connect() as conn:
            self._seal_missing_config_sha256(conn)
            rows = conn.execute("""
                WITH ranked_probe AS (
                    SELECT link_hash,speed_kbps,speed_bytes,speed_status,
                           health_status,submitted_at,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash
                               ORDER BY submitted_at DESC,received_at DESC,id DESC
                           ) AS rn
                    FROM probe_results
                ),
                latest_probe AS (
                    SELECT link_hash,speed_kbps,speed_bytes,speed_status,
                           health_status,submitted_at
                    FROM ranked_probe WHERE rn=1
                ),
                ranked_backend AS (
                    SELECT link_hash,status,checked_at,test_core,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash ORDER BY checked_at DESC,id DESC
                           ) AS rn
                    FROM config_checks
                ),
                latest_backend AS (
                    SELECT link_hash,status,checked_at,test_core
                    FROM ranked_backend WHERE rn=1
                )
                SELECT r.link,r.config_sha256
                FROM raw_configs r
                JOIN latest_probe p ON p.link_hash=r.link_hash
                JOIN latest_backend b ON b.link_hash=r.link_hash
                WHERE r.is_active=1
                  AND r.last_status='pass'
                  AND b.status='pass'
                  AND b.test_core IN ('hiddify-core','sing-box','xray')
                  AND b.checked_at > strftime('%Y-%m-%dT%H:%M:%fZ','now','-24 hours')
                  AND p.submitted_at > strftime('%Y-%m-%dT%H:%M:%fZ','now','-24 hours')
                  AND p.speed_status='PASS'
                  AND p.speed_bytes >= 524288
                  AND p.speed_kbps > 40
                ORDER BY p.speed_kbps DESC,r.id ASC
            """).fetchall()
            valid_links = []
            for row in rows:
                link = row["link"]
                expected_sha = row["config_sha256"]
                if not expected_sha or self.sha256_link(link) != expected_sha:
                    print("CONFIG_INTEGRITY_MISMATCH: refusing to publish stored config", flush=True)
                    continue
                valid_links.append(link)
            return valid_links

    def get_scheduler_state(self) -> dict:
        with self.connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scheduler_state(
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    last_run_started_at TEXT,
                    last_test_finished_at TEXT,
                    next_run_at TEXT,
                    run_status TEXT NOT NULL DEFAULT 'idle'
                )
            """)
            row = conn.execute("SELECT * FROM scheduler_state WHERE id=1").fetchone()
            return dict(row) if row else {
                "id": 1,
                "last_run_started_at": None,
                "last_test_finished_at": None,
                "next_run_at": None,
                "run_status": "idle",
            }

    def scheduler_is_due(self) -> bool:
        state = self.get_scheduler_state()
        if state["run_status"] == "running":
            return False
        if not state["next_run_at"]:
            return True
        with self.connect() as conn:
            row = conn.execute(
                "SELECT datetime(?)<=datetime('now') AS due",
                (state["next_run_at"],),
            ).fetchone()
            return bool(row["due"])

    def try_mark_run_started(
        self, force: bool = False, request_created_at: Optional[str] = None
    ) -> bool:
        """Atomically acquire the single-run lease.

        A forced Probe request bypasses cooldown, but never an active lease.
        If another cycle finished after the request was created, that cycle
        already satisfied the request and this delayed workflow must not rerun it.
        """
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT run_status,next_run_at,last_test_finished_at "
                "FROM scheduler_state WHERE id=1"
            ).fetchone()
            if row and row["run_status"] == "running":
                conn.rollback()
                return False
            if row and request_created_at and row["last_test_finished_at"]:
                try:
                    completed_at = datetime.fromisoformat(
                        row["last_test_finished_at"].replace("Z", "+00:00")
                    )
                    requested_at = datetime.fromisoformat(
                        str(request_created_at).replace("Z", "+00:00")
                    )
                    if completed_at.tzinfo is None:
                        completed_at = completed_at.replace(tzinfo=timezone.utc)
                    if requested_at.tzinfo is None:
                        requested_at = requested_at.replace(tzinfo=timezone.utc)
                    if completed_at >= requested_at:
                        conn.rollback()
                        return False
                except (TypeError, ValueError):
                    # An invalid/unrecognized timestamp must not suppress a
                    # legitimate forced request; the lease remains authoritative.
                    pass
            if row and row["next_run_at"] and not force:
                due = conn.execute(
                    "SELECT datetime(?)<=datetime('now') AS due",
                    (row["next_run_at"],),
                ).fetchone()
                if not due["due"]:
                    conn.rollback()
                    return False
            conn.execute("""
                INSERT INTO scheduler_state(id,last_run_started_at,run_status,github_run_id)
                VALUES(1,strftime('%Y-%m-%dT%H:%M:%fZ','now'),'running',?)
                ON CONFLICT(id) DO UPDATE SET
                    last_run_started_at=excluded.last_run_started_at,
                    run_status='running',
                    github_run_id=excluded.github_run_id
            """, (os.getenv("GITHUB_RUN_ID") or None,))
            conn.commit()
            return True

    def mark_run_started(self):
        """Compatibility wrapper; new scheduled entrypoints use the atomic claim."""
        if not self.try_mark_run_started(force=True):
            raise RuntimeError("A backend operation is already running")

    def mark_run_finished(self, success: bool = True):
        status = "completed" if success else "failed"
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO scheduler_state(
                    id,last_test_finished_at,next_run_at,run_status
                ) VALUES(
                    1,
                    strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                    strftime('%Y-%m-%dT%H:%M:%fZ','now','+1 hour'),
                    ?
                )
                ON CONFLICT(id) DO UPDATE SET
                    last_test_finished_at=excluded.last_test_finished_at,
                    next_run_at=excluded.next_run_at,
                    run_status=excluded.run_status,
                    github_run_id=NULL
            """, (status,))

    def recover_interrupted_run(self):
        """A new serialized workflow can only see 'running' after a prior runner died."""
        with self.connect() as conn:
            conn.execute("""
                UPDATE scheduler_state
                SET run_status='failed',
                    github_run_id=NULL,
                    last_test_finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                    next_run_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','+1 hour')
                WHERE id=1 AND run_status='running'
            """)

    def checkpoint(self):
        """Checkpoint WAL and compact substantial free-page growth when safe."""
        if self.db_path == ":memory:":
            return
        db_file = Path(self.db_path)
        conn = sqlite3.connect(self.db_path, timeout=60)
        try:
            conn.execute("PRAGMA busy_timeout=60000")
            checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint and int(checkpoint[0]) != 0:
                raise RuntimeError(
                    "SQLite WAL checkpoint remained busy; refusing to persist an incomplete database snapshot"
                )

            page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
            free_pages = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
            free_bytes = free_pages * page_size
            database_bytes = page_count * page_size

            # Avoid rewriting small databases or running VACUUM for trivial
            # fragmentation. Require >=16 MiB and >=20% reclaimable pages.
            should_vacuum = (
                free_bytes >= 16 * 1024 * 1024
                and page_count > 0
                and free_pages / page_count >= 0.20
            )
            if should_vacuum:
                available_bytes = shutil.disk_usage(db_file.parent).free
                required_bytes = max(64 * 1024 * 1024, database_bytes * 2)
                if available_bytes >= required_bytes:
                    conn.execute("VACUUM")
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    final_size = db_file.stat().st_size if db_file.exists() else 0
                    print(
                        "SQLite maintenance: VACUUM completed "
                        f"before_bytes={database_bytes} free_bytes={free_bytes} "
                        f"after_bytes={final_size}",
                        flush=True,
                    )
                else:
                    print(
                        "SQLite maintenance: VACUUM skipped; insufficient free space "
                        f"available={available_bytes} required={required_bytes}",
                        flush=True,
                    )
            else:
                print(
                    "SQLite maintenance: VACUUM not needed "
                    f"database_bytes={database_bytes} free_bytes={free_bytes}",
                    flush=True,
                )
        finally:
            conn.close()
