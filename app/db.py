import hashlib
import math
import sqlite3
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
                ]:
                    self._add_column(cur, "config_checks", name, declaration)
                # Normalize legacy infrastructure errors into the tri-state model.
                cur.execute("UPDATE config_checks SET status='inconclusive' WHERE status='error'")
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS probe_jobs (
                        job_id TEXT PRIMARY KEY,
                        link_hash TEXT NOT NULL REFERENCES raw_configs(link_hash) ON DELETE CASCADE,
                        issue_number INTEGER UNIQUE,
                        status TEXT NOT NULL DEFAULT 'queued',
                        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        probe_id TEXT,
                        result_json TEXT
                    )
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
                        probe_id TEXT NOT NULL,
                        overall_status TEXT NOT NULL,
                        health_status TEXT,
                        speed_status TEXT,
                        speed_kbps REAL,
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
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_probe_results_link_time
                    ON probe_results(link_hash, received_at DESC)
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
                        run_status TEXT NOT NULL DEFAULT 'idle'
                    )
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_raw_configs_active_status ON raw_configs(is_active, last_status, last_seen DESC)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_raw_configs_fail_streak ON raw_configs(fail_streak, is_active)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_checks_link_time ON config_checks(link_hash, checked_at DESC, id DESC)")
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
                cur.execute("""
                    WITH recent AS (
                        SELECT link_hash,status,
                               ROW_NUMBER() OVER (
                                   PARTITION BY link_hash ORDER BY checked_at DESC,id DESC
                               ) AS rn
                        FROM config_checks
                    )
                    DELETE FROM raw_configs
                    WHERE link_hash IN (
                        SELECT link_hash FROM recent
                        WHERE rn<=?
                        GROUP BY link_hash
                        HAVING COUNT(*)=? AND
                               SUM(CASE WHEN status='pass' THEN 1 ELSE 0 END)=0
                    )
                """, (self.settings.max_fail_streak, self.settings.max_fail_streak))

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
        return hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()

    def _upsert_config_cursor(self, cur, link, protocol, channel, message_id, message_date):
        link_hash = self.hash_link(link)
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
                link,link_hash,dedup_hash,protocol,channel,message_id,message_date,
                first_seen,last_seen,last_status,pass_streak,fail_streak,is_active
            ) VALUES(?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                     strftime('%Y-%m-%dT%H:%M:%fZ','now'),'unknown',0,0,1)
            ON CONFLICT(link_hash) DO UPDATE SET
                protocol=excluded.protocol,channel=excluded.channel,
                message_id=excluded.message_id,message_date=excluded.message_date,
                last_seen=strftime('%Y-%m-%dT%H:%M:%fZ','now'),is_active=1,
                dedup_hash=COALESCE(raw_configs.dedup_hash,excluded.dedup_hash)
        """, (link, link_hash, dedup_hash, protocol, channel, message_id,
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

    def fetch_pending_configs(self, limit=100, status=None, max_age_seconds=None, cycle_started_at=None) -> List[dict]:
        # A config must not be retested more than once per hour. During an
        # unfinished refresh cycle, only configs not yet tested in that cycle
        # are eligible; this prevents old PASS rows from starving newly
        # ingested configs and keeps ingestion paused until the cycle drains.
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        params = [cutoff]
        cycle_filter = ""
        if cycle_started_at:
            cycle_filter = " AND (l.checked_at IS NULL OR l.checked_at < ?)"
            params.append(_db_timestamp(cycle_started_at))
        params.append(max(0, min(int(limit), 100)))
        with self.connect() as conn:
            rows = conn.execute("""
                WITH ranked AS (
                    SELECT link_hash,status,checked_at,
                           ROW_NUMBER() OVER(PARTITION BY link_hash ORDER BY checked_at DESC,id DESC) AS rn
                    FROM config_checks
                ), latest AS (
                    SELECT link_hash,status,checked_at FROM ranked WHERE rn=1
                )
                SELECT r.link,r.link_hash,r.protocol,r.channel,r.last_seen,r.message_date,
                       r.last_status,COALESCE(r.fail_streak,0) AS fail_streak,
                       l.checked_at AS last_test_at
                FROM raw_configs r LEFT JOIN latest l ON l.link_hash=r.link_hash
                WHERE r.is_active=1 AND (l.checked_at IS NULL OR l.checked_at<=?)
                """ + cycle_filter + """
                ORDER BY CASE
                    WHEN l.checked_at IS NULL OR r.last_status='unknown' THEN 1
                    WHEN COALESCE(r.fail_streak,0)>=2 AND r.last_status IN('fail','inconclusive','error') THEN 2
                    WHEN r.last_status IN('fail','inconclusive','error') THEN 3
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
        stats = {
            "total": 0, "active": 0, "inactive": 0, "published": 0,
            "statuses": {}, "definitive_statuses": {},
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
        modifier = f"-{max(0, int(max_age_hours))} hours"
        with self.connect() as conn:
            ids = [row["id"] for row in conn.execute("""
                SELECT r.id FROM raw_configs r
                WHERE (r.last_status='unknown' AND datetime(r.first_seen)<datetime('now',?))
                   OR (r.last_status='fail' AND (
                       SELECT MAX(c.checked_at) FROM config_checks c
                       WHERE c.link_hash=r.link_hash
                   ) IS NOT NULL AND datetime((
                       SELECT MAX(c.checked_at) FROM config_checks c
                       WHERE c.link_hash=r.link_hash
                   ))<datetime('now',?))
                ORDER BY r.id
            """, (modifier, modifier)).fetchall()]
            if not ids:
                print("🧹 cleanup: no configs eligible for deletion")
                return 0
            batch_size = max(1, math.ceil(len(ids) / 10))
            deleted = 0
            for offset in range(0, len(ids), batch_size):
                batch = ids[offset:offset + batch_size]
                marks = ",".join("?" for _ in batch)
                cur = conn.execute(f"DELETE FROM raw_configs WHERE id IN ({marks})", batch)
                deleted += cur.rowcount
                conn.commit()
                print(f"🧹 cleanup progress: deleted {deleted}/{len(ids)}")
            return deleted

    def mark_config_result(self, link_hash, status, latency_ms=None, details="",
                           probe_latency_ms=None, download_speed_kbps=None,
                           test_duration_ms=None, test_core="xray"):
        # Legacy infrastructure "error" is normalized into the tri-state model.
        if status == "error":
            status = "inconclusive"
        if status not in {"pass", "fail", "inconclusive"}:
            raise ValueError(f"Unsupported config test status: {status}")
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO config_checks(
                    link_hash,status,latency_ms,probe_latency_ms,
                    download_speed_kbps,test_duration_ms,details,checked_at
                ) VALUES(?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            """, (link_hash,status,latency_ms,probe_latency_ms,download_speed_kbps,test_duration_ms,details))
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
            # Delete only when the latest N recorded attempts contain no PASS.
            # INCONCLUSIVE counts as an attempt in this rolling window, but it
            # never increments the FAIL streak or overwrites the last verdict.
            window = max(1, int(self.settings.max_fail_streak))
            recent = conn.execute(
                "SELECT status FROM config_checks WHERE link_hash=? "
                "ORDER BY checked_at DESC,id DESC LIMIT ?",
                (link_hash, window),
            ).fetchall()
            if len(recent) == window and not any(row["status"] == "pass" for row in recent):
                conn.execute("DELETE FROM raw_configs WHERE link_hash=?", (link_hash,))
            # INCONCLUSIVE remains in immutable config_checks history and does
            # not overwrite a definitive PASS/FAIL, its metrics, or either streak.

    def get_probe_candidates(self, limit: int = 10) -> List[dict]:
        """Select Xray-PASS configs not yet sent to a mobile Probe."""
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT r.link, r.link_hash, r.protocol, r.download_speed_kbps
                FROM raw_configs r
                WHERE r.is_active=1 AND r.last_status='pass' AND r.last_test_core='xray'
                  AND NOT EXISTS (
                    SELECT 1 FROM probe_jobs j
                    WHERE j.link_hash=r.link_hash
                      AND j.status IN ('queued','claimed','completed')
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM probe_results p
                    WHERE p.link_hash=r.link_hash
                  )
                ORDER BY COALESCE(r.download_speed_kbps,0) DESC,
                         r.last_seen DESC, r.id ASC
                LIMIT ?
            """, (max(0, min(int(limit), 50)),)).fetchall()
            return [dict(row) for row in rows]

    def save_probe_job(self, job_id: str, link_hash: str, issue_number: int):
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO probe_jobs(job_id,link_hash,issue_number,status)
                VALUES(?,?,?,'queued')
                ON CONFLICT(job_id) DO UPDATE SET
                    issue_number=excluded.issue_number,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            """, (job_id, link_hash, int(issue_number)))

    def update_probe_job(self, job_id: str, status: str, probe_id=None, result_json=None):
        if status not in {"queued", "claimed", "completed", "expired", "error"}:
            raise ValueError(f"Unsupported Probe job status: {status}")
        with self.connect() as conn:
            conn.execute("""
                UPDATE probe_jobs SET status=?,probe_id=COALESCE(?,probe_id),
                    result_json=COALESCE(?,result_json),
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id=?
            """, (status, probe_id, result_json, job_id))

    def save_probe_result(self, job_id: str, link_hash: str, result: dict) -> bool:
        required = ("probe_id", "status", "health_status", "speed_status", "submitted_at")
        if any(not result.get(key) for key in required):
            raise ValueError("Probe result is missing required identity/status/timestamp fields")

        overall = str(result["status"]).upper()
        health = str(result["health_status"]).upper()
        speed = str(result["speed_status"]).upper()
        if overall not in {"PASS", "FAIL", "INCONCLUSIVE"}:
            raise ValueError(f"Unsupported overall Probe verdict: {overall}")
        if health not in {"PASS", "FAIL", "INCONCLUSIVE"}:
            raise ValueError(f"Unsupported Health verdict: {health}")
        if speed not in {"PASS", "FAIL", "INCONCLUSIVE", "SKIPPED"}:
            raise ValueError(f"Unsupported Speed verdict: {speed}")

        expected_overall = health
        if overall != expected_overall:
            raise ValueError(
                "Overall Probe verdict must preserve the Health verdict; "
                "a Speed failure/timeout must not erase a confirmed Health PASS"
            )
        if health == "PASS" and speed == "SKIPPED":
            raise ValueError("Speed must be PASS/FAIL/INCONCLUSIVE after Health PASS")
        if health != "PASS" and speed != "SKIPPED":
            raise ValueError("Speed must be SKIPPED when Health did not PASS")

        for key in ("speed_kbps", "direct_speed_kbps"):
            value = result.get(key)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, (int, float))
                or value < 0
            ):
                raise ValueError(f"Probe result field {key} must be a non-negative number or null")

        with self.connect() as conn:
            exists = conn.execute(
                "SELECT 1 FROM probe_results WHERE job_id=?", (job_id,)
            ).fetchone()
            if exists:
                return False
            conn.execute("""
                INSERT INTO probe_results(
                    job_id,link_hash,probe_id,overall_status,health_status,speed_status,
                    speed_kbps,direct_speed_kbps,health_ttfb_ms,speed_ttfb_ms,
                    duration_ms,failure_reason,network_json,submitted_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                job_id, link_hash, result["probe_id"], result["status"],
                result.get("health_status"), result.get("speed_status"),
                result.get("speed_kbps"), result.get("direct_speed_kbps"),
                result.get("health_ttfb_ms"), result.get("speed_ttfb_ms"),
                result.get("duration_ms"), result.get("failure_reason"),
                __import__("json").dumps(result.get("network", {}), ensure_ascii=False),
                result["submitted_at"],
            ))
            conn.execute("""
                UPDATE probe_jobs SET status='completed',probe_id=?,result_json=?,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE job_id=?
            """, (
                result["probe_id"],
                __import__("json").dumps(result, ensure_ascii=False),
                job_id,
            ))
            return True

    def get_probe_result_count(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM probe_results").fetchone()
            return int(row["n"])

    def get_publish_candidates(self, limit: int = 50) -> List[str]:
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT r.link FROM raw_configs r
                WHERE r.is_active=1 AND r.last_status='pass' AND r.last_test_core='xray'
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
        window = max(1, int(self.settings.max_fail_streak))
        with self.connect() as conn:
            conn.execute("""
                WITH recent AS (
                    SELECT link_hash,status,
                           ROW_NUMBER() OVER (
                               PARTITION BY link_hash ORDER BY checked_at DESC,id DESC
                           ) AS rn
                    FROM config_checks
                )
                DELETE FROM raw_configs
                WHERE link_hash IN (
                    SELECT link_hash FROM recent
                    WHERE rn<=?
                    GROUP BY link_hash
                    HAVING COUNT(*)=? AND
                           SUM(CASE WHEN status='pass' THEN 1 ELSE 0 END)=0
                )
            """, (window, window))

    def clean_duplicate_links(self):
        # link_hash and link are unique in the SQLite schema; this is retained
        # as a compatibility method for the existing maintenance workflow.
        with self.connect() as conn:
            conn.execute("""
                DELETE FROM raw_configs
                WHERE id NOT IN (SELECT MIN(id) FROM raw_configs GROUP BY link_hash)
            """)


    def get_ranked_subscription_configs(self, limit: int = 500) -> List[str]:
        """Return the complete currently healthy pool, ranked by measured quality."""
        with self.connect() as conn:
            rows = conn.execute("""
                SELECT r.link
                FROM raw_configs r
                WHERE r.is_active=1 AND r.last_status='pass' AND r.last_test_core='xray'
                  AND EXISTS(
                    SELECT 1 FROM config_checks c
                    WHERE c.link_hash=r.link_hash AND c.status='pass'
                  )
                ORDER BY
                    COALESCE(r.download_speed_kbps,0) DESC,
                    COALESCE(r.probe_latency_ms,999999) ASC,
                    r.pass_streak DESC,
                    r.last_seen DESC,
                    r.id ASC
                LIMIT ?
            """, (max(0, int(limit)),)).fetchall()
            return [row["link"] for row in rows]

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

    def try_mark_run_started(self, force: bool = False) -> bool:
        """Atomically acquire the single-run scheduler lease.

        BEGIN IMMEDIATE serializes competing schedulers before they inspect or
        update scheduler_state. A forced run may bypass cooldown, never an
        already-running operation.
        """
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT run_status,next_run_at FROM scheduler_state WHERE id=1"
            ).fetchone()
            if row and row["run_status"] == "running":
                conn.rollback()
                return False
            if row and row["next_run_at"] and not force:
                due = conn.execute(
                    "SELECT datetime(?)<=datetime('now') AS due",
                    (row["next_run_at"],),
                ).fetchone()
                if not due["due"]:
                    conn.rollback()
                    return False
            conn.execute("""
                INSERT INTO scheduler_state(id,last_run_started_at,run_status)
                VALUES(1,strftime('%Y-%m-%dT%H:%M:%fZ','now'),'running')
                ON CONFLICT(id) DO UPDATE SET
                    last_run_started_at=excluded.last_run_started_at,
                    run_status='running'
            """)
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
                    run_status=excluded.run_status
            """, (status,))

    def recover_interrupted_run(self):
        """A new serialized workflow can only see 'running' after a prior runner died."""
        with self.connect() as conn:
            conn.execute("""
                UPDATE scheduler_state
                SET run_status='failed',
                    last_test_finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                    next_run_at=strftime('%Y-%m-%dT%H:%M:%fZ','now','+1 hour')
                WHERE id=1 AND run_status='running'
            """)

    def checkpoint(self):
        """Fold the WAL into the main database before Git checkpoint/commit."""
        if self.db_path == ":memory:":
            return
        conn = sqlite3.connect(self.db_path, timeout=60)
        try:
            conn.execute("PRAGMA busy_timeout=60000")
            checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint and int(checkpoint[0]) != 0:
                raise RuntimeError(
                    "SQLite WAL checkpoint remained busy; refusing to persist an incomplete database snapshot"
                )
        finally:
            conn.close()
