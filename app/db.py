import hashlib

import math

from typing import Iterable, List, Optional, Tuple



import psycopg2




from app.config import Settings
from app.deduplicator import calculate_dedup_hash





class Database:

    def __init__(self, settings: Settings):

        self.settings = settings



    def connect(self):

        return psycopg2.connect(**self.settings.postgres_dsn)



    def init_schema(self):

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    CREATE TABLE IF NOT EXISTS channel_state (

                        channel TEXT PRIMARY KEY,

                        last_msg_id BIGINT NOT NULL DEFAULT 0,

                        last_msg_date TIMESTAMPTZ,

                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()

                    );

                    """

                )

                cur.execute(

                    """

                    CREATE TABLE IF NOT EXISTS raw_configs (

                        id BIGSERIAL PRIMARY KEY,

                        link TEXT NOT NULL,

                        link_hash TEXT NOT NULL UNIQUE,
                        dedup_hash TEXT,

                        protocol TEXT NOT NULL,

                        channel TEXT NOT NULL,

                        message_id BIGINT,

                        message_date TIMESTAMPTZ,

                        first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),

                        last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),

                        last_status TEXT NOT NULL DEFAULT 'unknown',

                        pass_streak INT NOT NULL DEFAULT 0,

                        fail_streak INT NOT NULL DEFAULT 0,

                        latency_ms INT,

                        probe_latency_ms INT,

                        download_speed_kbps DOUBLE PRECISION,

                        test_duration_ms INT,

                        is_active BOOLEAN NOT NULL DEFAULT TRUE,

                        published_count INT NOT NULL DEFAULT 0,

                        last_published_at TIMESTAMPTZ,

                        UNIQUE (link)

                    );

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE channel_state

                    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW();

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW();

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS last_status TEXT NOT NULL DEFAULT 'unknown';

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS pass_streak INT NOT NULL DEFAULT 0;

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS fail_streak INT NOT NULL DEFAULT 0;

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;

                    """

                )

                cur.execute(

                    """

                    ALTER TABLE raw_configs

                    ADD COLUMN IF NOT EXISTS published_count INT NOT NULL DEFAULT 0;

                    """

                )

                cur.execute(

                    "ALTER TABLE raw_configs ADD COLUMN IF NOT EXISTS latency_ms INT;"

                )

                cur.execute(

                    "ALTER TABLE raw_configs ADD COLUMN IF NOT EXISTS probe_latency_ms INT;"

                )

                cur.execute(

                    "ALTER TABLE raw_configs ADD COLUMN IF NOT EXISTS download_speed_kbps DOUBLE PRECISION;"

                )

                cur.execute(

                    "ALTER TABLE raw_configs ADD COLUMN IF NOT EXISTS test_duration_ms INT;"

                )

                cur.execute(

                    "ALTER TABLE raw_configs ADD COLUMN IF NOT EXISTS last_published_at TIMESTAMPTZ;"

                )

                cur.execute(

                    "DELETE FROM raw_configs WHERE last_status = 'blocked' AND fail_streak >= %s",

                    (self.settings.max_fail_streak,),

                )

                cur.execute("UPDATE raw_configs SET is_active = TRUE;")

                cur.execute(

                    """

                    CREATE TABLE IF NOT EXISTS config_checks (

                        id BIGSERIAL PRIMARY KEY,

                        link_hash TEXT NOT NULL REFERENCES raw_configs(link_hash) ON DELETE CASCADE,

                        status TEXT NOT NULL,

                        latency_ms INT,

                        probe_latency_ms INT,

                        download_speed_kbps DOUBLE PRECISION,

                        test_duration_ms INT,

                        details TEXT,

                        checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()

                    );

                    """

                )

                # Preserve result labels; the streak counts every non-PASS outcome.

                cur.execute("ALTER TABLE config_checks ADD COLUMN IF NOT EXISTS probe_latency_ms INT;")

                cur.execute("ALTER TABLE config_checks ADD COLUMN IF NOT EXISTS download_speed_kbps DOUBLE PRECISION;")

                cur.execute("ALTER TABLE config_checks ADD COLUMN IF NOT EXISTS test_duration_ms INT;")

                cur.execute(

                    """

                    WITH latest_pass AS (
                        SELECT DISTINCT ON (link_hash) link_hash, checked_at, id
                        FROM config_checks
                        WHERE status = 'pass'
                        ORDER BY link_hash, checked_at DESC, id DESC
                    ), non_pass_streaks AS (
                        SELECT r.link_hash, COUNT(c.id)::INT AS fail_streak
                        FROM raw_configs r
                        LEFT JOIN latest_pass p ON p.link_hash = r.link_hash
                        LEFT JOIN config_checks c
                            ON c.link_hash = r.link_hash
                           AND c.status <> 'pass'
                           AND (c.checked_at, c.id) > COALESCE((p.checked_at, p.id), ('-infinity'::timestamptz, 0))
                        GROUP BY r.link_hash
                    ), latest_check AS (
                        SELECT DISTINCT ON (link_hash) link_hash, status
                        FROM config_checks
                        ORDER BY link_hash, checked_at DESC, id DESC
                    )
                    UPDATE raw_configs r
                    SET last_status = COALESCE(l.status, 'unknown'),
                        fail_streak = s.fail_streak,
                        pass_streak = 0,
                        is_active = true
                    FROM non_pass_streaks s
                    LEFT JOIN latest_check l ON l.link_hash = s.link_hash
                    WHERE r.link_hash = s.link_hash
                    """
                )
                cur.execute(

                    "DELETE FROM raw_configs WHERE fail_streak >= %s",

                    (self.settings.max_fail_streak,),

                )

                cur.execute(

                    "CREATE INDEX IF NOT EXISTS idx_raw_configs_active_status ON raw_configs(is_active, last_status, last_seen DESC);"

                )

                cur.execute(

                    "CREATE INDEX IF NOT EXISTS idx_raw_configs_fail_streak ON raw_configs(fail_streak, is_active);"

                )



    def ensure_dedup_schema(self):
        """
        Add the semantic-dedup column without running init_schema().

        This migration is intentionally isolated because init_schema() also
        contains pre-existing cleanup DELETE statements.
        """
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "ALTER TABLE raw_configs ADD COLUMN IF NOT EXISTS dedup_hash TEXT;"
                )

    def load_channel_state(self, channel: str) -> int:

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    "SELECT last_msg_id FROM channel_state WHERE channel=%s",

                    (channel,),

                )

                row = cur.fetchone()

                return row[0] if row else 0



    def save_channel_state(self, channel: str, msg_id: int, msg_date):

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    INSERT INTO channel_state (channel, last_msg_id, last_msg_date, updated_at)

                    VALUES (%s, %s, %s, NOW())

                    ON CONFLICT (channel) DO UPDATE SET

                        last_msg_id = EXCLUDED.last_msg_id,

                        last_msg_date = EXCLUDED.last_msg_date,

                        updated_at = NOW()

                    """,

                    (channel, msg_id, msg_date),

                )



    @staticmethod

    def hash_link(link: str) -> str:

        return hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()



    def _upsert_config_cursor(
        self,
        cur,
        link: str,
        protocol: str,
        channel: str,
        message_id: int,
        message_date,
    ):
        """
        Insert a new exact link, or refresh the metadata of an existing
        exact/semantic configuration without replacing its canonical link.

        A transaction-scoped advisory lock serializes semantic lookups across
        collector workers, preventing concurrent semantic duplicates.
        """
        link_hash = self.hash_link(link)
        dedup_hash = calculate_dedup_hash(link)

        if dedup_hash is not None:
            # One global lock is deliberately used for correctness-first
            # deduplication while there is no UNIQUE constraint on dedup_hash.
            cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (734221, 1))
            cur.execute(
                """
                SELECT link_hash
                FROM raw_configs
                WHERE dedup_hash = %s
                ORDER BY first_seen ASC, id ASC
                LIMIT 1
                FOR UPDATE
                """,
                (dedup_hash,),
            )
            semantic_match = cur.fetchone()

            if semantic_match:
                canonical_link_hash = semantic_match[0]
                cur.execute(
                    """
                    UPDATE raw_configs
                    SET protocol = %s,
                        channel = %s,
                        message_id = %s,
                        message_date = %s,
                        last_seen = NOW(),
                        is_active = TRUE
                    WHERE link_hash = %s
                    """,
                    (
                        protocol,
                        channel,
                        message_id,
                        message_date,
                        canonical_link_hash,
                    ),
                )
                return canonical_link_hash

        # Exact-link behavior remains based on the original MD5 link_hash.
        # If an older exact row has no semantic hash, populate it when safe.
        cur.execute(
            """
            INSERT INTO raw_configs (
                link, link_hash, dedup_hash, protocol, channel,
                message_id, message_date, first_seen, last_seen,
                last_status, pass_streak, fail_streak, is_active
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, NOW(), NOW(), 'unknown', 0, 0, TRUE)
            ON CONFLICT (link_hash) DO UPDATE SET
                protocol = EXCLUDED.protocol,
                channel = EXCLUDED.channel,
                message_id = EXCLUDED.message_id,
                message_date = EXCLUDED.message_date,
                last_seen = NOW(),
                is_active = TRUE,
                dedup_hash = COALESCE(raw_configs.dedup_hash, EXCLUDED.dedup_hash)
            """,
            (
                link,
                link_hash,
                dedup_hash,
                protocol,
                channel,
                message_id,
                message_date,
            ),
        )
        return link_hash

    def insert_or_update_config(
        self,
        link: str,
        protocol: str,
        channel: str,
        message_id: int,
        message_date,
    ):
        with self.connect() as conn:
            with conn.cursor() as cur:
                return self._upsert_config_cursor(
                    cur, link, protocol, channel, message_id, message_date
                )

    def batch_insert_configs(
        self,
        rows: Iterable[Tuple[str, str, str, str, int, object]],
    ) -> int:
        rows = list(rows)
        if not rows:
            return 0

        with self.connect() as conn:
            with conn.cursor() as cur:
                for link, _, proto, channel, msg_id, msg_date in rows:
                    self._upsert_config_cursor(
                        cur, link, proto, channel, msg_id, msg_date
                    )

        return len(rows)

    def _ensure_config_refresh_state(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS config_refresh_state (
                        id SMALLINT PRIMARY KEY CHECK (id = 1),
                        cycle_started_at TIMESTAMPTZ NOT NULL
                    )
                    """)

    def start_config_refresh_cycle(self):
        """Persist cycle start before running any ingestion source."""
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS config_refresh_state (
                        id SMALLINT PRIMARY KEY CHECK (id = 1),
                        cycle_started_at TIMESTAMPTZ NOT NULL
                    )
                    """)
                cur.execute("""
                    INSERT INTO config_refresh_state (id, cycle_started_at)
                    VALUES (1, NOW())
                    ON CONFLICT (id) DO UPDATE
                    SET cycle_started_at = EXCLUDED.cycle_started_at
                    RETURNING cycle_started_at
                    """)
                return cur.fetchone()[0]

    def get_config_refresh_cycle_started_at(self):
        self._ensure_config_refresh_state()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT cycle_started_at FROM config_refresh_state WHERE id = 1")
                row = cur.fetchone()
                return row[0] if row else None

    def has_configs_pending_since(self, cycle_started_at) -> bool:
        if cycle_started_at is None:
            return False
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT EXISTS (
                        SELECT 1 FROM raw_configs r
                        WHERE r.is_active = TRUE
                          AND NOT EXISTS (
                              SELECT 1 FROM config_checks c
                              WHERE c.link_hash = r.link_hash
                                AND c.checked_at >= %s
                          )
                    )
                    """, (cycle_started_at,))
                return bool(cur.fetchone()[0])

    def fetch_pending_configs(self, limit: int = 100, status=None, max_age_seconds=None, cycle_started_at=None) -> List[dict]:
        """Fetch a priority batch while enforcing the one-hour retest floor in every mode."""
        eligibility_sql = "l.checked_at IS NULL OR l.checked_at <= NOW() - INTERVAL '1 hour'"
        params = (max(0, min(int(limit), 100)),)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(f"""
                    WITH latest AS (
                        SELECT DISTINCT ON (link_hash) link_hash, status, checked_at
                        FROM config_checks
                        ORDER BY link_hash, checked_at DESC, id DESC
                    )
                    SELECT r.link, r.link_hash, r.protocol, r.channel,
                           r.last_seen, r.message_date, r.last_status,
                           COALESCE(r.fail_streak, 0) AS fail_streak,
                           l.checked_at AS last_test_at
                    FROM raw_configs r
                    LEFT JOIN latest l ON l.link_hash = r.link_hash
                    WHERE r.is_active = TRUE AND ({eligibility_sql})
                    ORDER BY
                      CASE
                        WHEN r.last_status = 'pass' THEN 1
                        WHEN COALESCE(r.fail_streak, 0) >= 2
                             AND r.last_status IN ('fail', 'inconclusive', 'error') THEN 2
                        WHEN l.checked_at IS NULL OR r.last_status = 'unknown' THEN 3
                        ELSE 4
                      END,
                      COALESCE(l.checked_at, '-infinity'::timestamptz) ASC,
                      r.first_seen ASC, r.id ASC
                    LIMIT %s
                    """, params)
                return [{
                    "link": row[0], "link_hash": row[1],
                    "protocol": row[2], "channel": row[3],
                    "last_seen": row[4], "message_date": row[5],
                    "last_status": row[6], "fail_streak": row[7],
                    "last_test_at": row[8],
                } for row in cur.fetchall()]
    def has_untested_configs(self) -> bool:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM raw_configs r
                        WHERE r.is_active = TRUE
                          AND NOT EXISTS (
                              SELECT 1 FROM config_checks c
                              WHERE c.link_hash = r.link_hash
                          )
                    )
                    """
                )
                return bool(cur.fetchone()[0])

    def has_eligible_configs(self) -> bool:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM raw_configs r
                        LEFT JOIN LATERAL (
                            SELECT checked_at FROM config_checks c
                            WHERE c.link_hash = r.link_hash
                            ORDER BY checked_at DESC, id DESC LIMIT 1
                        ) latest ON TRUE
                        WHERE r.is_active = TRUE
                          AND (
                              latest.checked_at IS NULL
                              OR latest.checked_at <= NOW() - INTERVAL '1 hour'
                          )
                    )
                    """
                )
                return bool(cur.fetchone()[0])

    def get_config_stats(self) -> dict:

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    SELECT last_status, is_active, COUNT(*),

                           COUNT(*) FILTER (WHERE published_count > 0)

                    FROM raw_configs

                    GROUP BY last_status, is_active

                    """

                )

                rows = cur.fetchall()



        stats = {

            "total": 0,

            "active": 0,

            "inactive": 0,

            "published": 0,

            "statuses": {},

        }

        for status, is_active, count, published_count in rows:

            status = status or "unknown"

            stats["total"] += count

            stats["active" if is_active else "inactive"] += count

            stats["published"] += published_count

            stats["statuses"][status] = stats["statuses"].get(status, 0) + count

        return stats



    def delete_expired_configs(self, max_age_hours: int = 24) -> int:

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    CREATE TEMP TABLE config_cleanup_candidates (

                        id BIGINT PRIMARY KEY

                    ) ON COMMIT PRESERVE ROWS

                    """,

                )

                cur.execute(

                    """

                    INSERT INTO config_cleanup_candidates (id)

                    SELECT r.id

                    FROM raw_configs r

                    WHERE (

                        r.last_status = 'unknown'

                        AND r.first_seen < NOW() - (%s * INTERVAL '1 hour')

                    )

                    OR (

                        r.last_status = 'fail'

                        AND (

                            SELECT MAX(c.checked_at)

                            FROM config_checks c

                            WHERE c.link_hash = r.link_hash

                        ) < NOW() - (%s * INTERVAL '1 hour')

                    )

                    """,

                    (max_age_hours, max_age_hours),

                )

                cur.execute("SELECT COUNT(*) FROM config_cleanup_candidates")

                total = cur.fetchone()[0]

                if total == 0:

                    print("🧹 cleanup: no configs eligible for deletion")

                    return 0



                batch_size = math.ceil(total / 10)

                print(

                    f"🧹 cleanup: {total} configs to delete; "

                    f"processing in batches of up to {batch_size}"

                )

                conn.commit()



                deleted_total = 0

                processed_total = 0

                while processed_total < total:

                    cur.execute(

                        """

                        DELETE FROM config_cleanup_candidates

                        WHERE id IN (

                            SELECT id

                            FROM config_cleanup_candidates

                            ORDER BY id

                            LIMIT %s

                        )

                        RETURNING id

                        """,

                        (batch_size,),

                    )

                    candidate_ids = [row[0] for row in cur.fetchall()]

                    if not candidate_ids:

                        break



                    processed_total += len(candidate_ids)

                    cur.execute(

                        "DELETE FROM raw_configs WHERE id = ANY(%s)",

                        (candidate_ids,),

                    )

                    deleted_total += cur.rowcount

                    conn.commit()

                    progress = min(100, processed_total * 100 // total)

                    print(

                        f"🧹 cleanup progress: deleted {deleted_total}/{total} "

                        f"({progress}%; processed {processed_total}/{total})"

                    )



                return deleted_total



    def mark_config_result(
        self, link_hash: str, status: str,
        latency_ms: Optional[int] = None, details: str = "",
        probe_latency_ms: Optional[int] = None,
        download_speed_kbps: Optional[float] = None,
        test_duration_ms: Optional[int] = None,
    ):
        if status not in {"pass", "fail", "inconclusive", "error"}:
            raise ValueError(f"Unsupported config test status: {status}")

        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO config_checks (
                        link_hash, status, latency_ms, probe_latency_ms,
                        download_speed_kbps, test_duration_ms, details, checked_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
                    """,
                    (link_hash, status, latency_ms, probe_latency_ms,
                     download_speed_kbps, test_duration_ms, details),
                )
                cur.execute(
                    """
                    UPDATE raw_configs
                    SET last_status = %s,
                        latency_ms = %s,
                        probe_latency_ms = %s,
                        download_speed_kbps = %s,
                        test_duration_ms = %s,
                        pass_streak = CASE WHEN %s = 'pass' THEN pass_streak + 1 ELSE 0 END,
                        fail_streak = CASE
                            WHEN %s = 'pass' THEN 0
                            ELSE fail_streak + 1
                        END
                    WHERE link_hash = %s
                    """,
                    (status, latency_ms, probe_latency_ms,
                     download_speed_kbps, test_duration_ms,
                     status, status, link_hash),
                )
                cur.execute(
                    "DELETE FROM raw_configs WHERE link_hash = %s AND fail_streak >= %s",
                    (link_hash, self.settings.max_fail_streak),
                )

    def get_publish_candidates(self, limit: int = 50) -> List[str]:

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    SELECT link

                    FROM raw_configs r

                    WHERE is_active = TRUE

                      AND last_status = 'pass'

                      AND EXISTS (

                          SELECT 1

                          FROM config_checks checked

                          WHERE checked.link_hash = r.link_hash

                            AND checked.status = 'pass'

                            AND checked.checked_at > COALESCE(

                                r.last_published_at,

                                '-infinity'::timestamptz

                            )

                      )

                    ORDER BY last_seen DESC

                    LIMIT %s

                    """,

                    (limit,),

                )

                return [row[0] for row in cur.fetchall()]



    def mark_configs_published(self, links: List[str]):

        if not links:

            return

        hashes = [self.hash_link(link) for link in links]

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    UPDATE raw_configs

                    SET last_published_at = NOW(),

                        published_count = published_count + 1

                    WHERE link_hash = ANY(%s)

                    """,

                    (hashes,),

                )



    def archive_failed(self):

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    DELETE FROM raw_configs

                    WHERE fail_streak >= %s

                    """,

                    (self.settings.max_fail_streak,),

                )



    def clean_duplicate_links(self):

        with self.connect() as conn:

            with conn.cursor() as cur:

                cur.execute(

                    """

                    DELETE FROM raw_configs a

                    USING raw_configs b

                    WHERE a.id < b.id

                      AND a.link_hash = b.link_hash

                    """

                )
