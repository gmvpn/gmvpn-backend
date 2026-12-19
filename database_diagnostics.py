#!/usr/bin/env python3
"""Read-only SQLite storage diagnostics for scheduled backend runs."""
import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.getenv("SQLITE_PATH", "data/backend.sqlite3")).resolve()


def main():
    if not DB_PATH.is_file():
        raise SystemExit(f"SQLite database not found: {DB_PATH}")

    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only=ON")
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        freelist_count = conn.execute("PRAGMA freelist_count").fetchone()[0]
        report = {
            "database": str(DB_PATH),
            "file_bytes": DB_PATH.stat().st_size,
            "page_size": page_size,
            "page_count": page_count,
            "allocated_bytes": page_size * page_count,
            "freelist_pages": freelist_count,
            "freelist_bytes": freelist_count * page_size,
            "tables": {},
        }

        table_names = [
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        for table in table_names:
            quoted = '"' + table.replace('"', '""') + '"'
            count = conn.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
            report["tables"][table] = {"rows": count}

        try:
            stats = conn.execute(
                "SELECT name, SUM(pgsize) AS bytes, COUNT(*) AS pages "
                "FROM dbstat GROUP BY name ORDER BY bytes DESC"
            ).fetchall()
            report["dbstat_available"] = True
            report["storage_by_object"] = [
                {"object": row["name"], "bytes": row["bytes"], "pages": row["pages"]}
                for row in stats
            ]
        except sqlite3.OperationalError as exc:
            report["dbstat_available"] = False
            report["dbstat_error"] = str(exc)

        text_columns = {
            "config_checks": ["details"],
            "probe_jobs": ["result_json"],
            "probe_results": ["network_json", "failure_reason"],
            "raw_configs": ["link"],
        }
        report["large_text_fields"] = {}
        for table, columns in text_columns.items():
            if table not in table_names:
                continue
            available = {row["name"] for row in conn.execute(f"PRAGMA table_info(\"{table}\")")}
            for column in columns:
                if column not in available:
                    continue
                qcol = '"' + column.replace('"', '""') + '"'
                row = conn.execute(
                    f"SELECT COUNT({qcol}) AS nonnull_count, "
                    f"COALESCE(SUM(length({qcol})),0) AS total_chars, "
                    f"COALESCE(AVG(length({qcol})),0) AS avg_chars, "
                    f"COALESCE(MAX(length({qcol})),0) AS max_chars FROM \"{table}\""
                ).fetchone()
                report["large_text_fields"][f"{table}.{column}"] = dict(row)

        if "config_checks" in table_names:
            report["config_checks_age"] = dict(conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN checked_at < datetime('now','-7 days') THEN 1 ELSE 0 END) AS older_7d, "
                "SUM(CASE WHEN checked_at < datetime('now','-30 days') THEN 1 ELSE 0 END) AS older_30d "
                "FROM config_checks"
            ).fetchone())
            report["config_checks_by_status"] = {
                row["status"]: row["n"] for row in conn.execute(
                    "SELECT status, COUNT(*) AS n FROM config_checks GROUP BY status ORDER BY status"
                )
            }
            report["largest_check_details"] = [
                dict(row) for row in conn.execute(
                    "SELECT id, substr(link_hash,1,12) AS link_hash_prefix, status, checked_at, "
                    "length(details) AS details_chars FROM config_checks "
                    "ORDER BY length(details) DESC LIMIT 10"
                )
            ]

        if "probe_jobs" in table_names:
            report["probe_jobs_by_status"] = {
                row["status"]: row["n"] for row in conn.execute(
                    "SELECT status, COUNT(*) AS n FROM probe_jobs GROUP BY status ORDER BY status"
                )
            }
            report["probe_jobs_age"] = dict(conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN created_at < datetime('now','-7 days') THEN 1 ELSE 0 END) AS older_7d, "
                "SUM(CASE WHEN created_at < datetime('now','-30 days') THEN 1 ELSE 0 END) AS older_30d "
                "FROM probe_jobs"
            ).fetchone())
            report["probe_jobs_age_by_status"] = {
                row["status"]: dict(row) for row in conn.execute(
                    "SELECT status, COUNT(*) AS total, MIN(created_at) AS oldest_created_at, "
                    "MAX(created_at) AS newest_created_at, "
                    "SUM(CASE WHEN created_at < datetime('now','-1 hour') THEN 1 ELSE 0 END) AS older_1h, "
                    "SUM(CASE WHEN created_at < datetime('now','-6 hours') THEN 1 ELSE 0 END) AS older_6h, "
                    "SUM(CASE WHEN created_at < datetime('now','-24 hours') THEN 1 ELSE 0 END) AS older_24h "
                    "FROM probe_jobs GROUP BY status ORDER BY status"
                )
            }
            report["oldest_active_probe_jobs"] = [
                dict(row) for row in conn.execute(
                    "SELECT substr(job_id,1,12) AS job_id_prefix, "
                    "substr(link_hash,1,12) AS link_hash_prefix, status, created_at, "
                    "CAST((julianday('now') - julianday(created_at)) * 1440 AS INTEGER) AS age_minutes "
                    "FROM probe_jobs WHERE status IN ('queued','claimed','pending_publish') "
                    "ORDER BY created_at ASC LIMIT 25"
                )
            ]
            report["largest_job_payloads"] = [
                dict(row) for row in conn.execute(
                    "SELECT substr(job_id,1,12) AS job_id_prefix, status, created_at, "
                    "length(result_json) AS result_json_chars FROM probe_jobs "
                    "ORDER BY length(result_json) DESC LIMIT 10"
                )
            ]

        if "probe_results" in table_names:
            report["probe_results_age"] = dict(conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN received_at < datetime('now','-7 days') THEN 1 ELSE 0 END) AS older_7d, "
                "SUM(CASE WHEN received_at < datetime('now','-30 days') THEN 1 ELSE 0 END) AS older_30d "
                "FROM probe_results"
            ).fetchone())
            report["probe_results_by_status"] = {
                row["overall_status"]: row["n"] for row in conn.execute(
                    "SELECT overall_status, COUNT(*) AS n FROM probe_results GROUP BY overall_status ORDER BY overall_status"
                )
            }

        print("===== SQLITE STORAGE DIAGNOSTICS (READ ONLY) =====", flush=True)
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str), flush=True)
        print("===== END SQLITE STORAGE DIAGNOSTICS =====", flush=True)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
