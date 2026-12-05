from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from fastapi.responses import PlainTextResponse
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.config import Settings
from app.db import Database


settings = Settings.from_env()
database = Database(settings)
bearer = HTTPBearer(auto_error=False)

app = FastAPI(
    title="Proxy Config API",
    description="API v1 for the Android proxy application",
    version="1.0.0",
    docs_url="/docs" if os.getenv("API_DOCS_ENABLED", "true").lower() in {"1", "true", "yes"} else None,
    redoc_url=None,
)


class DeviceRegisterRequest(BaseModel):
    device_id: UUID
    app_version: str = Field(default="unknown", max_length=40)
    platform: str = Field(default="android", max_length=30)


class ReportRequest(BaseModel):
    config_hash: Optional[str] = Field(default=None, min_length=1, max_length=64)
    report_type: str = Field(min_length=2, max_length=40)
    details: str = Field(default="", max_length=1000)
    app_version: str = Field(default="unknown", max_length=40)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def _encode_config_cursor(row) -> str:
    payload = {
        "v": 3,
        "speed": float(row[4]) if row[4] is not None else -1.0,
        "tested_at": row[8].isoformat() if row[8] is not None else None,
        "id": row[0],
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).decode("ascii")
    return encoded.rstrip("=")


def _decode_config_cursor(cursor: str):
    try:
        padded = cursor + ("=" * (-len(cursor) % 4))
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        version = payload.get("v")
        # Older cursors were generated using raw_configs metrics and may not
        # match the latest-PASS ordering. Restart pagination for those cursors.
        if version in {1, 2}:
            return None
        if version != 3:
            raise ValueError("Unsupported cursor version")
        speed = float(payload["speed"])
        tested_at_value = payload.get("tested_at")
        tested_at = datetime.fromisoformat(tested_at_value) if tested_at_value else None
        link_hash = str(payload["id"])
        if not link_hash or len(link_hash) > 64:
            raise ValueError("Invalid cursor id")
        if not speed == speed or speed in (float("inf"), float("-inf")):
            raise ValueError("Invalid cursor speed")
        return speed, tested_at, link_hash
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid config cursor") from exc


def _best_config_page(protocol, limit, exclude_ids, cursor):
    where = ["r.is_active = TRUE", "EXISTS (\n            SELECT 1\n            FROM (\n                SELECT c.status\n                FROM config_checks c\n                WHERE c.link_hash = r.link_hash\n                ORDER BY c.checked_at DESC, c.id DESC\n                LIMIT 2\n            ) recent_checks\n            WHERE recent_checks.status = 'pass'\n        )"]
    params = []
    if protocol:
        where.append("LOWER(r.protocol) = LOWER(%s)")
        params.append(protocol)
    if exclude_ids:
        where.append("NOT (r.link_hash = ANY(%s))")
        params.append(exclude_ids)

    decoded_cursor = _decode_config_cursor(cursor) if cursor else None
    cursor_sql = ""
    if decoded_cursor is not None:
        speed, tested_at, link_hash = decoded_cursor
        cursor_sql = """
            AND (
                COALESCE(latest_pass.download_speed_kbps, -1.0) < %s
                OR (
                    COALESCE(latest_pass.download_speed_kbps, -1.0) = %s
                    AND latest_pass.checked_at < %s::timestamptz
                )
                OR (
                    COALESCE(latest_pass.download_speed_kbps, -1.0) = %s
                    AND latest_pass.checked_at = %s::timestamptz
                    AND r.link_hash > %s
                )
            )
        """
        params.extend([speed, speed, tested_at, speed, tested_at, link_hash])

    params.append(limit + 1)
    with database.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT r.link_hash, r.link, r.protocol,
                       latest_pass.probe_latency_ms,
                       latest_pass.download_speed_kbps,
                       latest_pass.test_duration_ms,
                       r.last_seen, r.last_status,
                       latest_pass.checked_at AS last_tested_at
                FROM raw_configs r
                LEFT JOIN LATERAL (
                    SELECT c.probe_latency_ms, c.download_speed_kbps,
                           c.test_duration_ms, c.checked_at
                    FROM config_checks c
                    WHERE c.link_hash = r.link_hash AND c.status = 'pass'
                    ORDER BY c.checked_at DESC, c.id DESC
                    LIMIT 1
                ) latest_pass ON TRUE
                WHERE {' AND '.join(where)}
                {cursor_sql}
                ORDER BY
                    COALESCE(latest_pass.download_speed_kbps, -1.0) DESC,
                    latest_pass.checked_at DESC NULLS LAST,
                    r.link_hash ASC
                LIMIT %s
                """,
                params,
            )
            rows = cur.fetchall()
    has_more = len(rows) > limit
    page_rows = rows[:limit]
    items = [
        {
            "id": row[0],
            "config": row[1],
            "protocol": row[2],
            "probe_latency_ms": row[3],
            "download_speed_kbps": row[4],
            "test_duration_ms": row[5],
            "last_seen": row[6].isoformat() if row[6] else None,
            "last_test_status": row[7],
            "last_tested_at": row[8].isoformat() if row[8] else None,
        }
        for row in page_rows
    ]
    next_cursor = _encode_config_cursor(page_rows[-1]) if has_more and page_rows else None
    return items, next_cursor


def _get_device(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
):
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_hash = _token_hash(credentials.credentials)
    with database.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT device_id
                FROM api_devices
                WHERE token_hash = %s AND is_active = TRUE
                """,
                (token_hash,),
            )
            row = cur.fetchone()
            if row is None:
                raise HTTPException(status_code=401, detail="Invalid or inactive device token")
            cur.execute(
                "UPDATE api_devices SET last_seen_at = NOW() WHERE device_id = %s",
                (row[0],),
            )
    return str(row[0])


@app.get("/health")
def health():
    try:
        with database.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return {"status": "ok", "database": "connected", "api_version": "v1"}
    except Exception:
        raise HTTPException(status_code=503, detail="Database unavailable")


@app.post("/api/v1/devices/register", status_code=201)
def register_device(payload: DeviceRegisterRequest):
    # The app generates and persists a random installation UUID.
    # Existing device IDs cannot silently obtain a replacement token.
    token = secrets.token_urlsafe(32)
    token_hash = _token_hash(token)

    with database.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO api_devices
                    (device_id, token_hash, app_version, platform, created_at, last_seen_at, is_active)
                VALUES (%s, %s, %s, %s, NOW(), NOW(), TRUE)
                ON CONFLICT (device_id) DO NOTHING
                RETURNING device_id
                """,
                (str(payload.device_id), token_hash, payload.app_version, payload.platform),
            )
            created = cur.fetchone()

    if created is None:
        raise HTTPException(
            status_code=409,
            detail="Device is already registered. Use its saved token; do not register again.",
        )

    return {
        "device_id": str(payload.device_id),
        "access_token": token,
        "token_type": "Bearer",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def _config_query(protocol: Optional[str], limit: int, offset: int, best: bool):
    where = ["r.is_active = TRUE", "EXISTS (\n            SELECT 1\n            FROM (\n                SELECT c.status\n                FROM config_checks c\n                WHERE c.link_hash = r.link_hash\n                ORDER BY c.checked_at DESC, c.id DESC\n                LIMIT 2\n            ) recent_checks\n            WHERE recent_checks.status = 'pass'\n        )"]
    params = []
    if protocol:
        where.append("LOWER(r.protocol) = LOWER(%s)")
        params.append(protocol)

    order = (
        "latest_pass.probe_latency_ms ASC NULLS LAST, "
        "latest_pass.download_speed_kbps DESC NULLS LAST, "
        "r.last_seen DESC"
        if best
        else "r.last_seen DESC"
    )
    params.extend([limit, offset])

    with database.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT r.link_hash, r.link, r.protocol,
                       latest_pass.probe_latency_ms,
                       latest_pass.download_speed_kbps,
                       latest_pass.test_duration_ms,
                       r.last_seen,
                       latest_pass.checked_at AS last_tested_at
                FROM raw_configs r
                LEFT JOIN LATERAL (
                    SELECT c.probe_latency_ms, c.download_speed_kbps,
                           c.test_duration_ms, c.checked_at
                    FROM config_checks c
                    WHERE c.link_hash = r.link_hash AND c.status = 'pass'
                    ORDER BY c.checked_at DESC, c.id DESC
                    LIMIT 1
                ) latest_pass ON TRUE
                WHERE {' AND '.join(where)}
                ORDER BY {order}
                LIMIT %s OFFSET %s
                """,
                params,
            )
            rows = cur.fetchall()

    return [
        {
            "id": row[0],
            "config": row[1],
            "protocol": row[2],
            "probe_latency_ms": row[3],
            "download_speed_kbps": row[4],
            "test_duration_ms": row[5],
            "last_seen": row[6].isoformat() if row[6] else None,
            "last_tested_at": row[7].isoformat() if row[7] else None,
        }
        for row in rows
    ]

@app.get("/configs.txt", response_class=PlainTextResponse)
def public_configs():
    with database.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT link
                FROM raw_configs
                WHERE is_active = TRUE
                  AND EXISTS (
                      SELECT 1
                      FROM (
                          SELECT c.status
                          FROM config_checks c
                          WHERE c.link_hash = raw_configs.link_hash
                          ORDER BY c.checked_at DESC, c.id DESC
                          LIMIT 2
                      ) recent_checks
                      WHERE recent_checks.status = 'pass'
                  )
                ORDER BY link_hash, last_seen DESC
                """
            )
            rows = cur.fetchall()

    return "\n".join(row[0] for row in rows)

@app.get("/api/v1/configs")
def list_configs(
    protocol: Optional[str] = Query(default=None, max_length=30),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    device_id: str = Depends(_get_device),
):
    items = _config_query(protocol, limit, offset, best=False)
    return {"items": items, "limit": limit, "offset": offset, "count": len(items)}


@app.get("/api/v1/configs/best")
def best_configs(
    protocol: Optional[str] = Query(default=None, max_length=30),
    limit: int = Query(default=20, ge=1, le=50),
    exclude_ids: Optional[str] = Query(default=None, max_length=20000),
    cursor: Optional[str] = Query(default=None, max_length=4096),
    device_id: str = Depends(_get_device),
):
    excluded = []
    if exclude_ids:
        excluded = list(dict.fromkeys(
            item.strip() for item in exclude_ids.split(",") if item.strip()
        ))
        if len(excluded) > 500:
            raise HTTPException(status_code=400, detail="Too many excluded config ids")

    items, next_cursor = _best_config_page(
        protocol=protocol,
        limit=limit,
        exclude_ids=excluded,
        cursor=cursor,
    )
    return {
        "items": items,
        "count": len(items),
        "next_cursor": next_cursor,
        "sort": "latest_pass_download_speed_desc_then_latest_pass_at_desc",
    }


@app.get("/api/v1/stats")
def public_stats(device_id: str = Depends(_get_device)):
    stats = database.get_config_stats()
    return {
        "total": stats["total"],
        "active": stats["active"],
        "inactive": stats["inactive"],
        "published": stats["published"],
        "statuses": stats["statuses"],
    }


@app.post("/api/v1/reports", status_code=201)
def submit_report(payload: ReportRequest, device_id: str = Depends(_get_device)):
    with database.connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO api_reports
                    (device_id, config_hash, report_type, details, app_version, created_at)
                VALUES (%s, %s, %s, %s, %s, NOW())
                RETURNING id, created_at
                """,
                (
                    device_id,
                    payload.config_hash,
                    payload.report_type.strip().lower(),
                    payload.details.strip(),
                    payload.app_version,
                ),
            )
            row = cur.fetchone()

    return {"report_id": row[0], "received": True, "created_at": row[1].isoformat()}


@app.get("/api/v1/app/config")
def app_config(device_id: str = Depends(_get_device)):
    return {
        "maintenance_mode": os.getenv("APP_MAINTENANCE_MODE", "false").lower() in {"1", "true", "yes"},
        "minimum_version": os.getenv("APP_MINIMUM_VERSION", "1.0.0"),
        "latest_version": os.getenv("APP_LATEST_VERSION", "1.0.0"),
        "update_url": os.getenv("APP_UPDATE_URL", ""),
        "announcement": os.getenv("APP_ANNOUNCEMENT", ""),
        "config_refresh_seconds": max(60, int(os.getenv("APP_CONFIG_REFRESH_SECONDS", "300"))),
    }


@app.get("/api/v1/app/version")
def app_version(device_id: str = Depends(_get_device)):
    return {
        "minimum_version": os.getenv("APP_MINIMUM_VERSION", "1.0.0"),
        "latest_version": os.getenv("APP_LATEST_VERSION", "1.0.0"),
        "update_url": os.getenv("APP_UPDATE_URL", ""),
    }
