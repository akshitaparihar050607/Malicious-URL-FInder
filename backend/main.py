import logging
import math
import sys
from collections import Counter
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is in sys.path so 'backend.*' imports work from anywhere
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session
import pymysql

from database import check_database_health, get_db, get_db_session, get_rw_db
from schemas import (
    UrlCheckRequest,
    UrlReportRequest,
)
from url_check import (
    InvalidUrl,
    SlidingWindowLimiter,
    build_candidates,
    canonical_url,
    defang,
    sha256_hex,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cyber_platform_api")

# Public lookup endpoint: 30 checks per minute per client IP.
url_check_limiter = SlidingWindowLimiter(max_calls=30, window_seconds=60)
# Public submission endpoint: 15 submissions per minute per client IP.
url_report_limiter = SlidingWindowLimiter(max_calls=15, window_seconds=60)

app = FastAPI(
    title="Malicious URL Finder API",
    description="Malicious URL detection, threat intelligence feeds, URL reporting, and global threat analytics API",
    version="2.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
	"https://malicious-url-finder-frontend-lkaqo61yq-akshitaparihar050607.vercel.app",
	"https://maliciousurlfinder.vercel.app",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =====================================================================
# 1. Core Health & Public Overview Endpoints
# =====================================================================
@app.get("/", summary="API Status and Overview", tags=["System"])
def home():
    return {
        "status": "online",
        "service": "Cyber Platform API",
        "version": "2.0.0",
        "access": "Public threat intelligence and URL analysis",
        "documentation": "/docs",
        "endpoints": {
            "health": "/health",
            "threat_stats": "/api/stats",
            "threat_sources": "/api/sources",
            "threat_urls": "/api/urls",
            "url_details": "/api/urls/{url_id}",
            "url_check": "POST /api/check",
            "url_report": "POST /api/urls/report",
            "geo_countries": "/api/geo/countries",
            "geo_country_detail": "/api/geo/countries/{code}",
            "ingestion_runs": "/api/ingestion-runs",
        },
    }


@app.get("/health", summary="Health Check", tags=["System"])
def health_check(response: Response):
    is_healthy = check_database_health()
    if not is_healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "status": "unhealthy",
            "database": "disconnected",
            "timestamp": datetime.utcnow().isoformat(),
        }
    return {
        "status": "healthy",
        "database": "connected",
        "timestamp": datetime.utcnow().isoformat(),
    }


# =====================================================================
# 6. Read-Only Threat Intelligence Feeds (Maintained from Phase 2)
# =====================================================================
@app.get("/api/stats", summary="Threat Feed Statistics (Public)", tags=["Threat Intelligence"])
def get_feed_stats():
    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS total_urls FROM threat_urls;")
                total_urls = cur.fetchone()["total_urls"]

                cur.execute(
                    """
                    SELECT 
                        s.source_id,
                        s.source_name,
                        s.source_type,
                        COUNT(r.record_id) AS association_count
                    FROM threat_sources s
                    LEFT JOIN url_source_records r ON s.source_id = r.source_id
                    GROUP BY s.source_id, s.source_name, s.source_type
                    ORDER BY s.source_id;
                    """
                )
                source_stats = cur.fetchall()

                cur.execute(
                    """
                    SELECT status, COUNT(*) AS run_count
                    FROM ingestion_runs
                    GROUP BY status
                    ORDER BY status;
                    """
                )
                run_stats = {row["status"]: row["run_count"] for row in cur.fetchall()}

                total_associations = sum(s["association_count"] for s in source_stats)

                return {
                    "total_urls": total_urls,
                    "total_associations": total_associations,
                    "sources": source_stats,
                    "ingestion_runs": {
                        "by_status": run_stats,
                        "total_runs": sum(run_stats.values()),
                    },
                }
    except pymysql.MySQLError as err:
        logger.error("Database query error in /api/stats: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )


@app.get("/api/sources", summary="Registered Threat Intelligence Feeds (Public)", tags=["Threat Intelligence"])
def list_sources():
    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 
                        s.source_id,
                        s.source_name,
                        s.source_type,
                        s.source_url,
                        s.created_at,
                        COUNT(r.record_id) AS total_associations
                    FROM threat_sources s
                    LEFT JOIN url_source_records r ON s.source_id = r.source_id
                    GROUP BY s.source_id, s.source_name, s.source_type, s.source_url, s.created_at
                    ORDER BY s.source_id;
                    """
                )
                rows = [serialize_row(r) for r in cur.fetchall()]
                return {
                    "total": len(rows),
                    "sources": rows,
                }
    except pymysql.MySQLError as err:
        logger.error("Database query error in /api/sources: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )


@app.get("/api/urls", summary="List Threat URLs with Pagination & Filters (Public)", tags=["Threat Intelligence"])
def list_urls(
    page: int = Query(default=1, ge=1, description="Page number starting at 1"),
    limit: int = Query(default=20, ge=1, le=100, description="Records per page (max 100)"),
    threat_type: Optional[str] = Query(default=None, description="Filter by threat type"),
    current_status: Optional[str] = Query(default=None, description="Filter by current status"),
    source_id: Optional[int] = Query(default=None, ge=1, description="Filter by source provider ID"),
):
    offset = (page - 1) * limit
    where_clauses: List[str] = []
    params: List[Any] = []

    from_clause = "threat_urls u"
    if source_id is not None:
        from_clause += " JOIN url_source_records r ON u.url_id = r.url_id"
        where_clauses.append("r.source_id = %s")
        params.append(source_id)

    if threat_type:
        where_clauses.append("u.threat_type = %s")
        params.append(threat_type.strip())

    if current_status:
        where_clauses.append("u.current_status = %s")
        params.append(current_status.strip())

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                count_query = f"SELECT COUNT(DISTINCT u.url_id) AS total FROM {from_clause} {where_sql};"
                cur.execute(count_query, params)
                total_records = cur.fetchone()["total"]

                data_query = f"""
                    SELECT DISTINCT
                        u.url_id,
                        u.url,
                        u.url_hash,
                        u.first_seen,
                        u.last_seen,
                        u.current_status,
                        u.threat_type,
                        u.tags,
                        u.created_at,
                        u.updated_at
                    FROM {from_clause}
                    {where_sql}
                    ORDER BY u.url_id ASC
                    LIMIT %s OFFSET %s;
                """
                cur.execute(data_query, params + [limit, offset])
                records = [serialize_row(r) for r in cur.fetchall()]
                total_pages = ceil(total_records / limit) if total_records > 0 else 1

                return {
                    "page": page,
                    "limit": limit,
                    "total_records": total_records,
                    "total_pages": total_pages,
                    "has_next": page < total_pages,
                    "has_prev": page > 1,
                    "filters": {
                        "threat_type": threat_type,
                        "current_status": current_status,
                        "source_id": source_id,
                    },
                    "data": records,
                }
    except pymysql.MySQLError as err:
        logger.error("Database query error in /api/urls: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )


@app.get("/api/urls/{url_id}", summary="Get Details of a Single URL and Its Sources (Public)", tags=["Threat Intelligence"])
def get_url_details(url_id: int):
    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 
                        url_id,
                        url,
                        url_hash,
                        first_seen,
                        last_seen,
                        current_status,
                        threat_type,
                        tags,
                        created_at,
                        updated_at
                    FROM threat_urls
                    WHERE url_id = %s;
                    """,
                    (url_id,),
                )
                url_record = cur.fetchone()

                if not url_record:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"Threat URL with ID {url_id} not found",
                    )

                cur.execute(
                    """
                    SELECT 
                        r.record_id,
                        r.source_id,
                        s.source_name,
                        s.source_type,
                        r.source_record_id,
                        r.source_status,
                        r.source_last_seen,
                        r.reporter,
                        r.source_tags,
                        r.imported_at
                    FROM url_source_records r
                    JOIN threat_sources s ON r.source_id = s.source_id
                    WHERE r.url_id = %s
                    ORDER BY r.source_id ASC;
                    """,
                    (url_id,),
                )
                associations = [serialize_row(r) for r in cur.fetchall()]

                result = serialize_row(url_record)
                result["sources"] = associations
                return result

    except HTTPException:
        raise
    except pymysql.MySQLError as err:
        logger.error("Database query error in /api/urls/%s: %s", url_id, err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )


@app.post("/api/check", summary="Check a URL Against the Threat Database (Public)", tags=["Threat Intelligence"])
def check_url(payload: UrlCheckRequest, request: Request):
    ip_addr = request.client.host if request.client else "unknown"
    allowed, retry_after = url_check_limiter.allow(ip_addr)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many checks. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        candidates = build_candidates(payload.url)
    except InvalidUrl as err:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(err),
        )

    hash_to_candidate = {sha256_hex(c): c for c in candidates}
    hashes = list(hash_to_candidate.keys())
    placeholders = ", ".join(["%s"] * len(hashes))

    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT url_id, url_hash, first_seen, last_seen,
                           current_status, threat_type, tags
                    FROM threat_urls
                    WHERE url_hash IN ({placeholders});
                    """,
                    hashes,
                )
                rows = {r["url_hash"]: r for r in cur.fetchall()}

                match_row = None
                for h in hashes:  # hashes are in candidate priority order
                    if h in rows:
                        match_row = rows[h]
                        break

                sources: List[Dict[str, Any]] = []
                if match_row:
                    cur.execute(
                        """
                        SELECT s.source_name, r.source_status,
                               r.source_last_seen, r.reporter
                        FROM url_source_records r
                        JOIN threat_sources s ON r.source_id = s.source_id
                        WHERE r.url_id = %s
                        ORDER BY r.source_id ASC;
                        """,
                        (match_row["url_id"],),
                    )
                    sources = [serialize_row(r) for r in cur.fetchall()]
    except pymysql.MySQLError as err:
        logger.error("Database query error in /api/check: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )

    checked = {
        "method": "sha256 exact match on threat_urls.url_hash",
        "variants_tried": len(candidates),
    }

    if not match_row:
        return {
            "query_defanged": defang(candidates[0]),
            "found": False,
            "match": None,
            "checked": checked,
            "note": "Not found in this database. That does not mean the URL is safe; "
                    "the database only holds URLs reported to URLhaus and OpenPhish.",
        }

    matched_text = hash_to_candidate[match_row["url_hash"]]
    return {
        "query_defanged": defang(candidates[0]),
        "found": True,
        "match": {
            "url_id": match_row["url_id"],
            "url_defanged": defang(matched_text),
            "matched_as_typed": matched_text == candidates[0],
            "threat_type": match_row["threat_type"],
            "current_status": match_row["current_status"],
            "first_seen": serialize_row(match_row)["first_seen"],
            "last_seen": serialize_row(match_row)["last_seen"],
            "tags": match_row["tags"],
            "sources": sources,
        },
        "checked": checked,
        "note": "Listed in the threat database. Do not open this URL.",
    }


ALLOWED_REPORT_THREAT_TYPES = {
    "phishing",
    "malware_download",
    "scam",
    "ransomware",
    "credential_harvesting",
    "suspicious",
    "other",
}


@app.post("/api/urls/report", status_code=status.HTTP_201_CREATED, summary="Report a Malicious URL (Public)", tags=["Threat Intelligence"])
def report_malicious_url(payload: UrlReportRequest, request: Request, response: Response):
    ip_addr = request.client.host if request.client else "unknown"
    allowed, retry_after = url_report_limiter.allow(ip_addr)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many submissions. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        candidates = build_candidates(payload.url)
    except InvalidUrl as err:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(err),
        )

    # Canonical lowercase-host URL for storage
    canonical = canonical_url(payload.url)
    hash_to_candidate = {sha256_hex(c): c for c in candidates}
    hashes = list(hash_to_candidate.keys())
    placeholders = ", ".join(["%s"] * len(hashes))

    raw_type = (payload.threat_type or "phishing").strip().lower().replace(" ", "_")
    threat_type = raw_type if raw_type in ALLOWED_REPORT_THREAT_TYPES else "other"

    clean_tags: Optional[str] = None
    if payload.tags:
        tag_items = [t.strip()[:40] for t in payload.tags.split(",") if t.strip()]
        if tag_items:
            clean_tags = ", ".join(dict.fromkeys(tag_items))[:500]

    try:
        with get_rw_db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT url_id, url_hash, first_seen, last_seen,
                           current_status, threat_type, tags
                    FROM threat_urls
                    WHERE url_hash IN ({placeholders});
                    """,
                    hashes,
                )
                existing_rows = {r["url_hash"]: r for r in cur.fetchall()}

                existing = None
                for h in hashes:
                    if h in existing_rows:
                        existing = existing_rows[h]
                        break

                cur.execute(
                    "INSERT IGNORE INTO threat_sources (source_name, source_type, source_url) "
                    "VALUES ('User Reported', 'COMMUNITY_URL', 'local://community-submissions');"
                )
                cur.execute("SELECT source_id FROM threat_sources WHERE source_name = 'User Reported';")
                source_row = cur.fetchone()
                source_id = source_row["source_id"]

                if existing:
                    cur.execute(
                        "UPDATE threat_urls SET last_seen = NOW() WHERE url_id = %s;",
                        (existing["url_id"],),
                    )
                    cur.execute(
                        """
                        INSERT IGNORE INTO url_source_records
                            (url_id, source_id, source_status, source_last_seen, reporter, source_tags)
                        VALUES (%s, %s, %s, NOW(), 'community', %s);
                        """,
                        (existing["url_id"], source_id, existing["current_status"] or "online", clean_tags),
                    )
                    conn.commit()
                    response.status_code = status.HTTP_200_OK
                    matched_text = hash_to_candidate[existing["url_hash"]]
                    return {
                        "already_listed": True,
                        "url_id": existing["url_id"],
                        "url_defanged": defang(matched_text),
                        "threat_type": existing["threat_type"],
                        "current_status": existing["current_status"],
                        "tags": existing["tags"],
                        "message": "This URL is already listed in our threat database.",
                    }

                canonical_hash = sha256_hex(canonical)
                cur.execute(
                    """
                    INSERT INTO threat_urls
                        (url, url_hash, first_seen, last_seen, current_status, threat_type, tags)
                    VALUES (%s, %s, NOW(), NOW(), 'online', %s, %s);
                    """,
                    (canonical, canonical_hash, threat_type, clean_tags),
                )
                new_url_id = cur.lastrowid

                cur.execute(
                    """
                    INSERT INTO url_source_records
                        (url_id, source_id, source_status, source_last_seen, reporter, source_tags)
                    VALUES (%s, %s, 'online', NOW(), 'community', %s);
                    """,
                    (new_url_id, source_id, clean_tags),
                )
                conn.commit()

                return {
                    "already_listed": False,
                    "url_id": new_url_id,
                    "url_defanged": defang(canonical),
                    "threat_type": threat_type,
                    "current_status": "online",
                    "tags": clean_tags,
                    "message": "Added to the threat database. Anyone checking this URL will now see it flagged.",
                }
    except pymysql.MySQLError as err:
        logger.error("Database write error in /api/urls/report: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )


GEO_NOT_LOADED_DETAIL = "Hosting-country data is not loaded yet. Run db/phase3_geo.sql, then etl/load_geo.py."


def _geo_table_missing(err: pymysql.MySQLError) -> bool:
    # MySQL error 1146: table does not exist
    return bool(err.args) and err.args[0] == 1146


@app.get("/api/geo/countries", summary="Threat URLs per Hosting Country (Public)", tags=["Threat Intelligence"])
def geo_countries():
    """
    Counts URLs per country for URLs whose host is a raw IPv4 address.
    The `basis` block states exactly which URLs the numbers cover.
    """
    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM threat_urls;")
                total_urls = cur.fetchone()["n"]

                cur.execute(
                    """
                    SELECT COUNT(*) AS ip_host_urls,
                           SUM(country_code IS NOT NULL) AS located_urls,
                           MAX(geo_source) AS geo_source
                    FROM url_geo;
                    """
                )
                basis = cur.fetchone()

                cur.execute(
                    """
                    SELECT g.country_code,
                           COUNT(*) AS url_count,
                           SUM(u.current_status = 'online') AS online_count
                    FROM url_geo g
                    JOIN threat_urls u ON u.url_id = g.url_id
                    WHERE g.country_code IS NOT NULL
                    GROUP BY g.country_code
                    ORDER BY url_count DESC, g.country_code ASC;
                    """
                )
                countries = [
                    {
                        "country_code": r["country_code"],
                        "url_count": int(r["url_count"]),
                        "online_count": int(r["online_count"] or 0),
                    }
                    for r in cur.fetchall()
                ]
    except pymysql.MySQLError as err:
        if _geo_table_missing(err):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=GEO_NOT_LOADED_DETAIL)
        logger.error("Database query error in /api/geo/countries: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )

    ip_host_urls = int(basis["ip_host_urls"] or 0)
    if ip_host_urls == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=GEO_NOT_LOADED_DETAIL)

    located = int(basis["located_urls"] or 0)
    return {
        "basis": {
            "total_urls": total_urls,
            "ip_host_urls": ip_host_urls,
            "located_urls": located,
            "unlocated_urls": ip_host_urls - located,
            "geo_source": basis["geo_source"],
            "meaning": "Country where the server's IP address is registered. It shows where malware "
                       "is hosted, not where the attacker is. URLs that use a domain name are not included.",
        },
        "countries": countries,
    }


@app.get("/api/geo/countries/{code}", summary="Detail for One Hosting Country (Public)", tags=["Threat Intelligence"])
def geo_country_detail(code: str):
    code = code.strip().upper()
    if len(code) != 2 or not code.isalpha():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Country code must be two letters, for example US.",
        )

    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(*) AS url_count,
                           SUM(u.current_status = 'online') AS online_count,
                           MIN(u.first_seen) AS earliest_seen,
                           MAX(u.first_seen) AS latest_seen
                    FROM url_geo g
                    JOIN threat_urls u ON u.url_id = g.url_id
                    WHERE g.country_code = %s;
                    """,
                    (code,),
                )
                summary = cur.fetchone()

                if not summary or not summary["url_count"]:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"No located threat URLs for country {code}.",
                    )

                cur.execute(
                    """
                    SELECT u.tags
                    FROM url_geo g
                    JOIN threat_urls u ON u.url_id = g.url_id
                    WHERE g.country_code = %s AND u.tags IS NOT NULL AND u.tags <> '';
                    """,
                    (code,),
                )
                tag_counter: Counter = Counter()
                for row in cur.fetchall():
                    for tag in row["tags"].split(","):
                        tag = tag.strip()
                        if tag:
                            tag_counter[tag] += 1
    except HTTPException:
        raise
    except pymysql.MySQLError as err:
        if _geo_table_missing(err):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=GEO_NOT_LOADED_DETAIL)
        logger.error("Database query error in /api/geo/countries/%s: %s", code, err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )

    summary = serialize_row(summary)
    return {
        "country_code": code,
        "url_count": int(summary["url_count"]),
        "online_count": int(summary["online_count"] or 0),
        "earliest_seen": summary["earliest_seen"],
        "latest_seen": summary["latest_seen"],
        "top_tags": [{"tag": t, "url_count": n} for t, n in tag_counter.most_common(8)],
    }


@app.get("/api/ingestion-runs", summary="Recent ETL Ingestion Run History (Public)", tags=["Threat Intelligence"])
def list_ingestion_runs(
    limit: int = Query(default=10, ge=1, le=50, description="Max runs to return (max 50)"),
    source_id: Optional[int] = Query(default=None, ge=1, description="Filter by source ID"),
    status_filter: Optional[str] = Query(default=None, alias="status", description="Filter by run status"),
):
    where_clauses: List[str] = []
    params: List[Any] = []

    if source_id is not None:
        where_clauses.append("r.source_id = %s")
        params.append(source_id)

    if status_filter:
        where_clauses.append("r.status = %s")
        params.append(status_filter.strip().upper())

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    try:
        with get_db() as conn:
            with conn.cursor() as cur:
                query = f"""
                    SELECT 
                        r.run_id,
                        r.source_id,
                        s.source_name,
                        r.file_name,
                        r.started_at,
                        r.finished_at,
                        r.records_read,
                        r.records_inserted,
                        r.records_updated,
                        r.status,
                        r.error_message
                    FROM ingestion_runs r
                    JOIN threat_sources s ON r.source_id = s.source_id
                    {where_sql}
                    ORDER BY r.run_id DESC
                    LIMIT %s;
                """
                cur.execute(query, params + [limit])
                runs = [serialize_row(r) for r in cur.fetchall()]

                return {
                    "total": len(runs),
                    "runs": runs,
                }
    except pymysql.MySQLError as err:
        logger.error("Database query error in /api/ingestion-runs: %s", err)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service temporarily unavailable",
        )


# Frontend, served at /site/. Keep this after all API routes.
from fastapi.staticfiles import StaticFiles  # noqa: E402

FRONTEND_DIR = PROJECT_ROOT / "frontend"
FRONTEND_DIST = FRONTEND_DIR / "dist"
if FRONTEND_DIST.is_dir():
    app.mount("/site", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="site")
elif FRONTEND_DIR.is_dir():
    app.mount("/site", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="site")
