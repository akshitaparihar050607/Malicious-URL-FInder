"""
Fills url_geo with the hosting country of every threat URL whose host is a
raw IPv4 address. Safe to run again: existing rows are updated.

Usage (from the project root):
    python3 etl/load_geo.py data/raw/dbip-country-lite.csv.gz
If no path is given it looks for data/raw/dbip-country-lite.csv.gz, then .csv
"""
import collections
import os
import sys
from pathlib import Path

import pymysql
# pyrefly: ignore[missing-import]
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from geo_lookup import ip_host_from_url, load_dbip_country_csv  # noqa: E402

load_dotenv(BASE_DIR / "backend" / ".env")

DEFAULT_FILES = [
    BASE_DIR / "data" / "raw" / "dbip-country-lite.csv.gz",
    BASE_DIR / "data" / "raw" / "dbip-country-lite.csv",
]
GEO_SOURCE = "DB-IP IP to Country Lite"
BATCH_SIZE = 1000


def connect():
    user = os.getenv("DB_USER")
    password = os.getenv("DB_PASSWORD")
    if not user or password is None:
        raise RuntimeError("DB_USER or DB_PASSWORD is missing from backend/.env")
    return pymysql.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=user,
        password=password,
        database="cyber_platform",
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
    )


def find_input_file() -> Path:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
        if not path.exists():
            sys.exit(f"File not found: {path}")
        return path
    for candidate in DEFAULT_FILES:
        if candidate.exists():
            return candidate
    sys.exit(
        "Lookup file not found. Download the DB-IP IP to Country Lite CSV and save it as\n"
        f"  {DEFAULT_FILES[0]}\n"
        "or pass its path: python3 etl/load_geo.py path/to/file.csv.gz"
    )


def main():
    path = find_input_file()
    print(f"Reading lookup file: {path}")
    index = load_dbip_country_csv(path)
    print(f"Loaded {len(index):,} IPv4 ranges")

    connection = connect()
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT url_id, url FROM threat_urls;")
            rows = cursor.fetchall()

        out = []
        for row in rows:
            ip = ip_host_from_url(row["url"])
            if ip:
                out.append((row["url_id"], ip, index.lookup(ip), GEO_SOURCE))

        with connection.cursor() as cursor:
            for i in range(0, len(out), BATCH_SIZE):
                cursor.executemany(
                    """
                    INSERT INTO url_geo (url_id, ip_address, country_code, geo_source)
                    VALUES (%s, %s, %s, %s) AS new
                    ON DUPLICATE KEY UPDATE
                        ip_address = new.ip_address,
                        country_code = new.country_code,
                        geo_source = new.geo_source;
                    """,
                    out[i:i + BATCH_SIZE],
                )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    located = [r for r in out if r[2]]
    print(f"Threat URLs checked:        {len(rows):,}")
    print(f"URLs with an IP address host: {len(out):,}")
    print(f"  placed in a country:        {len(located):,}")
    print(f"  not in lookup file:         {len(out) - len(located):,}")
    print("Top countries:")
    for code, count in collections.Counter(r[2] for r in located).most_common(10):
        print(f"  {code}  {count:,}")


if __name__ == "__main__":
    main()
