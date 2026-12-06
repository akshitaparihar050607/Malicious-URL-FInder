
from pathlib import Path
from datetime import datetime
import csv
import hashlib
import os

import pymysql
# pyrefly: ignore[missing-import]
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[1]
RAW_FILE = BASE_DIR / "data" / "raw" / "urlhaus_full.csv"
BATCH_SIZE = 500
SOURCE_ID = 1

load_dotenv(BASE_DIR / "backend" / ".env")


def clean(value):
    value = value.strip() if value else ""
    return value or None


def parse_datetime(value):
    value = clean(value)
    if not value or value.startswith("0000-00-00"):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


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


def load_batch(connection, batch):
    new_urls = 0
    new_links = 0

    with connection.cursor() as cursor:
        cursor.executemany(
            """
            INSERT IGNORE INTO threat_urls
                (url, url_hash, first_seen, last_seen,
                 current_status, threat_type, tags)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            [row[:7] for row in batch],
        )
        new_urls = cursor.rowcount

        hashes = list(dict.fromkeys(row[1] for row in batch))
        placeholders = ", ".join(["%s"] * len(hashes))

        cursor.execute(
            f"""
            SELECT url_id, url_hash
            FROM threat_urls
            WHERE url_hash IN ({placeholders})
            """,
            hashes,
        )
        ids = {row["url_hash"]: row["url_id"] for row in cursor.fetchall()}

        links = [
            (
                ids[row[1]],
                SOURCE_ID,
                row[7],
                row[8],
                row[9],
                row[10],
                row[11],
            )
            for row in batch
            if row[1] in ids
        ]

        if links:
            cursor.executemany(
                """
                INSERT IGNORE INTO url_source_records
                    (url_id, source_id, source_record_id, source_status,
                     source_last_seen, reporter, source_tags)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                links,
            )
            new_links = cursor.rowcount

    connection.commit()
    return new_urls, new_links


def main():
    if not RAW_FILE.exists():
        raise FileNotFoundError(f"Missing file: {RAW_FILE}")

    connection = connect()
    run_id = None

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO ingestion_runs (source_id, file_name, status)
                VALUES (%s, %s, 'RUNNING')
                """,
                (SOURCE_ID, RAW_FILE.name),
            )
            run_id = cursor.lastrowid
        connection.commit()

        records_read = 0
        invalid_rows = 0
        inserted_urls = 0
        inserted_links = 0
        batch = []

        with RAW_FILE.open("r", encoding="utf-8", newline="") as file:
            reader = csv.reader(
                line for line in file if not line.startswith("#")
            )

            for row in reader:
                if len(row) != 9:
                    invalid_rows += 1
                    continue

                records_read += 1
                (
                    source_record_id, date_added, url, url_status,
                    last_online, threat, tags, urlhaus_link, reporter,
                ) = row

                url = clean(url)
                if not url or not url.startswith(("http://", "https://")):
                    invalid_rows += 1
                    continue

                url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()

                batch.append((
                    url,
                    url_hash,
                    parse_datetime(date_added),
                    parse_datetime(last_online),
                    clean(url_status),
                    clean(threat),
                    clean(tags),
                    clean(source_record_id),
                    clean(url_status),
                    parse_datetime(last_online),
                    clean(reporter),
                    clean(tags),
                ))

                if len(batch) >= BATCH_SIZE:
                    added_urls, added_links = load_batch(connection, batch)
                    inserted_urls += added_urls
                    inserted_links += added_links
                    batch.clear()

            if batch:
                added_urls, added_links = load_batch(connection, batch)
                inserted_urls += added_urls
                inserted_links += added_links

        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE ingestion_runs
                SET finished_at = NOW(),
                    records_read = %s,
                    records_inserted = %s,
                    records_updated = 0,
                    status = 'SUCCESS',
                    error_message = %s
                WHERE run_id = %s
                """,
                (
                    records_read,
                    inserted_urls,
                    f"Invalid/skipped rows: {invalid_rows}",
                    run_id,
                ),
            )
        connection.commit()

        print(f"Rows read: {records_read:,}")
        print(f"Invalid/skipped rows: {invalid_rows:,}")
        print(f"New URLs inserted: {inserted_urls:,}")
        print(f"New source associations inserted: {inserted_links:,}")
        print("URLhaus import completed.")

    except Exception as error:
        connection.rollback()
        if run_id is not None:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        UPDATE ingestion_runs
                        SET finished_at = NOW(),
                            status = 'FAILED',
                            error_message = %s
                        WHERE run_id = %s
                        """,
                        (str(error)[:60000], run_id),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    main()
