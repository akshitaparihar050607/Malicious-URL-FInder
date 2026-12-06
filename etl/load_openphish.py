
import hashlib
import os
from pathlib import Path
from urllib.parse import urlparse

import pymysql
# pyrefly: ignore[missing-import]
from dotenv import load_dotenv


PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_FILE = PROJECT_DIR / "data" / "raw" / "openphish.txt"
ENV_FILE = PROJECT_DIR / "backend" / ".env"

SOURCE_ID = 2
BATCH_COMMIT_SIZE = 100

load_dotenv(ENV_FILE)


def connect_db():
    return pymysql.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database="cyber_platform",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
    )


def valid_url(url):
    try:
        parsed = urlparse(url)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
            and " " not in url
        )
    except ValueError:
        return False


def load_openphish():
    if not DATA_FILE.exists():
        raise FileNotFoundError(f"Input file not found: {DATA_FILE}")

    connection = connect_db()
    run_id = None
    records_read = 0
    invalid_urls = 0
    new_urls = 0
    new_associations = 0

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT source_id FROM threat_sources WHERE source_id = %s",
                (SOURCE_ID,),
            )
            if cursor.fetchone() is None:
                raise ValueError("OpenPhish source ID 2 is missing.")

            cursor.execute(
                """
                INSERT INTO ingestion_runs
                    (source_id, file_name, status)
                VALUES (%s, %s, 'RUNNING')
                """,
                (SOURCE_ID, DATA_FILE.name),
            )
            run_id = cursor.lastrowid

        connection.commit()

        with DATA_FILE.open("r", encoding="utf-8") as file:
            for line in file:
                url = line.strip()

                if not url or url.startswith("#"):
                    continue

                records_read += 1

                if not valid_url(url):
                    invalid_urls += 1
                    continue

                url_hash = hashlib.sha256(
                    url.encode("utf-8")
                ).hexdigest()

                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT IGNORE INTO threat_urls
                            (url, url_hash, threat_type, current_status)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (url, url_hash, "Phishing", "ACTIVE"),
                    )

                    if cursor.rowcount == 1:
                        new_urls += 1

                    cursor.execute(
                        """
                        SELECT url_id
                        FROM threat_urls
                        WHERE url_hash = %s
                        """,
                        (url_hash,),
                    )
                    url_row = cursor.fetchone()

                    if url_row is None:
                        raise RuntimeError(
                            f"Could not retrieve URL record for: {url}"
                        )

                    cursor.execute(
                        """
                        INSERT IGNORE INTO url_source_records
                            (
                                url_id,
                                source_id,
                                source_record_id,
                                source_status,
                                source_tags
                            )
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (
                            url_row["url_id"],
                            SOURCE_ID,
                            url_hash,
                            "ACTIVE",
                            "phishing",
                        ),
                    )

                    if cursor.rowcount == 1:
                        new_associations += 1

                if records_read % BATCH_COMMIT_SIZE == 0:
                    connection.commit()

        connection.commit()

        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE ingestion_runs
                SET finished_at = NOW(),
                    records_read = %s,
                    records_inserted = %s,
                    records_updated = 0,
                    status = 'SUCCESS',
                    error_message = NULL
                WHERE run_id = %s
                """,
                (records_read, new_associations, run_id),
            )

        connection.commit()

        print("OpenPhish import completed.")
        print(f"Input records processed: {records_read}")
        print(f"Invalid URLs skipped: {invalid_urls}")
        print(f"New URL records inserted: {new_urls}")
        print(f"New OpenPhish associations: {new_associations}")
        print(f"Ingestion run ID: {run_id}")

    except Exception as error:
        connection.rollback()

        if run_id is not None:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        UPDATE ingestion_runs
                        SET finished_at = NOW(),
                            records_read = %s,
                            records_inserted = %s,
                            status = 'FAILED',
                            error_message = %s
                        WHERE run_id = %s
                        """,
                        (
                            records_read,
                            new_associations,
                            str(error)[:6000],
                            run_id,
                        ),
                    )
                connection.commit()
            except Exception:
                connection.rollback()

        raise

    finally:
        connection.close()


if __name__ == "__main__":
    load_openphish()
