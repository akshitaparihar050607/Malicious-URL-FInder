
import os
from pathlib import Path

import pymysql
# pyrefly: ignore[missing-import]
from dotenv import load_dotenv

project_dir = Path(__file__).resolve().parents[1]
load_dotenv(project_dir / "backend" / ".env")

print("DB_USER loaded:", bool(os.getenv("DB_USER")))
print("DB_PASSWORD loaded:", os.getenv("DB_PASSWORD") is not None)

connection = pymysql.connect(
    host=os.getenv("DB_HOST", "localhost"),
    port=int(os.getenv("DB_PORT", "3306")),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD"),
    database="cyber_platform",
)

try:
    with connection.cursor() as cursor:
        cursor.execute("SELECT DATABASE(), VERSION()")
        database, version = cursor.fetchone()
        print("Connected successfully!")
        print("Database:", database)
        print("MySQL version:", version)
finally:
    connection.close()
