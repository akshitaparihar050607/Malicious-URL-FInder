import ssl
import os
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

import pymysql
import pymysql.cursors
from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker, Session

# Load environment configuration from backend/.env
ENV_PATH = Path(__file__).resolve().parent / ".env"
load_dotenv(ENV_PATH)

Base = declarative_base()


# ---------------------------------------------------------------------
# Database Configuration Helpers
# ---------------------------------------------------------------------
def get_db_credentials(read_only: bool = False) -> dict:
    """
    Returns connection credentials, preferring dedicated least-privilege accounts.
    """
    if read_only:
        user = os.getenv("API_DB_USER") or os.getenv("APP_DB_USER") or os.getenv("DB_USER")
        password = os.getenv("API_DB_PASSWORD") or os.getenv("APP_DB_PASSWORD") or os.getenv("DB_PASSWORD")
        host = os.getenv("API_DB_HOST") or os.getenv("APP_DB_HOST") or os.getenv("DB_HOST", "localhost")
        port = int(os.getenv("API_DB_PORT") or os.getenv("APP_DB_PORT") or os.getenv("DB_PORT", "3306"))
        database = os.getenv("API_DB_NAME") or os.getenv("APP_DB_NAME") or os.getenv("DB_NAME", "cyber_platform")
    else:
        user = os.getenv("APP_DB_USER") or os.getenv("DB_USER")
        password = os.getenv("APP_DB_PASSWORD") or os.getenv("DB_PASSWORD")
        host = os.getenv("APP_DB_HOST") or os.getenv("DB_HOST", "localhost")
        port = int(os.getenv("APP_DB_PORT") or os.getenv("DB_PORT", "3306"))
        database = os.getenv("APP_DB_NAME") or os.getenv("DB_NAME", "cyber_platform")

    if not user or password is None:
        raise RuntimeError("Database credentials are not configured in backend/.env")

    return {
        "host": host.strip(),
        "port": port,
        "user": user.strip(),
        "password": password,
        "database": database.strip(),
    }


def get_sqlalchemy_url(read_only: bool = False) -> str:
    creds = get_db_credentials(read_only=read_only)
    encoded_password = urllib.parse.quote_plus(creds["password"])
    return (
        f"mysql+pymysql://{creds['user']}:{encoded_password}@"
        f"{creds['host']}:{creds['port']}/{creds['database']}?charset=utf8mb4"
    )


# ---------------------------------------------------------------------
# SQLAlchemy 2.x Engines & Session Providers
# ---------------------------------------------------------------------
# Application engine (Least-privilege read/write account: cyber_app)
app_engine = create_engine(
    get_sqlalchemy_url(read_only=False),
    pool_size=3,
    max_overflow=2,
    pool_pre_ping=True,
    pool_recycle=3600,
    connect_args={"ssl": ssl.create_default_context()},
)

SessionLocal = sessionmaker(
    bind=app_engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def get_db_session() -> Generator[Session, None, None]:
    """
    FastAPI dependency that yields an active SQLAlchemy database session
    and guarantees it is closed upon request completion.
    """
    session: Session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


# ---------------------------------------------------------------------
# Raw PyMySQL Connection (Maintained for existing read-only feed endpoints)
# ---------------------------------------------------------------------
def get_db_config(read_only: bool = True) -> dict:
    creds = get_db_credentials(read_only=read_only)
    return {
        "host": creds["host"],
        "port": creds["port"],
        "user": creds["user"],
        "password": creds["password"],
        "database": creds["database"],
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit": True,
        "connect_timeout": 5,
        "read_timeout": 10,
	"ssl":ssl.create_default_context()
    }


@contextmanager
def get_db() -> Generator[pymysql.Connection, None, None]:
    config = get_db_config(read_only=True)
    conn = pymysql.connect(**config)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def get_rw_db() -> Generator[pymysql.Connection, None, None]:
    config = get_db_config(read_only=False)
    config["autocommit"] = False
    conn = pymysql.connect(**config)
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def check_database_health() -> bool:
    """
    Executes a ping query to verify database connectivity.
    """
    try:
        with app_engine.connect() as conn:
            result = conn.execute(text("SELECT 1 AS healthy;")).scalar()
            return result == 1
    except Exception:
        return False
