import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.database import get_db_session
from backend.models import AuditLog, User

# Ensure backend/.env is loaded
load_dotenv(Path(__file__).resolve().parent / ".env")

logger = logging.getLogger("cyber_platform_auth")
bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------
def get_jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET_KEY")
    if not secret or len(secret) < 16:
        raise RuntimeError("JWT_SECRET_KEY is not configured or is too short in backend/.env")
    return secret


def get_jwt_algorithm() -> str:
    return os.getenv("JWT_ALGORITHM", "HS256")


def get_jwt_expire_minutes() -> int:
    try:
        return int(os.getenv("JWT_EXPIRE_MINUTES", "60"))
    except ValueError:
        return 60


# ---------------------------------------------------------------------
# Password Hashing & Verification (Native bcrypt)
# ---------------------------------------------------------------------
def hash_password(password: str) -> str:
    """
    Hashes a plaintext password using bcrypt with a work factor of 12.
    Truncates to 72 bytes as per bcrypt specification.
    """
    pwd_bytes = password.encode("utf-8")[:72]
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pwd_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Safely verifies a plaintext password against a stored bcrypt hash.
    """
    try:
        pwd_bytes = plain_password.encode("utf-8")[:72]
        hash_bytes = hashed_password.encode("utf-8")
        return bcrypt.checkpw(pwd_bytes, hash_bytes)
    except Exception as err:
        logger.warning("Password verification error: %s", err)
        return False


# ---------------------------------------------------------------------
# JWT Generation & Decoding
# ---------------------------------------------------------------------
def create_access_token(user_id: int, username: str, role_name: str) -> Dict[str, Any]:
    secret = get_jwt_secret()
    algorithm = get_jwt_algorithm()
    expire_minutes = get_jwt_expire_minutes()

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=expire_minutes)

    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role_name.lower(),
        "iat": now,
        "exp": expires_at,
    }

    token = jwt.encode(payload, secret, algorithm=algorithm)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expire_minutes * 60,
        "user_id": user_id,
        "username": username,
        "role": role_name.lower(),
    }


def decode_access_token(token: str) -> Dict[str, Any]:
    secret = get_jwt_secret()
    algorithm = get_jwt_algorithm()
    try:
        payload = jwt.decode(token, secret, algorithms=[algorithm])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (jwt.InvalidTokenError, Exception):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )


# ---------------------------------------------------------------------
# Audit Logging Helper
# ---------------------------------------------------------------------
def record_audit_log(
    session: Session,
    action: str,
    user_id: Optional[int] = None,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> AuditLog:
    """
    Creates and attaches an audit log record to the active transaction.
    """
    entry = AuditLog(
        user_id=user_id,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        details=details,
        ip_address=ip_address,
    )
    session.add(entry)
    return entry


# ---------------------------------------------------------------------
# FastAPI Authentication & RBAC Dependencies
# ---------------------------------------------------------------------
def get_current_user(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    session: Session = Depends(get_db_session),
) -> User:
    if not auth or auth.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(auth.credentials)
    user_id_str = payload.get("sub")
    if not user_id_str:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        user_id = int(user_id_str)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed user identifier in token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = session.query(User).filter(User.user_id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account associated with this token no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated. Contact an administrator.",
        )

    return user


def require_roles(allowed_roles: List[str]):
    """
    Returns a dependency callable that checks if the authenticated user's role
    matches one of the allowed roles (case-insensitive).
    """
    normalized_allowed = [r.lower() for r in allowed_roles]

    def role_dependency(user: User = Depends(get_current_user)) -> User:
        user_role = user.role.role_name.lower() if user.role else ""
        if user_role not in normalized_allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Role '{user_role}' has insufficient privileges for this action.",
            )
        return user

    return role_dependency
