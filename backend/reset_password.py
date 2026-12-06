#!/usr/bin/env python3
"""
CLI utility to change the password of an existing account.
Usage (from the project root):
    backend/.venv/bin/python backend/reset_password.py --username investigator1
The new password is typed at a hidden prompt and never shown or stored in plain text.
"""

import argparse
import getpass
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from backend.auth import hash_password, record_audit_log
from backend.database import SessionLocal
from backend.models import User

MIN_LENGTH = 8


def reset_password(username: str, password: str) -> None:
    session = SessionLocal()
    try:
        user = session.query(User).filter(User.username == username).first()
        if not user:
            print(f"Error: no account with username '{username}'.")
            sys.exit(1)

        user.password_hash = hash_password(password)
        record_audit_log(
            session=session,
            action="USER_PASSWORD_RESET",
            user_id=user.user_id,
            entity_type="users",
            entity_id=str(user.user_id),
            details={"username": user.username, "method": "cli"},
        )
        session.commit()
        print(f"Password updated for '{user.username}'. Audit event logged.")
    except SystemExit:
        raise
    except Exception as err:
        session.rollback()
        print(f"Error updating password: {err}")
        sys.exit(1)
    finally:
        session.close()


def main():
    parser = argparse.ArgumentParser(description="Change the password of an existing Cyber Platform account.")
    parser.add_argument("--username", required=True, help="Username of the account")
    args = parser.parse_args()

    password = getpass.getpass("New password: ")
    if len(password) < MIN_LENGTH:
        print(f"Error: password must be at least {MIN_LENGTH} characters.")
        sys.exit(1)
    if password != getpass.getpass("Type it again: "):
        print("Error: the two passwords do not match.")
        sys.exit(1)

    reset_password(args.username.strip(), password)


if __name__ == "__main__":
    main()
