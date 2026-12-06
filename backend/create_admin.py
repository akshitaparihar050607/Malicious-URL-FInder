#!/usr/bin/env python3
"""
CLI Utility to securely create the initial Administrator or user account.
Usage:
    python backend/create_admin.py
    or:
    python backend/create_admin.py --username admin --email admin@cyberplatform.local
"""

import argparse
import getpass
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from backend.auth import hash_password, record_audit_log
from backend.database import SessionLocal
from backend.models import Role, User


def create_user(username: str, email: str, password: str, role_name: str = "Admin") -> None:
    session = SessionLocal()
    try:
        # 1. Verify role exists
        role = session.query(Role).filter(Role.role_name == role_name).first()
        if not role:
            # Fallback check case-insensitively
            role = session.query(Role).filter(Role.role_name.ilike(role_name)).first()
            if not role:
                print(f"Error: Role '{role_name}' does not exist in the database.")
                sys.exit(1)

        # 2. Check for duplicate username or email
        existing_user = session.query(User).filter(
            (User.username == username) | (User.email == email)
        ).first()
        if existing_user:
            if existing_user.username == username:
                print(f"Error: A user with username '{username}' already exists.")
            else:
                print(f"Error: A user with email '{email}' already exists.")
            sys.exit(1)

        # 3. Hash password with bcrypt
        hashed = hash_password(password)

        # 4. Insert user
        new_user = User(
            username=username,
            email=email,
            password_hash=hashed,
            role_id=role.role_id,
            is_active=True,
        )
        session.add(new_user)
        session.flush()

        # 5. Record audit log
        record_audit_log(
            session=session,
            action="USER_ADMIN_BOOTSTRAP",
            user_id=new_user.user_id,
            entity_type="users",
            entity_id=str(new_user.user_id),
            details={
                "username": new_user.username,
                "email": new_user.email,
                "role": role.role_name,
            },
        )
        session.commit()

        print(f"Successfully created account:")
        print(f"  User ID:  {new_user.user_id}")
        print(f"  Username: {new_user.username}")
        print(f"  Email:    {new_user.email}")
        print(f"  Role:     {role.role_name}")
        print("Audit event logged successfully.")

    except Exception as err:
        session.rollback()
        print(f"Error creating user: {err}")
        sys.exit(1)
    finally:
        session.close()


def main():
    parser = argparse.ArgumentParser(description="Create an administrator account for Cyber Platform.")
    parser.add_argument("--username", help="Administrator username")
    parser.add_argument("--email", help="Administrator email address")
    parser.add_argument("--password", help="Password (optional; if omitted, securely prompted)")
    parser.add_argument("--role", default="Admin", help="Role name (default: Admin)")

    args = parser.parse_args()

    username = args.username or input("Enter username: ").strip()
    if not username:
        print("Error: Username cannot be blank.")
        sys.exit(1)

    email = args.email or input("Enter email: ").strip()
    if not email or "@" not in email:
        print("Error: A valid email address is required.")
        sys.exit(1)

    if args.password:
        password = args.password
    else:
        password = getpass.getpass("Enter password (min 8 chars): ")
        confirm_password = getpass.getpass("Confirm password: ")
        if password != confirm_password:
            print("Error: Passwords do not match.")
            sys.exit(1)

    if len(password) < 8:
        print("Error: Password must be at least 8 characters long.")
        sys.exit(1)

    create_user(username=username, email=email, password=password, role_name=args.role)


if __name__ == "__main__":
    main()
