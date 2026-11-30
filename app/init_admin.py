"""Interactive CLI bootstrapper to create the initial Administrator account."""

from __future__ import annotations

import getpass
import sys

from app.auth import hash_password, has_any_admin, validate_password_strength
from app.db import db_session, init_db, utc_now_iso
from app.schemas import InitialAdminRequest


def main() -> int:
    init_db()
    with db_session() as conn:
        if has_any_admin(conn):
            print("An administrator account already exists. No action taken.")
            return 0

    print("=== Library Management System: Initial Administrator Setup ===")
    full_name = input("Full Name: ").strip()
    email = input("Admin Email: ").strip().lower()
    password = getpass.getpass("Admin Password (min 8 chars, letters + numbers): ")
    confirm = getpass.getpass("Confirm Password: ")

    if password != confirm:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1

    try:
        validated = InitialAdminRequest(full_name=full_name, email=email, password=password)
        validate_password_strength(validated.password)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    password_hash = hash_password(validated.password)
    now = utc_now_iso()

    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            if has_any_admin(conn):
                conn.execute("ROLLBACK;")
                print("An administrator account was created concurrently.")
                return 0
            conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 'admin', 1, ?)
                """,
                (validated.full_name, validated.email, password_hash, now),
            )
            conn.execute("COMMIT;")
        except Exception as exc:
            conn.execute("ROLLBACK;")
            print(f"Database error: {exc}", file=sys.stderr)
            return 1

    print(f"Administrator account created for {validated.email}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
