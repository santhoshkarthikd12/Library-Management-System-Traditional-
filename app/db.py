"""SQLite database schema, connection management, and deterministic library rules."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterator

from app.config import settings

SAMPLE_BOOKS: list[tuple[str, str, str, str, int, int]] = [
    ("Clean Code", "Robert C. Martin", "978-0132350884", "Computer Science", 2008, 4),
    ("Designing Data-Intensive Applications", "Martin Kleppmann", "978-1449373320", "Computer Science", 2017, 3),
    ("Introduction to Algorithms", "Thomas H. Cormen", "978-0262046305", "Computer Science", 2022, 2),
    ("The Pragmatic Programmer", "David Thomas", "978-0135957059", "Software Engineering", 2019, 3),
    ("1984", "George Orwell", "978-0451524935", "Fiction", 1949, 5),
    ("To Kill a Mockingbird", "Harper Lee", "978-0061120084", "Classic", 1960, 4),
    ("Sapiens: A Brief History of Humankind", "Yuval Noah Harari", "978-0062316097", "History", 2015, 3),
    ("The Great Gatsby", "F. Scott Fitzgerald", "978-0743273565", "Classic", 1925, 4),
    ("A Brief History of Time", "Stephen Hawking", "978-0553380163", "Science", 1988, 2),
    ("Operating System Concepts", "Abraham Silberschatz", "978-1119800361", "Computer Science", 2018, 2),
]


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys enabled."""
    target = Path(db_path) if db_path is not None else settings.db_path
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    if str(target) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a SQLite connection and closing it cleanly."""
    conn = get_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path | None = None, seed_catalog: bool = True) -> None:
    """Initialize SQLite schema and optionally seed initial catalog books."""
    with db_session(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL CHECK(length(trim(full_name)) >= 2),
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'librarian', 'member')),
                is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                member_code TEXT NOT NULL UNIQUE,
                user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
                full_name TEXT NOT NULL CHECK(length(trim(full_name)) >= 2),
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                phone TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active', 'Suspended')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS books (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL CHECK(length(trim(title)) >= 1),
                author TEXT NOT NULL CHECK(length(trim(author)) >= 1),
                isbn TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL CHECK(length(trim(category)) >= 1),
                published_year INTEGER CHECK(
                    published_year IS NULL OR (published_year >= 1000 AND published_year <= 2100)
                ),
                total_copies INTEGER NOT NULL CHECK(total_copies >= 1),
                borrowed_copies INTEGER NOT NULL DEFAULT 0 CHECK(
                    borrowed_copies >= 0 AND borrowed_copies <= total_copies
                ),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS loans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                loan_code TEXT NOT NULL UNIQUE,
                book_id INTEGER NOT NULL REFERENCES books(id) ON DELETE RESTRICT,
                member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE RESTRICT,
                issued_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                returned_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                issue_date TEXT NOT NULL,
                due_date TEXT NOT NULL,
                return_date TEXT,
                status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'RETURNED')),
                overdue_days INTEGER NOT NULL DEFAULT 0 CHECK(overdue_days >= 0),
                fine_amount REAL NOT NULL DEFAULT 0.0 CHECK(fine_amount >= 0.0)
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_loans_active_book_member
                ON loans(book_id, member_id)
                WHERE status = 'ACTIVE';

            CREATE INDEX IF NOT EXISTS idx_loans_status ON loans(status);
            CREATE INDEX IF NOT EXISTS idx_loans_member_id ON loans(member_id);
            CREATE INDEX IF NOT EXISTS idx_books_category ON books(category);
            """
        )

        if seed_catalog:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                count_row = conn.execute("SELECT COUNT(*) AS cnt FROM books").fetchone()
                if count_row and count_row["cnt"] == 0:
                    now = utc_now_iso()
                    conn.executemany(
                        """
                        INSERT INTO books (
                            title, author, isbn, category, published_year,
                            total_copies, borrowed_copies, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        [
                            (title, author, isbn, category, year, copies, now, now)
                            for title, author, isbn, category, year, copies in SAMPLE_BOOKS
                        ],
                    )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise


def compute_overdue_and_fine(
    due_date_str: str,
    status: str,
    return_date_str: str | None = None,
    reference_date: date | None = None,
    fine_per_day: float | None = None,
) -> tuple[int, float, bool]:
    """Calculate overdue days, accrued fine, and overdue flag deterministically."""
    rate = settings.fine_per_day if fine_per_day is None else fine_per_day
    due = date.fromisoformat(due_date_str)
    if status == "RETURNED" and return_date_str:
        ref = date.fromisoformat(return_date_str)
    else:
        ref = reference_date or date.today()

    overdue_days = max(0, (ref - due).days)
    fine = round(overdue_days * rate, 2)
    is_overdue = status == "ACTIVE" and overdue_days > 0
    return overdue_days, fine, is_overdue
