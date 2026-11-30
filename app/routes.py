"""API routes for authentication, catalog, members, circulation, and reporting."""

from __future__ import annotations

import hmac
import sqlite3
from datetime import date, timedelta
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.auth import (
    auth_rate_limiter,
    clear_session_cookie,
    get_client_ip,
    get_current_user,
    has_any_admin,
    hash_password,
    require_roles,
    set_session_cookie,
    validate_password_strength,
    verify_password,
)
from app.config import settings
from app.db import compute_overdue_and_fine, db_session, utc_now_iso
from app.schemas import (
    BookPayload,
    CreateStaffUserRequest,
    InitialAdminRequest,
    IssueBookPayload,
    LoginRequest,
    MemberCreatePayload,
    MemberUpdatePayload,
    RegisterMemberAccountRequest,
)

router = APIRouter(prefix="/api")


def _serialize_book(row: sqlite3.Row) -> dict[str, Any]:
    total = int(row["total_copies"])
    borrowed = int(row["borrowed_copies"])
    available = max(0, total - borrowed)
    return {
        "id": row["id"],
        "title": row["title"],
        "author": row["author"],
        "isbn": row["isbn"],
        "category": row["category"],
        "published_year": row["published_year"],
        "total_copies": total,
        "borrowed_copies": borrowed,
        "available_copies": available,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _serialize_loan(row: sqlite3.Row, today: date | None = None) -> dict[str, Any]:
    overdue_days, fine_amount, is_overdue = compute_overdue_and_fine(
        due_date_str=row["due_date"],
        status=row["status"],
        return_date_str=row["return_date"],
        reference_date=today,
    )
    return {
        "id": row["id"],
        "loan_code": row["loan_code"],
        "book_id": row["book_id"],
        "book_title": row["book_title"],
        "book_author": row["book_author"],
        "book_isbn": row["book_isbn"],
        "member_id": row["member_id"],
        "member_code": row["member_code"],
        "member_name": row["member_name"],
        "member_email": row["member_email"],
        "issue_date": row["issue_date"],
        "due_date": row["due_date"],
        "return_date": row["return_date"],
        "status": row["status"],
        "is_overdue": is_overdue,
        "overdue_days": overdue_days,
        "fine_amount": fine_amount,
    }


def _next_code(conn: sqlite3.Connection, table: str, prefix: str, start: int = 1001) -> str:
    row = conn.execute(f"SELECT COALESCE(MAX(id), 0) AS max_id FROM {table}").fetchone()
    next_num = start + int(row["max_id"])
    return f"{prefix}-{next_num}"


@router.get("/health")
def health_check() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


@router.get("/auth/status")
def auth_status() -> dict[str, bool]:
    """Tell the client whether initial administrator setup is still required."""
    with db_session() as conn:
        needs_setup = not has_any_admin(conn)
    return {
        "needs_initial_setup": needs_setup,
        "requires_setup_token": bool(settings.admin_setup_token),
    }


@router.post("/auth/setup-admin", status_code=status.HTTP_201_CREATED)
def setup_initial_admin(
    payload: InitialAdminRequest, request: Request, response: Response
) -> dict[str, Any]:
    """One-time setup endpoint to create the very first administrator account."""
    auth_rate_limiter.check(f"setup:{get_client_ip(request)}")
    validate_password_strength(payload.password)

    if settings.admin_setup_token:
        provided = payload.setup_token or ""
        if not hmac.compare_digest(provided, settings.admin_setup_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid administrator setup token.",
            )

    password_hash = hash_password(payload.password)
    now = utc_now_iso()

    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            if has_any_admin(conn):
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="An administrator account already exists. Please sign in.",
                )

            existing = conn.execute(
                "SELECT id FROM users WHERE email = ?", (payload.email,)
            ).fetchone()
            if existing:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="An account with this email already exists.",
                )

            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 'admin', 1, ?)
                """,
                (payload.full_name, payload.email, password_hash, now),
            )
            user_id = int(cursor.lastrowid)
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    set_session_cookie(response, user_id)
    return {
        "user": {
            "id": user_id,
            "full_name": payload.full_name,
            "email": payload.email,
            "role": "admin",
            "member_id": None,
            "member_code": None,
        }
    }


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register_member_account(
    payload: RegisterMemberAccountRequest, request: Request, response: Response
) -> dict[str, Any]:
    """Register a standard member account (always assigned role='member')."""
    auth_rate_limiter.check(f"register:{get_client_ip(request)}")
    validate_password_strength(payload.password)

    password_hash = hash_password(payload.password)
    now = utc_now_iso()

    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing_user = conn.execute(
                "SELECT id FROM users WHERE email = ?", (payload.email,)
            ).fetchone()
            if existing_user:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="An account with this email is already registered.",
                )

            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 'member', 1, ?)
                """,
                (payload.full_name, payload.email, password_hash, now),
            )
            user_id = int(cursor.lastrowid)

            existing_member = conn.execute(
                "SELECT id, member_code, user_id FROM members WHERE email = ?",
                (payload.email,),
            ).fetchone()

            if existing_member:
                if existing_member["user_id"] is not None:
                    conn.execute("ROLLBACK;")
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="This member profile is already linked to a user account.",
                    )
                member_id = int(existing_member["id"])
                member_code = existing_member["member_code"]
                conn.execute(
                    """
                    UPDATE members
                    SET user_id = ?, full_name = ?, phone = CASE WHEN ? != '' THEN ? ELSE phone END
                    WHERE id = ?
                    """,
                    (user_id, payload.full_name, payload.phone, payload.phone, member_id),
                )
            else:
                member_code = _next_code(conn, "members", "MEM")
                member_cur = conn.execute(
                    """
                    INSERT INTO members (member_code, user_id, full_name, email, phone, status, created_at)
                    VALUES (?, ?, ?, ?, ?, 'Active', ?)
                    """,
                    (member_code, user_id, payload.full_name, payload.email, payload.phone, now),
                )
                member_id = int(member_cur.lastrowid)

            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    set_session_cookie(response, user_id)
    return {
        "user": {
            "id": user_id,
            "full_name": payload.full_name,
            "email": payload.email,
            "role": "member",
            "member_id": member_id,
            "member_code": member_code,
        }
    }


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    """Verify credentials and issue an HttpOnly signed session cookie."""
    auth_rate_limiter.check(f"login:{get_client_ip(request)}")

    with db_session() as conn:
        user = conn.execute(
            """
            SELECT u.id, u.full_name, u.email, u.password_hash, u.role, u.is_active,
                   m.id AS member_id, m.member_code
            FROM users u
            LEFT JOIN members m ON m.user_id = u.id
            WHERE u.email = ?
            """,
            (payload.email,),
        ).fetchone()

    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if user["is_active"] != 1:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been deactivated. Contact an administrator.",
        )

    set_session_cookie(response, int(user["id"]))
    return {
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"],
            "member_id": user["member_id"],
            "member_code": user["member_code"],
        }
    }


@router.post("/auth/logout")
def logout(response: Response) -> dict[str, str]:
    """Clear the active authentication cookie."""
    clear_session_cookie(response)
    return {"message": "Signed out successfully."}


@router.get("/auth/me")
def current_profile(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return the currently signed-in user profile."""
    return {
        "user": {
            "id": current_user["id"],
            "full_name": current_user["full_name"],
            "email": current_user["email"],
            "role": current_user["role"],
            "member_id": current_user["member_id"],
            "member_code": current_user["member_code"],
        }
    }


@router.get("/staff")
def list_staff(
    _admin: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """List administrator and librarian accounts (admin only)."""
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, full_name, email, role, is_active, created_at
            FROM users
            WHERE role IN ('admin', 'librarian')
            ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, full_name ASC
            """
        ).fetchall()
    return {"staff": [dict(r) for r in rows]}


@router.post("/staff", status_code=status.HTTP_201_CREATED)
def create_staff_account(
    payload: CreateStaffUserRequest,
    _admin: dict[str, Any] = Depends(require_roles("admin")),
) -> dict[str, Any]:
    """Create a librarian or administrator account (admin only)."""
    validate_password_strength(payload.password)
    password_hash = hash_password(payload.password)
    now = utc_now_iso()

    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = conn.execute(
                "SELECT id FROM users WHERE email = ?", (payload.email,)
            ).fetchone()
            if existing:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="An account with this email already exists.",
                )

            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (payload.full_name, payload.email, password_hash, payload.role, now),
            )
            staff_id = int(cursor.lastrowid)
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {
        "staff": {
            "id": staff_id,
            "full_name": payload.full_name,
            "email": payload.email,
            "role": payload.role,
            "is_active": 1,
            "created_at": now,
        }
    }


@router.get("/dashboard")
def get_dashboard_summary(
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Return aggregate library metrics and recent circulation events (staff only)."""
    today = date.today()
    with db_session() as conn:
        book_stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total_titles,
                COALESCE(SUM(total_copies), 0) AS total_copies,
                COALESCE(SUM(borrowed_copies), 0) AS borrowed_copies
            FROM books
            """
        ).fetchone()
        member_stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total_members,
                SUM(CASE WHEN status = 'Active' THEN 1 ELSE 0 END) AS active_members
            FROM members
            """
        ).fetchone()
        active_loans_rows = conn.execute(
            "SELECT due_date, status, return_date FROM loans WHERE status = 'ACTIVE'"
        ).fetchall()
        returned_fines_row = conn.execute(
            "SELECT COALESCE(SUM(fine_amount), 0.0) AS returned_fines FROM loans WHERE status = 'RETURNED'"
        ).fetchone()

        recent_rows = conn.execute(
            """
            SELECT l.*, b.title AS book_title, b.author AS book_author, b.isbn AS book_isbn,
                   m.member_code, m.full_name AS member_name, m.email AS member_email
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            ORDER BY l.id DESC
            LIMIT 8
            """
        ).fetchall()

        category_rows = conn.execute(
            """
            SELECT category,
                   COUNT(*) AS titles,
                   COALESCE(SUM(total_copies), 0) AS total_copies,
                   COALESCE(SUM(total_copies - borrowed_copies), 0) AS available_copies
            FROM books
            GROUP BY category
            ORDER BY titles DESC, category ASC
            """
        ).fetchall()

    overdue_count = 0
    accrued_active_fines = 0.0
    for row in active_loans_rows:
        days, fine, is_overdue = compute_overdue_and_fine(
            row["due_date"], row["status"], row["return_date"], reference_date=today
        )
        if is_overdue:
            overdue_count += 1
            accrued_active_fines += fine

    total_copies = int(book_stats["total_copies"])
    borrowed_copies = int(book_stats["borrowed_copies"])
    return {
        "stats": {
            "total_titles": int(book_stats["total_titles"]),
            "total_copies": total_copies,
            "available_copies": max(0, total_copies - borrowed_copies),
            "active_loans": len(active_loans_rows),
            "overdue_loans": overdue_count,
            "total_members": int(member_stats["total_members"] or 0),
            "active_members": int(member_stats["active_members"] or 0),
            "accrued_active_fines": round(accrued_active_fines, 2),
            "historical_fines": round(float(returned_fines_row["returned_fines"] or 0.0), 2),
            "fine_per_day": settings.fine_per_day,
        },
        "recent_loans": [_serialize_loan(r, today=today) for r in recent_rows],
        "categories": [dict(r) for r in category_rows],
    }


@router.get("/books")
def list_books(
    q: str = Query(default="", max_length=120),
    category: str = Query(default="", max_length=80),
    availability: str = Query(default="all", pattern="^(all|available|borrowed)$"),
    sort: str = Query(default="title", pattern="^(title|author|available|newest)$"),
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """List, search, filter, and sort books in the catalog."""
    clauses: list[str] = []
    params: list[Any] = []

    search = q.strip()
    if search:
        like = f"%{search}%"
        clauses.append("(title LIKE ? OR author LIKE ? OR isbn LIKE ? OR category LIKE ?)")
        params.extend([like, like, like, like])

    cat = category.strip()
    if cat and cat.lower() != "all":
        clauses.append("category = ?")
        params.append(cat)

    if availability == "available":
        clauses.append("(total_copies - borrowed_copies) > 0")
    elif availability == "borrowed":
        clauses.append("borrowed_copies > 0")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_map = {
        "title": "title COLLATE NOCASE ASC",
        "author": "author COLLATE NOCASE ASC, title COLLATE NOCASE ASC",
        "available": "(total_copies - borrowed_copies) DESC, title COLLATE NOCASE ASC",
        "newest": "id DESC",
    }
    order_sql = order_map[sort]

    with db_session() as conn:
        rows = conn.execute(
            f"SELECT * FROM books {where_sql} ORDER BY {order_sql}", params
        ).fetchall()
        cat_rows = conn.execute(
            "SELECT DISTINCT category FROM books ORDER BY category COLLATE NOCASE ASC"
        ).fetchall()

    return {
        "books": [_serialize_book(r) for r in rows],
        "categories": [r["category"] for r in cat_rows],
    }


@router.post("/books", status_code=status.HTTP_201_CREATED)
def create_book(
    payload: BookPayload,
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Add a new book to the catalog."""
    now = utc_now_iso()
    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = conn.execute(
                "SELECT id FROM books WHERE isbn = ?", (payload.isbn,)
            ).fetchone()
            if existing:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A book with this ISBN already exists in the catalog.",
                )

            cursor = conn.execute(
                """
                INSERT INTO books (
                    title, author, isbn, category, published_year,
                    total_copies, borrowed_copies, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    payload.title,
                    payload.author,
                    payload.isbn,
                    payload.category,
                    payload.published_year,
                    payload.total_copies,
                    now,
                    now,
                ),
            )
            book_id = int(cursor.lastrowid)
            row = conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"book": _serialize_book(row)}


@router.put("/books/{book_id}")
def update_book(
    book_id: int,
    payload: BookPayload,
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Update book metadata and copy count with borrow-count safeguards."""
    now = utc_now_iso()
    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = conn.execute(
                "SELECT * FROM books WHERE id = ?", (book_id,)
            ).fetchone()
            if not existing:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Book not found."
                )

            if payload.total_copies < int(existing["borrowed_copies"]):
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Total copies cannot be less than currently borrowed copies "
                        f"({existing['borrowed_copies']})."
                    ),
                )

            duplicate_isbn = conn.execute(
                "SELECT id FROM books WHERE isbn = ? AND id != ?",
                (payload.isbn, book_id),
            ).fetchone()
            if duplicate_isbn:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Another book already uses this ISBN.",
                )

            conn.execute(
                """
                UPDATE books
                SET title = ?, author = ?, isbn = ?, category = ?,
                    published_year = ?, total_copies = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    payload.title,
                    payload.author,
                    payload.isbn,
                    payload.category,
                    payload.published_year,
                    payload.total_copies,
                    now,
                    book_id,
                ),
            )
            updated = conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"book": _serialize_book(updated)}


@router.delete("/books/{book_id}")
def delete_book(
    book_id: int,
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, str]:
    """Safely remove a book if it has no active or historical loan references."""
    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            book = conn.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()
            if not book:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Book not found."
                )

            if int(book["borrowed_copies"]) > 0:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot remove a book while copies are currently borrowed.",
                )

            history_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM loans WHERE book_id = ?", (book_id,)
            ).fetchone()
            if history_row and int(history_row["cnt"]) > 0:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot delete a book with existing borrowing history records.",
                )

            conn.execute("DELETE FROM books WHERE id = ?", (book_id,))
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"message": "Book removed from catalog."}


@router.get("/members")
def list_members(
    q: str = Query(default="", max_length=120),
    status_filter: str = Query(default="all", alias="status", pattern="^(all|Active|Suspended)$"),
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """List and filter registered library members."""
    clauses: list[str] = []
    params: list[Any] = []

    search = q.strip()
    if search:
        like = f"%{search}%"
        clauses.append("(m.full_name LIKE ? OR m.email LIKE ? OR m.member_code LIKE ?)")
        params.extend([like, like, like])

    if status_filter != "all":
        clauses.append("m.status = ?")
        params.append(status_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with db_session() as conn:
        rows = conn.execute(
            f"""
            SELECT m.*,
                   COUNT(CASE WHEN l.status = 'ACTIVE' THEN 1 END) AS active_loans,
                   COUNT(l.id) AS total_loans
            FROM members m
            LEFT JOIN loans l ON l.member_id = m.id
            {where_sql}
            GROUP BY m.id
            ORDER BY m.full_name COLLATE NOCASE ASC
            """,
            params,
        ).fetchall()

    return {"members": [dict(r) for r in rows]}


@router.post("/members", status_code=status.HTTP_201_CREATED)
def create_member(
    payload: MemberCreatePayload,
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Register a new library member."""
    now = utc_now_iso()
    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = conn.execute(
                "SELECT id FROM members WHERE email = ?", (payload.email,)
            ).fetchone()
            if existing:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A member with this email is already registered.",
                )

            linked_user = conn.execute(
                "SELECT id FROM users WHERE email = ? AND role = 'member'",
                (payload.email,),
            ).fetchone()
            linked_user_id = int(linked_user["id"]) if linked_user else None

            member_code = _next_code(conn, "members", "MEM")
            cursor = conn.execute(
                """
                INSERT INTO members (member_code, user_id, full_name, email, phone, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    member_code,
                    linked_user_id,
                    payload.full_name,
                    payload.email,
                    payload.phone,
                    payload.status,
                    now,
                ),
            )
            member_id = int(cursor.lastrowid)
            created = conn.execute(
                "SELECT *, 0 AS active_loans, 0 AS total_loans FROM members WHERE id = ?",
                (member_id,),
            ).fetchone()
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"member": dict(created)}


@router.put("/members/{member_id}")
def update_member(
    member_id: int,
    payload: MemberUpdatePayload,
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Update member contact details or account status."""
    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = conn.execute(
                "SELECT * FROM members WHERE id = ?", (member_id,)
            ).fetchone()
            if not existing:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Member not found."
                )

            dup_email = conn.execute(
                "SELECT id FROM members WHERE email = ? AND id != ?",
                (payload.email, member_id),
            ).fetchone()
            if dup_email:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Another member is already registered with this email.",
                )

            conn.execute(
                """
                UPDATE members
                SET full_name = ?, email = ?, phone = ?, status = ?
                WHERE id = ?
                """,
                (payload.full_name, payload.email, payload.phone, payload.status, member_id),
            )
            updated = conn.execute(
                """
                SELECT m.*,
                       COUNT(CASE WHEN l.status = 'ACTIVE' THEN 1 END) AS active_loans,
                       COUNT(l.id) AS total_loans
                FROM members m
                LEFT JOIN loans l ON l.member_id = m.id
                WHERE m.id = ?
                GROUP BY m.id
                """,
                (member_id,),
            ).fetchone()
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"member": dict(updated)}


@router.delete("/members/{member_id}")
def delete_member(
    member_id: int,
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, str]:
    """Delete a member only if they have no active or historical loan records."""
    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            member = conn.execute(
                "SELECT id FROM members WHERE id = ?", (member_id,)
            ).fetchone()
            if not member:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Member not found."
                )

            loan_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM loans WHERE member_id = ?", (member_id,)
            ).fetchone()
            if loan_count and int(loan_count["cnt"]) > 0:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot delete a member with active or historical loan records. Suspend them instead.",
                )

            conn.execute("DELETE FROM members WHERE id = ?", (member_id,))
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"message": "Member removed."}


@router.get("/loans")
def list_loans(
    status_filter: str = Query(default="all", alias="status", pattern="^(all|ACTIVE|RETURNED|OVERDUE)$"),
    q: str = Query(default="", max_length=120),
    member_id: Optional[int] = Query(default=None, ge=1),
    _staff: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """List borrowing records and circulation history with dynamic overdue calculation."""
    today = date.today()
    clauses: list[str] = []
    params: list[Any] = []

    if status_filter == "ACTIVE":
        clauses.append("l.status = 'ACTIVE'")
    elif status_filter == "RETURNED":
        clauses.append("l.status = 'RETURNED'")
    elif status_filter == "OVERDUE":
        clauses.append("l.status = 'ACTIVE' AND l.due_date < ?")
        params.append(today.isoformat())

    if member_id is not None:
        clauses.append("l.member_id = ?")
        params.append(member_id)

    search = q.strip()
    if search:
        like = f"%{search}%"
        clauses.append(
            "(b.title LIKE ? OR m.full_name LIKE ? OR l.loan_code LIKE ? OR m.member_code LIKE ?)"
        )
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with db_session() as conn:
        rows = conn.execute(
            f"""
            SELECT l.*, b.title AS book_title, b.author AS book_author, b.isbn AS book_isbn,
                   m.member_code, m.full_name AS member_name, m.email AS member_email
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            {where_sql}
            ORDER BY CASE l.status WHEN 'ACTIVE' THEN 0 ELSE 1 END, l.id DESC
            """,
            params,
        ).fetchall()

    return {"loans": [_serialize_loan(r, today=today) for r in rows]}


@router.post("/loans", status_code=status.HTTP_201_CREATED)
def issue_book(
    payload: IssueBookPayload,
    staff_user: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Atomically issue an available book copy to an active member."""
    today = date.today()
    issue_date_str = today.isoformat()
    due_date_str = (today + timedelta(days=payload.loan_days)).isoformat()
    now = utc_now_iso()

    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            member = conn.execute(
                "SELECT id, status FROM members WHERE id = ?", (payload.member_id,)
            ).fetchone()
            if not member:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Member not found."
                )
            if member["status"] != "Active":
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot issue books to a suspended member.",
                )

            book = conn.execute(
                "SELECT id, total_copies, borrowed_copies FROM books WHERE id = ?",
                (payload.book_id,),
            ).fetchone()
            if not book:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Book not found."
                )

            available = int(book["total_copies"]) - int(book["borrowed_copies"])
            if available <= 0:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Book is currently unavailable (0 copies in stock).",
                )

            existing_active = conn.execute(
                """
                SELECT id FROM loans
                WHERE book_id = ? AND member_id = ? AND status = 'ACTIVE'
                """,
                (payload.book_id, payload.member_id),
            ).fetchone()
            if existing_active:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Member already holds an active loan for this book.",
                )

            update_res = conn.execute(
                """
                UPDATE books
                SET borrowed_copies = borrowed_copies + 1, updated_at = ?
                WHERE id = ? AND borrowed_copies < total_copies
                """,
                (now, payload.book_id),
            )
            if update_res.rowcount != 1:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Book is currently unavailable.",
                )

            loan_code = _next_code(conn, "loans", "LN")
            cursor = conn.execute(
                """
                INSERT INTO loans (
                    loan_code, book_id, member_id, issued_by_user_id,
                    issue_date, due_date, return_date, status, overdue_days, fine_amount
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, 'ACTIVE', 0, 0.0)
                """,
                (
                    loan_code,
                    payload.book_id,
                    payload.member_id,
                    int(staff_user["id"]),
                    issue_date_str,
                    due_date_str,
                ),
            )
            loan_id = int(cursor.lastrowid)
            created = conn.execute(
                """
                SELECT l.*, b.title AS book_title, b.author AS book_author, b.isbn AS book_isbn,
                       m.member_code, m.full_name AS member_name, m.email AS member_email
                FROM loans l
                JOIN books b ON b.id = l.book_id
                JOIN members m ON m.id = l.member_id
                WHERE l.id = ?
                """,
                (loan_id,),
            ).fetchone()
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"loan": _serialize_loan(created, today=today)}


@router.post("/loans/{loan_id}/return")
def return_book(
    loan_id: int,
    staff_user: dict[str, Any] = Depends(require_roles("admin", "librarian")),
) -> dict[str, Any]:
    """Atomically return an active loan, compute final fines, and restore book availability."""
    today = date.today()
    return_date_str = today.isoformat()
    now = utc_now_iso()

    with db_session() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            loan = conn.execute(
                "SELECT * FROM loans WHERE id = ?", (loan_id,)
            ).fetchone()
            if not loan:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Loan record not found."
                )

            if loan["status"] != "ACTIVE":
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This loan has already been returned.",
                )

            overdue_days, fine_amount, _ = compute_overdue_and_fine(
                due_date_str=loan["due_date"],
                status="RETURNED",
                return_date_str=return_date_str,
                reference_date=today,
            )

            conn.execute(
                """
                UPDATE loans
                SET status = 'RETURNED',
                    return_date = ?,
                    returned_by_user_id = ?,
                    overdue_days = ?,
                    fine_amount = ?
                WHERE id = ? AND status = 'ACTIVE'
                """,
                (return_date_str, int(staff_user["id"]), overdue_days, fine_amount, loan_id),
            )

            book_res = conn.execute(
                """
                UPDATE books
                SET borrowed_copies = borrowed_copies - 1, updated_at = ?
                WHERE id = ? AND borrowed_copies > 0
                """,
                (now, int(loan["book_id"])),
            )
            if book_res.rowcount != 1:
                conn.execute("ROLLBACK;")
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="Unable to reconcile inventory count for this book.",
                )

            updated = conn.execute(
                """
                SELECT l.*, b.title AS book_title, b.author AS book_author, b.isbn AS book_isbn,
                       m.member_code, m.full_name AS member_name, m.email AS member_email
                FROM loans l
                JOIN books b ON b.id = l.book_id
                JOIN members m ON m.id = l.member_id
                WHERE l.id = ?
                """,
                (loan_id,),
            ).fetchone()
            conn.execute("COMMIT;")
        except HTTPException:
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    return {"loan": _serialize_loan(updated, today=today)}


@router.get("/my/loans")
def my_loans(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return loans belonging exclusively to the signed-in user's member profile."""
    member_id = current_user.get("member_id")
    if not member_id:
        return {
            "loans": [],
            "summary": {
                "active_count": 0,
                "overdue_count": 0,
                "accrued_active_fines": 0.0,
                "historical_fines": 0.0,
            },
        }

    today = date.today()
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT l.*, b.title AS book_title, b.author AS book_author, b.isbn AS book_isbn,
                   m.member_code, m.full_name AS member_name, m.email AS member_email
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            WHERE l.member_id = ?
            ORDER BY CASE l.status WHEN 'ACTIVE' THEN 0 ELSE 1 END, l.id DESC
            """,
            (member_id,),
        ).fetchall()

    loans = [_serialize_loan(r, today=today) for r in rows]
    active_count = sum(1 for item in loans if item["status"] == "ACTIVE")
    overdue_count = sum(1 for item in loans if item["is_overdue"])
    accrued_active_fines = round(
        sum(item["fine_amount"] for item in loans if item["status"] == "ACTIVE"), 2
    )
    historical_fines = round(
        sum(item["fine_amount"] for item in loans if item["status"] == "RETURNED"), 2
    )

    return {
        "loans": loans,
        "summary": {
            "active_count": active_count,
            "overdue_count": overdue_count,
            "accrued_active_fines": accrued_active_fines,
            "historical_fines": historical_fines,
        },
    }
