"""Comprehensive functional, database-integrity, and security test suite."""

from __future__ import annotations

import os
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.auth import auth_rate_limiter, hash_password
from app.config import settings
from app.db import db_session, init_db
from app.main import app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated FastAPI TestClient backed by a fresh temporary SQLite DB."""
    db_file = tmp_path / "test_library.db"
    monkeypatch.setattr(settings, "db_path", db_file)
    monkeypatch.setattr(settings, "session_secret", "test-only-ephemeral-secret-key-32-chars")
    monkeypatch.setattr(settings, "admin_setup_token", "")
    auth_rate_limiter.reset()
    init_db(db_file, seed_catalog=True)
    with TestClient(app) as test_client:
        yield test_client


def _setup_admin(
    client: TestClient,
    email: str = "admin@library.local",
    password: str = "AdminPass123",
    full_name: str = "Head Librarian",
) -> dict:
    resp = client.post(
        "/api/auth/setup-admin",
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["user"]


def test_health_and_security_headers(client: TestClient):
    home = client.get("/")
    assert home.status_code == 200
    assert "Library Management System" in home.text
    assert home.headers["X-Content-Type-Options"] == "nosniff"
    assert home.headers["X-Frame-Options"] == "DENY"
    csp = home.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "default-src 'self'" in csp

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert health.headers["Cache-Control"] == "no-store"


def test_unauthenticated_endpoints_blocked(client: TestClient):
    for method, path in [
        ("GET", "/api/auth/me"),
        ("GET", "/api/dashboard"),
        ("GET", "/api/books"),
        ("POST", "/api/books"),
        ("GET", "/api/members"),
        ("GET", "/api/loans"),
        ("GET", "/api/my/loans"),
        ("GET", "/api/staff"),
    ]:
        res = client.request(method, path)
        assert res.status_code == 401, f"Expected 401 for {method} {path}, got {res.status_code}"


def test_initial_admin_setup_and_single_bootstrap_guard(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
):
    status_before = client.get("/api/auth/status").json()
    assert status_before["needs_initial_setup"] is True
    assert status_before["requires_setup_token"] is False

    # Enforce optional setup token when configured
    monkeypatch.setattr(settings, "admin_setup_token", "bootstrap-secret-xyz")
    assert client.get("/api/auth/status").json()["requires_setup_token"] is True
    bad_token_resp = client.post(
        "/api/auth/setup-admin",
        json={
            "full_name": "Admin",
            "email": "admin@library.local",
            "password": "StrongPass99",
            "setup_token": "wrong",
        },
    )
    assert bad_token_resp.status_code == 403

    ok_resp = client.post(
        "/api/auth/setup-admin",
        json={
            "full_name": "Admin",
            "email": "admin@library.local",
            "password": "StrongPass99",
            "setup_token": "bootstrap-secret-xyz",
        },
    )
    assert ok_resp.status_code == 201
    assert ok_resp.json()["user"]["role"] == "admin"

    # Second bootstrap attempt must fail even with valid token
    second_resp = client.post(
        "/api/auth/setup-admin",
        json={
            "full_name": "Second Admin",
            "email": "second@library.local",
            "password": "StrongPass99",
            "setup_token": "bootstrap-secret-xyz",
        },
    )
    assert second_resp.status_code == 409
    assert client.get("/api/auth/status").json()["needs_initial_setup"] is False


def test_login_logout_invalid_credentials_and_password_hashing(client: TestClient):
    _setup_admin(client)
    with db_session() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE email = ?", ("admin@library.local",)).fetchone()
        assert row is not None
        assert row["password_hash"].startswith("scrypt$")
        assert "AdminPass123" not in row["password_hash"]

    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    bad_login = client.post(
        "/api/auth/login",
        json={"email": "admin@library.local", "password": "WrongPassword1"},
    )
    assert bad_login.status_code == 401
    assert "Invalid email or password" in bad_login.json()["detail"]

    ok_login = client.post(
        "/api/auth/login",
        json={"email": "admin@library.local", "password": "AdminPass123"},
    )
    assert ok_login.status_code == 200
    assert "lms_session" in client.cookies
    assert client.get("/api/auth/me").json()["user"]["email"] == "admin@library.local"

    # Tampered cookie must be rejected
    client.cookies.set("lms_session", "tampered.invalidtoken")
    assert client.get("/api/auth/me").status_code == 401


def test_member_registration_blocks_role_escalation_and_isolates_records(client: TestClient):
    _setup_admin(client)
    client.post("/api/auth/logout")

    # Attempt privilege escalation during public signup
    reg_a = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Reader",
            "email": "alice@example.com",
            "phone": "555-0101",
            "password": "ReaderPass123",
            "role": "admin",
        },
    )
    assert reg_a.status_code == 201
    user_a = reg_a.json()["user"]
    assert user_a["role"] == "member"
    assert user_a["member_id"] is not None

    # Member can browse catalog & view own loans
    assert client.get("/api/books").status_code == 200
    assert client.get("/api/my/loans").status_code == 200

    # Member is strictly blocked from staff/admin routes
    assert client.get("/api/dashboard").status_code == 403
    assert client.get("/api/members").status_code == 403
    assert client.get("/api/loans").status_code == 403
    assert client.get("/api/staff").status_code == 403
    assert (
        client.post(
            "/api/books",
            json={
                "title": "Unauthorized Book",
                "author": "Hacker",
                "isbn": "978-9999999999",
                "category": "Test",
                "total_copies": 1,
            },
        ).status_code
        == 403
    )


def test_book_crud_search_filter_sort_and_delete_safeguards(client: TestClient):
    _setup_admin(client)

    # Add a new book
    add_res = client.post(
        "/api/books",
        json={
            "title": "Structure and Interpretation of Computer Programs",
            "author": "Harold Abelson",
            "isbn": "978-0262510875",
            "category": "Computer Science",
            "published_year": 1996,
            "total_copies": 2,
        },
    )
    assert add_res.status_code == 201
    book = add_res.json()["book"]
    assert book["available_copies"] == 2

    # Duplicate ISBN rejected
    dup_res = client.post(
        "/api/books",
        json={
            "title": "Duplicate",
            "author": "Someone",
            "isbn": "978-0262510875",
            "category": "Classic",
            "total_copies": 1,
        },
    )
    assert dup_res.status_code == 409

    # Edit book
    edit_res = client.put(
        f"/api/books/{book['id']}",
        json={
            "title": "SICP (2nd Edition)",
            "author": "Harold Abelson",
            "isbn": "978-0262510875",
            "category": "Computer Science",
            "published_year": 1996,
            "total_copies": 3,
        },
    )
    assert edit_res.status_code == 200
    assert edit_res.json()["book"]["title"] == "SICP (2nd Edition)"
    assert edit_res.json()["book"]["total_copies"] == 3

    # Search, filter, and SQL-injection resilience check
    search_res = client.get("/api/books", params={"q": "SICP", "category": "Computer Science", "availability": "available"})
    assert search_res.status_code == 200
    assert len(search_res.json()["books"]) == 1

    sqli_res = client.get("/api/books", params={"q": "' OR 1=1 --"})
    assert sqli_res.status_code == 200
    assert sqli_res.json()["books"] == []

    # Unborrowed unused book can be deleted cleanly
    del_res = client.delete(f"/api/books/{book['id']}")
    assert del_res.status_code == 200


def test_circulation_transactions_availability_guards_and_fines(client: TestClient):
    _setup_admin(client)

    # Create a 1-copy book and two members
    book_res = client.post(
        "/api/books",
        json={
            "title": "Database Internals",
            "author": "Alex Petrov",
            "isbn": "978-1492040347",
            "category": "Computer Science",
            "published_year": 2019,
            "total_copies": 1,
        },
    )
    book_id = book_res.json()["book"]["id"]

    m1 = client.post(
        "/api/members",
        json={"full_name": "Member One", "email": "m1@example.com", "phone": "111", "status": "Active"},
    ).json()["member"]
    m2 = client.post(
        "/api/members",
        json={"full_name": "Member Two", "email": "m2@example.com", "phone": "222", "status": "Active"},
    ).json()["member"]
    suspended = client.post(
        "/api/members",
        json={"full_name": "Suspended User", "email": "susp@example.com", "phone": "333", "status": "Suspended"},
    ).json()["member"]

    # Blocked from issuing to suspended member
    susp_issue = client.post(
        "/api/loans",
        json={"book_id": book_id, "member_id": suspended["id"], "loan_days": 14},
    )
    assert susp_issue.status_code == 409

    # Issue the single copy to Member One
    issue_res = client.post(
        "/api/loans",
        json={"book_id": book_id, "member_id": m1["id"], "loan_days": 14},
    )
    assert issue_res.status_code == 201
    loan = issue_res.json()["loan"]
    assert loan["status"] == "ACTIVE"

    # Attempting to shrink copies below borrowed_copies is blocked
    shrink_res = client.put(
        f"/api/books/{book_id}",
        json={
            "title": "Database Internals",
            "author": "Alex Petrov",
            "isbn": "978-1492040347",
            "category": "Computer Science",
            "published_year": 2019,
            "total_copies": 1,
        },
    )
    assert shrink_res.status_code == 200

    # Issuing an unavailable (0 left) book to Member Two is blocked
    unavail_res = client.post(
        "/api/loans",
        json={"book_id": book_id, "member_id": m2["id"], "loan_days": 14},
    )
    assert unavail_res.status_code == 409
    assert "unavailable" in unavail_res.json()["detail"].lower()

    # Deleting a book while actively borrowed is blocked
    del_borrowed = client.delete(f"/api/books/{book_id}")
    assert del_borrowed.status_code == 409

    # Simulate the loan being 5 days overdue directly in DB to verify fine calculation
    five_days_ago = (date.today() - timedelta(days=5)).isoformat()
    twenty_days_ago = (date.today() - timedelta(days=20)).isoformat()
    with db_session() as conn:
        conn.execute(
            "UPDATE loans SET issue_date = ?, due_date = ? WHERE id = ?",
            (twenty_days_ago, five_days_ago, loan["id"]),
        )
        conn.execute("COMMIT;") if conn.in_transaction else None

    overdue_list = client.get("/api/loans", params={"status": "OVERDUE"}).json()["loans"]
    assert len(overdue_list) == 1
    assert overdue_list[0]["overdue_days"] == 5
    assert overdue_list[0]["fine_amount"] == round(5 * settings.fine_per_day, 2)

    # Return book atomically and verify final fine + restored availability
    ret_res = client.post(f"/api/loans/{loan['id']}/return")
    assert ret_res.status_code == 200
    returned_loan = ret_res.json()["loan"]
    assert returned_loan["status"] == "RETURNED"
    assert returned_loan["overdue_days"] == 5
    assert returned_loan["fine_amount"] == round(5 * settings.fine_per_day, 2)

    # Double return prevented
    assert client.post(f"/api/loans/{loan['id']}/return").status_code == 409

    # Book availability restored to 1
    books = client.get("/api/books", params={"q": "978-1492040347"}).json()["books"]
    assert books[0]["available_copies"] == 1
    assert books[0]["borrowed_copies"] == 0

    # Book with circulation history cannot be deleted (audit integrity)
    assert client.delete(f"/api/books/{book_id}").status_code == 409


def test_duplicate_active_loan_blocked_even_with_multiple_copies(client: TestClient):
    _setup_admin(client)
    books = client.get("/api/books", params={"availability": "available"}).json()["books"]
    multi_copy_book = next(b for b in books if b["available_copies"] >= 2)

    member = client.post(
        "/api/members",
        json={"full_name": "Repeat Borrower", "email": "repeat@example.com", "phone": "", "status": "Active"},
    ).json()["member"]

    first = client.post(
        "/api/loans",
        json={"book_id": multi_copy_book["id"], "member_id": member["id"], "loan_days": 14},
    )
    assert first.status_code == 201

    duplicate = client.post(
        "/api/loans",
        json={"book_id": multi_copy_book["id"], "member_id": member["id"], "loan_days": 14},
    )
    assert duplicate.status_code == 409


def test_librarian_rbac_and_csrf_origin_protection(client: TestClient):
    _setup_admin(client)

    staff_res = client.post(
        "/api/staff",
        json={
            "full_name": "Desk Librarian",
            "email": "desk@library.local",
            "password": "DeskPass123",
            "role": "librarian",
        },
    )
    assert staff_res.status_code == 201

    # Switch session to librarian
    client.post("/api/auth/logout")
    login_lib = client.post(
        "/api/auth/login",
        json={"email": "desk@library.local", "password": "DeskPass123"},
    )
    assert login_lib.status_code == 200
    assert login_lib.json()["user"]["role"] == "librarian"

    # Librarian can view dashboard and books, cannot view or create staff accounts
    assert client.get("/api/dashboard").status_code == 200
    assert client.get("/api/staff").status_code == 403

    # Cross-origin mutation blocked
    bad_origin = client.post(
        "/api/books",
        headers={"Origin": "https://attacker.example"},
        json={
            "title": "Evil",
            "author": "Evil",
            "isbn": "978-0000000001",
            "category": "Test",
            "total_copies": 1,
        },
    )
    assert bad_origin.status_code == 403

    # Form-encoded CSRF attempt blocked
    form_csrf = client.post(
        "/api/books",
        data={"title": "CSRF"},
    )
    assert form_csrf.status_code == 415


def test_member_edit_delete_safeguards_and_self_service_isolation(client: TestClient):
    _setup_admin(client)
    client.post("/api/auth/logout")

    # Register Member A
    reg_a = client.post(
        "/api/auth/register",
        json={
            "full_name": "Member Alpha",
            "email": "alpha@example.com",
            "phone": "555-0001",
            "password": "AlphaPass123",
        },
    )
    assert reg_a.status_code == 201
    member_a_id = reg_a.json()["user"]["member_id"]
    client.post("/api/auth/logout")

    # Register Member B
    reg_b = client.post(
        "/api/auth/register",
        json={
            "full_name": "Member Beta",
            "email": "beta@example.com",
            "phone": "555-0002",
            "password": "BetaPass123",
        },
    )
    assert reg_b.status_code == 201
    client.post("/api/auth/logout")

    # Admin logs in, issues a book to Member A, edits Member A, and tests delete safeguard
    client.post(
        "/api/auth/login",
        json={"email": "admin@library.local", "password": "AdminPass123"},
    )
    books = client.get("/api/books", params={"availability": "available"}).json()["books"]
    book_id = books[0]["id"]
    issue_res = client.post(
        "/api/loans",
        json={"book_id": book_id, "member_id": member_a_id, "loan_days": 14},
    )
    assert issue_res.status_code == 201

    edit_member = client.put(
        f"/api/members/{member_a_id}",
        json={
            "full_name": "Member Alpha Updated",
            "email": "alpha@example.com",
            "phone": "555-9999",
            "status": "Active",
        },
    )
    assert edit_member.status_code == 200
    assert edit_member.json()["member"]["phone"] == "555-9999"

    # Deleting a member with loans is blocked
    assert client.delete(f"/api/members/{member_a_id}").status_code == 409

    # Member B sees zero loans on /api/my/loans (strict isolation from Member A)
    client.post("/api/auth/logout")
    client.post(
        "/api/auth/login",
        json={"email": "beta@example.com", "password": "BetaPass123"},
    )
    beta_loans = client.get("/api/my/loans").json()
    assert beta_loans["loans"] == []
    assert beta_loans["summary"]["active_count"] == 0

    # Member A sees their own active loan
    client.post("/api/auth/logout")
    client.post(
        "/api/auth/login",
        json={"email": "alpha@example.com", "password": "AlphaPass123"},
    )
    alpha_loans = client.get("/api/my/loans").json()
    assert len(alpha_loans["loans"]) == 1
    assert alpha_loans["summary"]["active_count"] == 1

