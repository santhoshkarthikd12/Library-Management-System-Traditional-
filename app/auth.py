"""Authentication, password hashing, signed HttpOnly sessions, and RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from collections import defaultdict, deque
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, Response, status

from app.config import settings
from app.db import db_session

SESSION_COOKIE_NAME = "lms_session"

# Scrypt parameters matching OWASP baseline work factor for interactive logins.
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


class RateLimiter:
    """In-memory fixed-window rate limiter keyed by client IP + action."""

    def __init__(self, max_attempts: int = 20, window_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        bucket = self._buckets[key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please wait a minute and try again.",
            )
        bucket.append(now)

    def reset(self) -> None:
        self._buckets.clear()


auth_rate_limiter = RateLimiter(max_attempts=20, window_seconds=60)


def validate_password_strength(password: str) -> None:
    """Enforce baseline password requirements without hardcoded exceptions."""
    if len(password) < 8 or len(password) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be between 8 and 128 characters.",
        )
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must include at least one letter and one number.",
        )


def hash_password(password: str) -> str:
    """Hash a plaintext password using scrypt with a per-user random salt."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    try:
        scheme, salt_hex, digest_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False

    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=len(expected),
    )
    return hmac.compare_digest(actual, expected)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(token_part: str) -> bytes:
    padding = "=" * (-len(token_part) % 4)
    return base64.urlsafe_b64decode(token_part + padding)


def create_session_token(user_id: int, secret: str | None = None) -> str:
    """Create an HMAC-SHA256 signed session payload."""
    signing_key = (secret or settings.session_secret).encode("utf-8")
    now = int(time.time())
    payload = {
        "uid": int(user_id),
        "iat": now,
        "exp": now + settings.session_ttl_seconds,
    }
    encoded_payload = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signature = hmac.new(
        signing_key, encoded_payload.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{encoded_payload}.{_b64url_encode(signature)}"


def decode_session_token(token: str, secret: str | None = None) -> dict[str, Any] | None:
    """Verify signature and expiration of a session token."""
    if not token or "." not in token:
        return None
    signing_key = (secret or settings.session_secret).encode("utf-8")
    try:
        encoded_payload, encoded_sig = token.split(".", 1)
        expected_sig = hmac.new(
            signing_key, encoded_payload.encode("ascii"), hashlib.sha256
        ).digest()
        provided_sig = _b64url_decode(encoded_sig)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except Exception:
        return None

    if not isinstance(payload, dict) or not isinstance(payload.get("uid"), int):
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def set_session_cookie(response: Response, user_id: int) -> None:
    """Attach the HttpOnly SameSite signed session cookie."""
    token = create_session_token(user_id)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Remove the session cookie cleanly."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


def get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def has_any_admin(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
    ).fetchone()
    return row is not None


def get_current_user(request: Request) -> dict[str, Any]:
    """Authenticate the caller strictly from the signed HttpOnly cookie + DB state."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    payload = decode_session_token(token or "")
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    with db_session() as conn:
        user = conn.execute(
            """
            SELECT u.id, u.full_name, u.email, u.role, u.is_active,
                   m.id AS member_id, m.member_code
            FROM users u
            LEFT JOIN members m ON m.user_id = u.id
            WHERE u.id = ?
            """,
            (payload["uid"],),
        ).fetchone()

    if not user or user["is_active"] != 1:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or account is inactive.",
        )

    return dict(user)


def require_roles(*allowed_roles: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Dependency factory enforcing server-side role authorization."""

    def _guard(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action.",
            )
        return current_user

    return _guard
