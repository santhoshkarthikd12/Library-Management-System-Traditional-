"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

# Load local .env if present (never committed to git)
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value) if value is not None else default
    except ValueError:
        return default
    return max(minimum, min(maximum, parsed))


def _parse_float(value: str | None, default: float, minimum: float) -> float:
    try:
        parsed = float(value) if value is not None else default
    except ValueError:
        return default
    return max(minimum, parsed)


class Settings:
    """Runtime settings for the Library Management System."""

    def __init__(self) -> None:
        self.host: str = os.getenv("HOST", "127.0.0.1").strip() or "127.0.0.1"
        self.port: int = _parse_int(os.getenv("PORT"), 8000, 1, 65535)

        raw_db = os.getenv("DB_PATH", "library.db").strip() or "library.db"
        db_path = Path(raw_db)
        self.db_path: Path = db_path if db_path.is_absolute() else (BASE_DIR / db_path)

        env_secret = os.getenv("SESSION_SECRET", "").strip()
        if len(env_secret) >= 16 and not env_secret.startswith("replace-with-"):
            self.session_secret: str = env_secret
        else:
            # Generate an ephemeral per-process secret rather than using a hardcoded fallback.
            self.session_secret = secrets.token_urlsafe(48)

        self.admin_setup_token: str = os.getenv("ADMIN_SETUP_TOKEN", "").strip()
        self.cookie_secure: bool = _parse_bool(os.getenv("COOKIE_SECURE"), False)
        self.session_ttl_seconds: int = _parse_int(
            os.getenv("SESSION_TTL_SECONDS"), 60 * 60 * 8, 300, 60 * 60 * 24 * 30
        )

        origins_raw = os.getenv(
            "ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"
        )
        self.allowed_origins: list[str] = [
            origin.strip().rstrip("/")
            for origin in origins_raw.split(",")
            if origin.strip()
        ]

        self.default_loan_days: int = _parse_int(
            os.getenv("DEFAULT_LOAN_DAYS"), 14, 1, 90
        )
        self.fine_per_day: float = _parse_float(os.getenv("FINE_PER_DAY"), 0.50, 0.0)


settings = Settings()
