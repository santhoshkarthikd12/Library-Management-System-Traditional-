"""FastAPI application entry point with security headers and static serving."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import FRONTEND_DIR, settings
from app.db import init_db
from app.routes import router as api_router


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ensure SQLite tables and initial constraints are ready at startup."""
    init_db()
    yield


app = FastAPI(
    title="Library Management System",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


def _is_origin_allowed(origin: str, request: Request) -> bool:
    normalized = origin.rstrip("/")
    if normalized in settings.allowed_origins:
        return True
    request_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
    return normalized == request_origin


@app.middleware("http")
async def security_and_csrf_middleware(request: Request, call_next):
    """Apply strict security headers and Origin/Content-Type checks on mutations."""
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        if origin and not _is_origin_allowed(origin, request):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Cross-origin state-changing request blocked."},
            )

        content_type = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
        # Require JSON bodies on POST/PUT/PATCH mutations that have a non-empty payload,
        # or CSRF-safe custom header on browser form/fetch mutations.
        if content_type in {"application/x-www-form-urlencoded", "multipart/form-data", "text/plain"}:
            return JSONResponse(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                content={"detail": "JSON content type required for API mutations."},
            )

    try:
        response = await call_next(request)
    except HTTPException:
        raise
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal error occurred."},
        )

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(api_router)


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    """Serve the Library Management System web application."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Frontend entry file not found.",
        )
    return FileResponse(str(index_path))
