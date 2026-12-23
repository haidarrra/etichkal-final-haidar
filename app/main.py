"""Titik masuk aplikasi FastAPI DocSentinel."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from app.api.pages import router as pages_router
from app.core.auth import router as auth_router
from app.core.config import Settings, get_settings
from app.core.db import (
    create_db_engine,
    create_session_factory,
    prepare_sqlite_directory,
)
from app.core.security import (
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    csrf_protect,
)
from app.core.templating import render
from app.intake.middleware import UploadSizeLimitMiddleware
from app.intake.router import router as intake_router
from app.models import User


def create_app(settings: Settings | None = None) -> FastAPI:
    """Factory aplikasi; konfigurasi bisa diinjeksi untuk pengujian."""

    settings = settings or get_settings()

    prepare_sqlite_directory(settings.database_url)
    settings.quarantine_dir.mkdir(parents=True, exist_ok=True)

    engine = create_db_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.environment != "production" else None,
        lifespan=lifespan,
        # CSRF diperiksa untuk semua request yang mengubah data.
        dependencies=[Depends(csrf_protect)],
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = create_session_factory(engine)

    # Batas per IP lebih longgar agar percobaan lintas username tetap dibatasi
    # tanpa mengunci satu pengguna sah terlalu cepat.
    app.state.login_limiter_ip = SlidingWindowRateLimiter(
        settings.login_max_attempts * 2, settings.login_window_seconds
    )
    app.state.login_limiter_user = SlidingWindowRateLimiter(
        settings.login_max_attempts, settings.login_window_seconds
    )
    app.state.upload_limiter = SlidingWindowRateLimiter(
        settings.upload_max_per_window, settings.upload_window_seconds
    )

    # Lapisan dalam: tolak Content-Length besar sebelum body diurai.
    app.add_middleware(
        UploadSizeLimitMiddleware,
        max_upload_bytes=settings.max_upload_mb * 1024 * 1024,
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="docsentinel_session",
        max_age=settings.session_max_age_seconds,
        same_site="lax",
        https_only=settings.session_cookie_secure,
    )
    # Ditambahkan terakhir agar menjadi lapisan terluar: header tetap ada
    # pada respons galat dan redirect.
    app.add_middleware(
        SecurityHeadersMiddleware,
        enable_hsts=settings.environment == "production",
    )

    app.mount(
        "/static",
        StaticFiles(directory=str(Path(__file__).resolve().parent / "static")),
        name="static",
    )

    app.include_router(auth_router)
    app.include_router(intake_router)
    app.include_router(pages_router)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> Response:
        location = (exc.headers or {}).get("Location")
        if exc.status_code in (301, 302, 303, 307, 308) and location:
            if request.headers.get("hx-request", "").lower() == "true":
                # Jangan menanam halaman login ke dalam kartu status HTMX.
                return Response(
                    status_code=200, headers={"HX-Redirect": location}
                )
            return RedirectResponse(location, status_code=exc.status_code)

        user: User | None = None
        user_id = request.session.get("user_id")
        if isinstance(user_id, int):
            with request.app.state.sessionmaker() as db:
                candidate = db.get(User, user_id)
                if candidate is not None and candidate.is_active:
                    user = candidate

        if exc.status_code == 404:
            message = "Halaman tidak ditemukan."
        elif isinstance(exc.detail, str) and exc.detail:
            message = exc.detail
        else:
            message = "Permintaan tidak dapat diproses."

        return render(
            request,
            "error.html",
            {"user": user, "status_code": exc.status_code, "message": message},
            status_code=exc.status_code,
            headers=dict(exc.headers) if exc.headers else None,
        )

    return app
