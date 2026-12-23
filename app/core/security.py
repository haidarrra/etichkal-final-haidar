"""Password, session, CSRF, rate limit, dan security headers."""

from __future__ import annotations

import secrets
from collections import deque
from collections.abc import Awaitable, Callable
from math import ceil
from threading import Lock
from time import monotonic
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from app.core.deps import get_db
from app.models import User

_hasher = PasswordHasher()

# Hash palsu untuk menyamakan waktu respons saat username tidak ada.
DUMMY_HASH = _hasher.hash("waktu-respons-palsu-docsentinel")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
FORM_CONTENT_TYPES = frozenset(
    {"application/x-www-form-urlencoded", "multipart/form-data"}
)


def hash_password(password: str) -> str:
    """Hash argon2id; hanya hash yang boleh disimpan."""

    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Verifikasi argon2 tanpa membocorkan jenis kegagalan."""

    try:
        return _hasher.verify(stored_hash, password)
    except Argon2Error:
        return False
    except ValueError:
        return False


def dummy_verify(password: str) -> bool:
    """Selalu gagal, tetapi memakan waktu seperti verifikasi sungguhan."""

    verify_password(DUMMY_HASH, password)
    return False


def get_csrf_token(request: Request) -> str:
    """Token CSRF disimpan di session bertanda tangan (HttpOnly)."""

    token = request.session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


async def csrf_protect(request: Request) -> None:
    """Dependency global untuk semua request yang mengubah data.

    Token boleh dikirim lewat field form `csrf_token` atau header
    `X-CSRF-Token` untuk request JSON di masa depan.
    """

    if request.method in SAFE_METHODS:
        return

    expected = request.session.get("csrf_token")
    provided = request.headers.get("x-csrf-token")

    if not provided:
        content_type = request.headers.get("content-type", "").split(";", 1)[0]
        if content_type.strip().lower() in FORM_CONTENT_TYPES:
            try:
                form = await request.form()
            except Exception:  # body rusak diperlakukan sebagai token tidak ada
                form = None
            value = form.get("csrf_token") if form is not None else None
            if isinstance(value, str):
                provided = value

    if (
        not isinstance(expected, str)
        or not isinstance(provided, str)
        or not secrets.compare_digest(expected, provided)
    ):
        raise HTTPException(
            status_code=403,
            detail="Token CSRF tidak valid atau kedaluwarsa. Muat ulang halaman.",
        )


def safe_next_url(value: str | None) -> str:
    """Hanya izinkan redirect lokal; cegah open redirect."""

    if not value:
        return "/analisis"
    candidate = value.strip()
    if (
        not candidate.startswith("/")
        or candidate.startswith("//")
        or "\\" in candidate
        or any(ord(char) < 32 for char in candidate)
    ):
        return "/analisis"
    return candidate


def client_ip(request: Request) -> str:
    """Alamat klien langsung; header proxy tidak dipercaya secara default."""

    return request.client.host if request.client else "tidak-diketahui"


def client_user_agent(request: Request) -> str | None:
    value = request.headers.get("user-agent", "").strip()
    return value[:255] or None


class SlidingWindowRateLimiter:
    """Pembatas percobaan berbasis memori untuk satu proses web.

    Cukup untuk demo satu worker. Jika kelak memakai banyak worker,
    ganti dengan penyimpanan bersama (misalnya Redis).
    """

    def __init__(self, max_attempts: int, window_seconds: int) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = {}
        self._lock = Lock()

    def _prune(self, key: str, now: float) -> deque[float] | None:
        events = self._events.get(key)
        if events is None:
            return None
        cutoff = now - self.window_seconds
        while events and events[0] <= cutoff:
            events.popleft()
        if not events:
            self._events.pop(key, None)
            return None
        return events

    def retry_after(self, key: str) -> int:
        """0 berarti boleh mencoba; selain itu detik sampai boleh mencoba lagi."""

        with self._lock:
            now = monotonic()
            events = self._prune(key, now)
            if events is not None and len(events) >= self.max_attempts:
                return max(1, ceil(self.window_seconds - (now - events[0])))
            return 0

    def record(self, key: str) -> None:
        """Catat satu peristiwa (misalnya unggahan) ke jendela berjalan."""

        with self._lock:
            now = monotonic()
            events = self._prune(key, now)
            if events is None:
                events = deque()
                self._events[key] = events
            events.append(now)
            # Bersihkan kunci lama agar memori tidak tumbuh tanpa batas.
            if len(self._events) > 5000:
                for existing_key in list(self._events):
                    self._prune(existing_key, now)

    def record_failure(self, key: str) -> None:
        """Alias untuk login: kegagalan juga dihitung sebagai satu peristiwa."""

        self.record(key)

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)


def get_optional_user(
    request: Request, db: Session = Depends(get_db)
) -> User | None:
    """Baca user dari session; session kedaluwarsa dibersihkan."""

    user_id = request.session.get("user_id")
    if not isinstance(user_id, int):
        return None

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        request.session.pop("user_id", None)
        return None
    return user


def require_user(
    request: Request, user: User | None = Depends(get_optional_user)
) -> User:
    """Halaman web hanya untuk user aktif; arahkan ke login bila belum masuk."""

    if user is None:
        target = request.url.path
        if request.url.query:
            target = f"{target}?{request.url.query}"
        raise HTTPException(
            status_code=303,
            headers={"Location": f"/login?next={quote(target, safe='')}"},
        )
    return user


def require_role(*roles: str) -> Callable[..., User]:
    """Dependency siap pakai untuk membatasi aksi berdasarkan role."""

    def _dependency(user: User = Depends(require_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=403, detail="Anda tidak memiliki izin untuk aksi ini."
            )
        return user

    return _dependency


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Header keamanan untuk seluruh respons aplikasi sendiri."""

    CSP = (
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'; "
        "img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "font-src 'self'; connect-src 'self'"
    )

    def __init__(self, app: Callable[..., Awaitable[Response]], enable_hsts: bool) -> None:
        super().__init__(app)
        self.enable_hsts = enable_hsts

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        headers = response.headers
        headers["Content-Security-Policy"] = self.CSP
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        headers["Referrer-Policy"] = "no-referrer"
        headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Resource-Policy"] = "same-origin"

        if self.enable_hsts:
            headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        # Halaman berisi data sampel; jangan disimpan di cache browser/proxy.
        if not request.url.path.startswith("/static/"):
            headers.setdefault("Cache-Control", "no-store")
        return response
