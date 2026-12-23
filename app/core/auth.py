"""Login, logout, dan audit autentikasi."""

from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.deps import get_db
from app.core.security import (
    SlidingWindowRateLimiter,
    client_ip,
    dummy_verify,
    get_optional_user,
    require_user,
    safe_next_url,
    verify_password,
)
from app.core.templating import render
from app.models import User, utcnow

router = APIRouter()


def _halaman_login(
    request: Request,
    *,
    next_url: str,
    error: str | None = None,
    username: str = "",
    status_code: int = 200,
) -> Response:
    return render(
        request,
        "login.html",
        {
            "user": None,
            "next": safe_next_url(next_url),
            "error": error,
            "username": username,
        },
        status_code=status_code,
    )


@router.get("/login", response_class=HTMLResponse)
def login_form(
    request: Request,
    next_url: Annotated[str, Query(alias="next")] = "",
    user: User | None = Depends(get_optional_user),
) -> Response:
    if user is not None:
        return RedirectResponse("/analisis", status_code=303)
    return _halaman_login(request, next_url=next_url)


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    db: Session = Depends(get_db),
    next_url: Annotated[str, Form(alias="next")] = "",
) -> Response:
    username_clean = username.strip().lower()[:64]
    ip = client_ip(request)

    ip_limiter: SlidingWindowRateLimiter = request.app.state.login_limiter_ip
    user_limiter: SlidingWindowRateLimiter = request.app.state.login_limiter_user
    user_key = f"{ip}|{username_clean}"

    retry = max(ip_limiter.retry_after(ip), user_limiter.retry_after(user_key))
    if retry:
        record_audit(
            db,
            "login.rate_limited",
            request=request,
            detail={"username": username_clean},
        )
        db.commit()
        raise HTTPException(
            status_code=429,
            detail="Terlalu banyak percobaan masuk. Tunggu sebentar lalu coba lagi.",
            headers={"Retry-After": str(retry)},
        )

    user = db.scalar(select(User).where(User.username == username_clean))

    # Verifikasi tetap dijalankan untuk username yang tidak ada agar waktu
    # respons tidak membocorkan apakah akun tersebut terdaftar.
    valid = (
        verify_password(user.password_hash, password)
        if user is not None
        else dummy_verify(password)
    )

    if user is None or not valid or not user.is_active:
        ip_limiter.record_failure(ip)
        user_limiter.record_failure(user_key)
        record_audit(
            db,
            "login.failed",
            request=request,
            detail={
                "username": username_clean,
                "reason": "kredensial" if user is not None else "tidak-dikenal",
            },
        )
        db.commit()
        return _halaman_login(
            request,
            next_url=next_url,
            error="Nama pengguna atau kata sandi salah.",
            username=username_clean,
            status_code=401,
        )

    ip_limiter.reset(ip)
    user_limiter.reset(user_key)

    # Ganti session sepenuhnya setelah login untuk mencegah session fixation.
    request.session.clear()
    request.session["user_id"] = user.id
    request.session["csrf_token"] = secrets.token_urlsafe(32)

    user.last_login_at = utcnow()
    record_audit(
        db,
        "login.success",
        request=request,
        actor=user,
        detail={"username": user.username, "role": user.role},
    )
    db.commit()

    return RedirectResponse(safe_next_url(next_url), status_code=303)


@router.post("/logout")
def logout(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    record_audit(
        db,
        "logout",
        request=request,
        actor=user,
        detail={"username": user.username},
    )
    db.commit()
    request.session.clear()
    return RedirectResponse("/login", status_code=303)
