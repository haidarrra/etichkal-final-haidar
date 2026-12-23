"""Rute unggahan dokumen. Analisis isi dilakukan analyzer pada langkah lain."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import SlidingWindowRateLimiter, require_user
from app.core.templating import set_flash
from app.intake.service import handle_upload
from app.models import User

router = APIRouter()


@router.post("/analisis/unggah")
def unggah(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    limiter: SlidingWindowRateLimiter = request.app.state.upload_limiter
    key = f"user:{user.id}"
    retry = limiter.retry_after(key)
    if retry:
        raise HTTPException(
            status_code=429,
            detail="Terlalu banyak unggahan. Tunggu sebentar lalu coba lagi.",
            headers={"Retry-After": str(retry)},
        )

    if not file.filename:
        set_flash(request, "error", "Pilih berkas terlebih dahulu.")
        return RedirectResponse("/analisis", status_code=303)

    limiter.record(key)
    outcome = handle_upload(
        db=db,
        upload=file,
        actor=user,
        settings=request.app.state.settings,
        request=request,
    )

    if outcome.status == "rejected":
        set_flash(request, "error", outcome.message)
    elif outcome.status == "duplicate":
        set_flash(request, "warn", outcome.message)
    else:
        set_flash(request, "ok", outcome.message)
    return RedirectResponse("/analisis", status_code=303)
