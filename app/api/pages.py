"""Halaman web utama: analisis, status antrean, IOC, riwayat, arsitektur."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import require_user
from app.core.templating import pop_flash, render
from app.intake.service import UPLOAD_ACTIONS
from app.models import AuditLog, Job, Sample, User

router = APIRouter()

STATUS_LABEL = {
    "upload.accepted": "Diterima",
    "upload.duplicate": "Duplikat",
    "upload.rejected": "Ditolak",
}

JOB_LABEL = {
    "queued": "Antre",
    "running": "Berjalan",
    "succeeded": "Selesai",
    "failed": "Gagal",
}

JOB_BADGE = {
    "queued": "warn",
    "running": "info",
    "succeeded": "ok",
    "failed": "bad",
}


def _format_size(value: object) -> str:
    """Ukuran berkas untuk tabel riwayat."""

    if not isinstance(value, int) or value < 0:
        return "-"
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / (1024 * 1024):.1f} MB"


def _job_status_context(db: Session) -> dict[str, object]:
    """Data kartu status antrean; dipakai halaman dan partial HTMX."""

    rows = db.execute(
        select(Job, Sample)
        .join(Sample, Job.sample_id == Sample.id)
        .order_by(Job.created_at.desc(), Job.id.desc())
        .limit(10)
    ).all()

    counts = {status: 0 for status in JOB_LABEL}
    for status, total in db.execute(
        select(Job.status, func.count()).group_by(Job.status)
    ).all():
        if status in counts:
            counts[status] = total

    jobs = [
        {
            "id": job.id,
            "sample_id": sample.id,
            "name": sample.original_name,
            "kind": sample.detected_kind,
            "status": job.status,
            "label": JOB_LABEL.get(job.status, job.status),
            "badge": JOB_BADGE.get(job.status, "warn"),
            "attempts": job.attempts,
            "error": job.error,
            "created_at": job.created_at,
            "finished_at": job.finished_at,
        }
        for job, sample in rows
    ]
    return {"jobs": jobs, "counts": counts}


@router.get("/", include_in_schema=False)
def index(user: User = Depends(require_user)) -> Response:
    return RedirectResponse("/analisis", status_code=303)


@router.get("/analisis", response_class=HTMLResponse)
def halaman_analisis(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    settings = request.app.state.settings
    context: dict[str, object] = {
        "user": user,
        "active": "analisis",
        "max_upload_mb": settings.max_upload_mb,
        "flash": pop_flash(request),
    }
    context.update(_job_status_context(db))
    return render(request, "pages/analisis.html", context)


@router.get("/analisis/status", response_class=HTMLResponse)
def status_analisis(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    """Partial HTMX: daftar job terbaru dan jumlah per status."""

    return render(request, "partials/job_status.html", _job_status_context(db))


@router.get("/ioc", response_class=HTMLResponse)
def halaman_ioc(request: Request, user: User = Depends(require_user)) -> Response:
    return render(request, "pages/ioc.html", {"user": user, "active": "ioc"})


@router.get("/riwayat", response_class=HTMLResponse)
def halaman_riwayat(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    rows = db.execute(
        select(AuditLog, User.username)
        .outerjoin(User, AuditLog.actor_user_id == User.id)
        .where(AuditLog.action.in_(UPLOAD_ACTIONS))
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(100)
    ).all()

    entries: list[dict[str, object]] = []
    for log, username in rows:
        detail = log.detail if isinstance(log.detail, dict) else {}
        entries.append(
            {
                "id": log.id,
                "created_at": log.created_at,
                "filename": detail.get("filename") or "-",
                "status": STATUS_LABEL.get(log.action, log.action),
                "status_code": log.action.rsplit(".", 1)[-1],
                "message": detail.get("message") or "",
                "size": _format_size(detail.get("size_bytes")),
                "sample_id": detail.get("sample_id"),
                "actor": username or "sistem",
                "ip": log.ip_address or "-",
            }
        )

    return render(
        request,
        "pages/riwayat.html",
        {"user": user, "active": "riwayat", "entries": entries},
    )


@router.get("/arsitektur", response_class=HTMLResponse)
def halaman_arsitektur(
    request: Request, user: User = Depends(require_user)
) -> Response:
    return render(
        request,
        "pages/arsitektur.html",
        {"user": user, "active": "arsitektur"},
    )
