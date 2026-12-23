"""Halaman web utama: analisis, status antrean, IOC, riwayat, arsitektur."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from analyzer.ioc import defang
from analyzer.scoring import calculate_privacy, calculate_risk
from app.core.audit import record_audit
from app.core.deps import get_db
from app.core.security import require_user
from app.core.templating import pop_flash, render
from app.intake.service import UPLOAD_ACTIONS
from app.models import AuditLog, Finding, Ioc, Job, Sample, SampleIoc, User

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


def _load_sample_detail(db: Session, sample_id: int) -> dict[str, object] | None:
    sample = db.get(Sample, sample_id)
    if sample is None:
        return None
    findings = db.execute(
        select(Finding).where(Finding.sample_id == sample_id).order_by(Finding.id.asc())
    ).scalars().all()
    ioc_rows = db.execute(
        select(Ioc).join(SampleIoc, SampleIoc.ioc_id == Ioc.id)
        .where(SampleIoc.sample_id == sample_id)
        .order_by(Ioc.type.asc(), Ioc.value.asc())
    ).scalars().all()

    # Hitung ulang skor (sumber kebenaran). Watchlist match dihitung di Langkah B.
    risk = calculate_risk(findings, watchlist_hit=False)
    privacy = calculate_privacy(sample.meta or [])

    # Perbarui cache DB jika berubah.
    changed = (
        sample.risk_score != risk.score
        or sample.risk_level != risk.level
        or sample.privacy_score != privacy.score
        or sample.privacy_level != privacy.level
    )
    if changed:
        sample.risk_score = risk.score
        sample.risk_level = risk.level
        sample.privacy_score = privacy.score
        sample.privacy_level = privacy.level
        db.commit()

    return {
        "sample": sample,
        "findings": findings,
        "iocs": [{"id": i.id, "type": i.type, "value": i.value, "defanged": defang(i.value, i.type)} for i in ioc_rows],
        "risk": risk,
        "privacy": privacy,
    }


@router.get("/sampel/{sample_id}", response_class=HTMLResponse)
def halaman_hasil(
    sample_id: int,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    ctx = _load_sample_detail(db, sample_id)
    if ctx is None:
        raise HTTPException(status_code=404, detail="Sampel tidak ditemukan.")
    ctx.update({"user": user, "active": "analisis", "flash": pop_flash(request)})
    return render(request, "pages/hasil.html", ctx)


@router.post("/sampel/{sample_id}/temuan/{finding_id}/false-positive")
def toggle_false_positive(
    sample_id: int,
    finding_id: int,
    request: Request,
    csrf_token: str = Form(""),  # dibaca agar field ada; validasi oleh middleware CSRF global
    note: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:

    finding = db.get(Finding, finding_id)
    if finding is None or finding.sample_id != sample_id:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")

    finding.false_positive = not finding.false_positive
    finding.fp_note = note.strip() or None
    finding.fp_by_id = user.id if finding.false_positive else None
    finding.fp_at = datetime.now(timezone.utc) if finding.false_positive else None

    # Hitung ulang cache skor setelah toggle FP.
    sample = db.get(Sample, sample_id)
    if sample is not None:
        findings = db.execute(
            select(Finding).where(Finding.sample_id == sample_id)
        ).scalars().all()
        risk = calculate_risk(findings, watchlist_hit=False)
        privacy = calculate_privacy(sample.meta or [])
        sample.risk_score = risk.score
        sample.risk_level = risk.level
        sample.privacy_score = privacy.score
        sample.privacy_level = privacy.level

    record_audit(
        db,
        action="finding.false_positive",
        actor=user,
        target_type="finding",
        target_id=str(finding_id),
        detail={"sample_id": sample_id, "false_positive": finding.false_positive, "rule_id": finding.rule_id},
        request=request,
    )
    db.commit()
    return RedirectResponse(f"/sampel/{sample_id}", status_code=303)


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
