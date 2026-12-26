"""Halaman web utama: analisis, status antrean, IOC, riwayat, arsitektur."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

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
from app.intel.export import collect_hub_rows, export_iocs_csv, export_iocs_json_stix
from app.intel.watchlist import ensure_seed_watchlist, import_watchlist_csv, list_watchlist, recalculate_all_scores, upsert_watchlist, delete_watchlist, watchlist_hit_for_sample
from app.intake.service import UPLOAD_ACTIONS
from app.models import AuditLog, Finding, Ioc, Job, Sample, SampleIoc, User, WatchlistEntry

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

    # Hitung ulang skor (sumber kebenaran) termasuk watchlist.
    ensure_seed_watchlist(db)
    hit = watchlist_hit_for_sample(db, sample_id)
    risk = calculate_risk(findings, watchlist_hit=hit)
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


@router.get("/sampel/{sample_id}/laporan.md")
def unduh_laporan_md(
    sample_id: int,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    from app.reports.markdown import build_markdown_report

    ctx = _load_sample_detail(db, sample_id)
    if ctx is None:
        raise HTTPException(status_code=404, detail="Sampel tidak ditemukan.")
    sample = ctx["sample"]
    findings = ctx["findings"]
    ioc_rows = db.execute(
        select(Ioc).join(SampleIoc, SampleIoc.ioc_id == Ioc.id)
        .where(SampleIoc.sample_id == sample_id).order_by(Ioc.type.asc(), Ioc.value.asc())
    ).scalars().all()
    hit = watchlist_hit_for_sample(db, sample_id)
    body = build_markdown_report(sample, findings, ioc_rows, watchlist_hit=hit)
    record_audit(
        db, action="report.download", actor=user, target_type="sample", target_id=str(sample_id),
        detail={"format": "markdown", "filename": sample.original_name}, request=request,
    )
    db.commit()
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", sample.original_name)[:80] or "sampel"
    return Response(
        content=body,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="laporan-{safe_name}.md"'},
    )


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

    # Hitung ulang cache skor setelah toggle FP (termasuk watchlist).
    sample = db.get(Sample, sample_id)
    if sample is not None:
        findings = db.execute(
            select(Finding).where(Finding.sample_id == sample_id)
        ).scalars().all()
        ensure_seed_watchlist(db)
        hit = watchlist_hit_for_sample(db, sample_id)
        risk = calculate_risk(findings, watchlist_hit=hit)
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
def halaman_ioc(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    ensure_seed_watchlist(db)
    rows = collect_hub_rows(db)
    watches = list_watchlist(db)
    return render(
        request,
        "pages/ioc.html",
        {
            "user": user,
            "active": "ioc",
            "rows": rows,
            "watchlist": watches,
            "flash": pop_flash(request),
        },
    )


@router.post("/ioc/watchlist")
def tambah_watchlist(
    request: Request,
    wtype: str = Form(""),
    value: str = Form(""),
    label: str = Form(""),
    csrf_token: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    ensure_seed_watchlist(db)
    entry = upsert_watchlist(db, wtype=wtype, value=value, label=label, source="manual", created_by_id=user.id)
    if entry is None:
        request.session["flash"] = {"kind": "error", "text": "Tipe/nilai watchlist tidak valid."}
        db.rollback()
        return RedirectResponse("/ioc", status_code=303)
    recalculate_all_scores(db)
    record_audit(db, action="watchlist.upsert", actor=user, target_type="watchlist", target_id=str(entry.id),
                 detail={"type": entry.type, "value": entry.value, "label": entry.label}, request=request)
    db.commit()
    request.session["flash"] = {"kind": "ok", "text": "Watchlist diperbarui dan skor dihitung ulang."}
    return RedirectResponse("/ioc", status_code=303)


@router.post("/ioc/watchlist/{entry_id}/hapus")
def hapus_watchlist(
    entry_id: int,
    request: Request,
    csrf_token: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    row = db.get(WatchlistEntry, entry_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Entri watchlist tidak ditemukan.")
    detail = {"type": row.type, "value": row.value}
    delete_watchlist(db, entry_id)
    recalculate_all_scores(db)
    record_audit(db, action="watchlist.delete", actor=user, target_type="watchlist", target_id=str(entry_id),
                 detail=detail, request=request)
    db.commit()
    request.session["flash"] = {"kind": "ok", "text": "Entri watchlist dihapus dan skor dihitung ulang."}
    return RedirectResponse("/ioc", status_code=303)


@router.post("/ioc/watchlist/impor")
async def impor_watchlist(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    form = await request.form()
    upload = form.get("file")
    content = ""
    if hasattr(upload, "read"):
        raw = await upload.read()  # type: ignore[union-attr]
        content = raw.decode("utf-8-sig", errors="replace")
    if not content.strip():
        request.session["flash"] = {"kind": "error", "text": "Berkas CSV kosong atau tidak valid."}
        return RedirectResponse("/ioc", status_code=303)
    ensure_seed_watchlist(db)
    count = import_watchlist_csv(db, content, created_by_id=user.id)
    recalculate_all_scores(db)
    record_audit(db, action="watchlist.import", actor=user, target_type="watchlist", target_id="-",
                 detail={"count": count}, request=request)
    db.commit()
    request.session["flash"] = {"kind": "ok", "text": f"Impor watchlist selesai ({count} entri diproses)."}
    return RedirectResponse("/ioc", status_code=303)


@router.get("/ioc/export.csv")
def ekspor_ioc_csv(
    sample_id: int | None = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    ensure_seed_watchlist(db)
    rows = collect_hub_rows(db, sample_id=sample_id)
    body = export_iocs_csv(rows)
    name = f"ioc-sample-{sample_id}.csv" if sample_id else "ioc-all.csv"
    return Response(content=body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/ioc/export.json")
def ekspor_ioc_json(
    sample_id: int | None = None,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    ensure_seed_watchlist(db)
    rows = collect_hub_rows(db, sample_id=sample_id)
    body = export_iocs_json_stix(rows)
    name = f"ioc-sample-{sample_id}.stix.json" if sample_id else "ioc-all.stix.json"
    return Response(content=body, media_type="application/json; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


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
        sample_id = detail.get("sample_id")
        sample = db.get(Sample, int(sample_id)) if isinstance(sample_id, int) or (isinstance(sample_id, str) and sample_id.isdigit()) else None
        entries.append(
            {
                "id": log.id,
                "created_at": log.created_at,
                "filename": detail.get("filename") or "-",
                "kind": (sample.detected_kind if sample else None) or detail.get("detected_kind") or "-",
                "status": STATUS_LABEL.get(log.action, log.action),
                "status_code": log.action.rsplit(".", 1)[-1],
                "message": detail.get("message") or "",
                "size": _format_size(detail.get("size_bytes")),
                "sample_id": sample.id if sample else sample_id,
                "risk_score": sample.risk_score if sample else None,
                "risk_level": sample.risk_level if sample else None,
                "actor": username or "sistem",
                "ip": log.ip_address or "-",
            }
        )

    return render(
        request,
        "pages/riwayat.html",
        {"user": user, "active": "riwayat", "entries": entries},
    )


@router.get("/sanitasi", response_class=HTMLResponse)
def halaman_sanitasi(
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    samples = db.execute(select(Sample).order_by(Sample.id.desc()).limit(30)).scalars().all()
    logs = db.execute(
        select(AuditLog).where(AuditLog.action == "sanitization.run")
        .order_by(AuditLog.id.desc()).limit(20)
    ).scalars().all()
    runs: list[dict[str, object]] = []
    for log in logs:
        detail = log.detail if isinstance(log.detail, dict) else {}
        runs.append({"id": log.id, "created_at": log.created_at, **detail})
    return render(
        request,
        "pages/sanitasi.html",
        {"user": user, "active": "sanitasi", "samples": samples, "runs": runs, "flash": pop_flash(request)},
    )


def _ringkasan_analisis(path: Path, kind: str, db: Session) -> dict[str, object]:
    from analyzer.parsers import analyze_document
    from analyzer.scoring import calculate_privacy, calculate_risk

    ensure_seed_watchlist(db)
    watches = list_watchlist(db)
    result = analyze_document(path, kind)
    risk = calculate_risk(result.findings, watchlist_hit=has_watchlist_hit(result.iocs, watches))
    privacy = calculate_privacy(result.meta)
    return {
        "risk_score": risk.score,
        "risk_level": risk.level,
        "privacy_score": privacy.score,
        "privacy_level": privacy.level,
        "findings": len(result.findings),
        "iocs": len(result.iocs),
    }


@router.post("/sanitasi/{sample_id}")
def jalankan_sanitasi(
    sample_id: int,
    request: Request,
    csrf_token: str = Form(""),  # validasi oleh middleware CSRF global
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    from analyzer.sanitizer import sanitize_ooxml

    sample = db.get(Sample, sample_id)
    if sample is None:
        raise HTTPException(status_code=404, detail="Sampel tidak ditemukan.")
    kind = sample.detected_kind or ""
    if kind not in {"docx", "xlsx", "pptx"}:
        request.session["flash"] = {"kind": "error", "text": "Sanitasi PDF belum tersedia; hanya OOXML (DOCX/XLSX/PPTX)."}
        return RedirectResponse("/sanitasi", status_code=303)

    settings = request.app.state.settings
    quarantine = settings.quarantine_dir
    quarantine.mkdir(parents=True, exist_ok=True)
    src = quarantine / sample.stored_name
    if not src.is_file():
        raise HTTPException(status_code=404, detail="Berkas asli tidak ditemukan di karantina.")

    from app.core.security import client_ip
    import secrets

    original_hash = sample.sha256
    before = _ringkasan_analisis(src, kind, db)
    stored_name = f"clean-{secrets.token_hex(16)}.{kind}"
    dst = quarantine / stored_name
    try:
        actions = sanitize_ooxml(src, dst)
        after = _ringkasan_analisis(dst, kind, db)
    except Exception:
        dst.unlink(missing_ok=True)
        request.session["flash"] = {"kind": "error", "text": "Sanitasi gagal membaca dokumen."}
        return RedirectResponse("/sanitasi", status_code=303)

    if sample.sha256 != original_hash:
        raise RuntimeError("Hash berkas asli berubah saat sanitasi.")

    record_audit(
        db,
        action="sanitization.run",
        actor=user,
        target_type="sample",
        target_id=str(sample.id),
        detail={
            "sample_id": sample.id,
            "filename": sample.original_name,
            "kind": kind,
            "stored_name": stored_name,
            "actions": actions,
            "before": before,
            "after": after,
        },
        request=request,
    )
    db.commit()
    request.session["flash"] = {"kind": "ok", "text": "Sanitasi selesai; salinan bersih dianalisis ulang."}
    return RedirectResponse("/sanitasi", status_code=303)


@router.get("/sanitasi/unduh/{log_id}")
def unduh_salinan_bersih(
    log_id: int,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    from fastapi.responses import FileResponse

    log = db.get(AuditLog, log_id)
    if log is None or log.action != "sanitization.run" or not isinstance(log.detail, dict):
        raise HTTPException(status_code=404, detail="Salinan bersih tidak ditemukan.")
    stored_name = str(log.detail.get("stored_name") or "")
    filename = str(log.detail.get("filename") or "bersih")
    if not re.fullmatch(r"clean-[a-f0-9]{32}\.(docx|xlsx|pptx)", stored_name):
        raise HTTPException(status_code=400, detail="Nama berkas tidak valid.")
    path = request.app.state.settings.quarantine_dir / stored_name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Berkas bersih tidak ada di karantina.")
    record_audit(
        db, action="sanitization.download", actor=user, target_type="sample",
        target_id=str(log.detail.get("sample_id", "-")), detail={"stored_name": stored_name}, request=request,
    )
    db.commit()
    return FileResponse(path, filename=f"bersih-{filename}", media_type="application/octet-stream")


@router.get("/arsitektur", response_class=HTMLResponse)
def halaman_arsitektur(
    request: Request, user: User = Depends(require_user)
) -> Response:
    return render(
        request,
        "pages/arsitektur.html",
        {"user": user, "active": "arsitektur"},
    )
