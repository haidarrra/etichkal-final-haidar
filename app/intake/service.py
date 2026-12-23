"""Alur unggahan: validasi, simpan ke karantina, catat audit, dan antrekan job."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from fastapi import Request, UploadFile
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.config import Settings
from app.intake.validator import (
    ALLOWED_EXTENSIONS,
    OOXML_PREFIX,
    IntakeRejected,
    check_signature,
    check_zip_safety,
)
from app.models import Job, Sample, User

CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
CHUNK_SIZE = 1024 * 1024
UPLOAD_ACTIONS = ("upload.accepted", "upload.duplicate", "upload.rejected")


@dataclass
class UploadOutcome:
    """Hasil satu unggahan; pesan aman ditampilkan di halaman."""

    status: str  # accepted | duplicate | rejected
    message: str
    sample_id: int | None = None


def sanitize_filename(raw: str) -> str:
    """Ambil nama dasar saja; nama asli tidak pernah dipakai sebagai path."""

    name = CONTROL_CHARS.sub("", raw.strip()).replace("\\", "/")
    name = name.rsplit("/", 1)[-1].strip().strip(".")
    if len(name) > 255:
        stem, dot, suffix = name.rpartition(".")
        if dot and 0 < len(suffix) <= 10:
            name = f"{stem[: 255 - len(suffix) - 1]}.{suffix}"
        else:
            name = name[:255]
    if not name:
        raise IntakeRejected("nama_tidak_valid", "Nama berkas tidak valid.")
    return name


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        # Berkas sementara gagal dihapus tidak boleh menggagalkan permintaan.
        pass


def _restrict_permissions(path: Path) -> None:
    """Hanya pemilik proses yang boleh membaca berkas karantina."""

    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _save_temp(
    upload: UploadFile, temp_path: Path, max_bytes: int
) -> tuple[str, int]:
    """Tulis unggahan ke berkas sementara sambil menghitung SHA-256 dan ukuran."""

    hasher = hashlib.sha256()
    size = 0
    with temp_path.open("xb") as handle:
        _restrict_permissions(temp_path)
        while True:
            chunk = upload.file.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise IntakeRejected(
                    "ukuran",
                    f"Ukuran berkas melebihi batas {max_bytes // (1024 * 1024)} MB.",
                )
            hasher.update(chunk)
            handle.write(chunk)
    if size == 0:
        raise IntakeRejected("kosong", "Berkas kosong tidak dapat dianalisis.")
    return hasher.hexdigest(), size


def _audit(
    db: Session,
    request: Request,
    actor: User,
    action: str,
    detail: dict[str, object],
    sample_id: int | None = None,
) -> None:
    record_audit(
        db,
        action,
        request=request,
        actor=actor,
        target_type="sample" if sample_id is not None else "upload",
        target_id=sample_id,
        detail=detail,
    )


def handle_upload(
    *,
    db: Session,
    upload: UploadFile,
    actor: User,
    settings: Settings,
    request: Request,
) -> UploadOutcome:
    """Proses satu unggahan. Penolakan dicatat di audit, bukan di Sample."""

    quarantine = settings.quarantine_dir
    quarantine.mkdir(parents=True, exist_ok=True)

    temp_path = quarantine / f".part-{secrets.token_hex(16)}.tmp"
    final_path: Path | None = None
    sha256 = ""
    size = 0
    filename = ""

    try:
        try:
            filename = sanitize_filename(upload.filename or "")
            extension = Path(filename).suffix.lower()
            if extension not in ALLOWED_EXTENSIONS:
                raise IntakeRejected(
                    "ekstensi",
                    "Jenis berkas tidak diizinkan. Gunakan PDF, DOCX, XLSX, "
                    "PPTX, DOC, atau XLS.",
                )

            sha256, size = _save_temp(
                upload, temp_path, settings.max_upload_mb * 1024 * 1024
            )
            kind = ALLOWED_EXTENSIONS[extension]
            check_signature(temp_path, kind)
            if kind in OOXML_PREFIX:
                check_zip_safety(temp_path, kind)
        except IntakeRejected as rejection:
            _audit(
                db,
                request,
                actor,
                "upload.rejected",
                {
                    "filename": filename,
                    "reason": rejection.reason,
                    "message": rejection.message,
                    "size_bytes": size,
                    "sha256": sha256,
                },
            )
            db.commit()
            return UploadOutcome(status="rejected", message=rejection.message)

        existing = db.scalar(select(Sample).where(Sample.sha256 == sha256))
        if existing is not None:
            _audit(
                db,
                request,
                actor,
                "upload.duplicate",
                {
                    "filename": filename,
                    "sha256": sha256,
                    "size_bytes": size,
                    "sample_id": existing.id,
                },
                existing.id,
            )
            db.commit()
            return UploadOutcome(
                status="duplicate",
                message=(
                    f"'{filename}' sudah pernah diunggah. Memakai sampel "
                    f"#{existing.id} yang sudah ada."
                ),
                sample_id=existing.id,
            )

        stored_name = f"{secrets.token_hex(16)}.bin"
        final_path = quarantine / stored_name
        os.replace(temp_path, final_path)
        _restrict_permissions(final_path)

        sample = Sample(
            sha256=sha256,
            original_name=filename,
            stored_name=stored_name,
            size_bytes=size,
            detected_kind=kind,
            uploaded_by_id=actor.id,
        )
        db.add(sample)
        db.flush()

        db.add(Job(sample_id=sample.id, status="queued"))
        _audit(
            db,
            request,
            actor,
            "upload.accepted",
            {
                "filename": filename,
                "sha256": sha256,
                "size_bytes": size,
                "kind": kind,
                "sample_id": sample.id,
            },
            sample.id,
        )
        try:
            db.commit()
        except IntegrityError:
            # Dua unggahan bersamaan dengan hash sama: pakai sampel yang menang.
            db.rollback()
            _safe_unlink(final_path)
            final_path = None
            existing = db.scalar(select(Sample).where(Sample.sha256 == sha256))
            if existing is None:
                raise
            _audit(
                db,
                request,
                actor,
                "upload.duplicate",
                {
                    "filename": filename,
                    "sha256": sha256,
                    "size_bytes": size,
                    "sample_id": existing.id,
                },
                existing.id,
            )
            db.commit()
            return UploadOutcome(
                status="duplicate",
                message=(
                    f"'{filename}' sudah pernah diunggah. Memakai sampel "
                    f"#{existing.id} yang sudah ada."
                ),
                sample_id=existing.id,
            )

        return UploadOutcome(
            status="accepted",
            message=(
                f"'{filename}' diterima dan masuk antrean analisis "
                f"(SHA-256 {sha256[:12]}...)."
            ),
            sample_id=sample.id,
        )
    except Exception:
        if final_path is not None:
            _safe_unlink(final_path)
        raise
    finally:
        # Sisa berkas sementara selalu dibersihkan, termasuk saat ditolak.
        _safe_unlink(temp_path)
