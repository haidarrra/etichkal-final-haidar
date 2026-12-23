"""Eksekusi satu job analisis di proses terpisah.

Worker memanggil modul ini lewat subprocess agar batas waktu 30 detik bisa
ditegakkan dengan mematikan proses. Bisa juga dijalankan manual:

    python -m analyzer.run_job <job_id>

Job harus sudah berstatus running (diklaim worker). Modul ini tidak menulis
audit log; worker mencatat satu entri audit per job setelah proses selesai.
"""

from __future__ import annotations

import argparse
import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from analyzer.config import AnalyzerSettings
from analyzer.parsers import UnsupportedKind, analyze_document
from analyzer.scoring import calculate_privacy, calculate_risk, has_watchlist_hit
from analyzer.types import AnalysisResult
from app.core.db import create_db_engine, create_session_factory
from app.models import Finding, Ioc, Job, Sample, SampleIoc, WatchlistEntry

logger = logging.getLogger(__name__)


class JobError(Exception):
    """Kegagalan yang aman disimpan pada kolom Job.error."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sample_path(settings: AnalyzerSettings, sample: Sample) -> Path:
    """Pastikan berkas ada dan tetap di dalam direktori karantina."""

    root = settings.quarantine_dir.resolve()
    path = (root / sample.stored_name).resolve()
    if root not in path.parents:
        raise JobError("Nama berkas karantina tidak valid.")
    if not path.is_file():
        raise JobError("Berkas karantina tidak ditemukan.")
    return path


def _simpan_ioc(db: Session, sample: Sample, result: AnalysisResult) -> None:
    """Ganti tautan IOC sampel dengan hasil analisis terbaru."""

    db.execute(delete(SampleIoc).where(SampleIoc.sample_id == sample.id))
    for item in result.iocs:
        ioc = db.scalar(
            select(Ioc).where(Ioc.type == item.type, Ioc.value == item.value)
        )
        if ioc is None:
            ioc = Ioc(type=item.type, value=item.value)
            db.add(ioc)
            db.flush()
        else:
            ioc.last_seen_at = _utcnow()
        db.add(SampleIoc(sample_id=sample.id, ioc_id=ioc.id))


def _simpan_hasil(
    db: Session, job: Job, sample: Sample, result: AnalysisResult
) -> None:
    """Simpan temuan, IOC, metadata, dan tandai job berhasil."""

    # Analisis ulang mengganti temuan lama; status false positive hilang dan
    # akan dihitung ulang pada langkah scoring.
    db.execute(delete(Finding).where(Finding.sample_id == sample.id))
    for finding in result.findings:
        db.add(
            Finding(
                sample_id=sample.id,
                rule_id=finding.rule_id,
                title=finding.title,
                severity=finding.severity,
                evidence=finding.evidence,
                attack=list(finding.attack),
                recommendation=finding.recommendation,
                rules_version=result.rules_version,
            )
        )

    _simpan_ioc(db, sample, result)

    sample.detected_kind = result.kind
    sample.rules_version = result.rules_version
    sample.meta = [
        {
            "key": item.key,
            "label": item.label,
            "value": item.value,
            "points": item.points,
        }
        for item in result.meta
    ]
    sample.entries = result.entries
    # Skor dihitung ulang dari temuan/meta + watchlist (cache DB).
    watches = db.execute(select(WatchlistEntry)).scalars().all()
    watch_hit = has_watchlist_hit(result.iocs, watches)
    risk = calculate_risk(result.findings, watchlist_hit=watch_hit)
    privacy = calculate_privacy(result.meta)
    sample.risk_score = risk.score
    sample.risk_level = risk.level
    sample.privacy_score = privacy.score
    sample.privacy_level = privacy.level
    sample.analyzed_at = _utcnow()

    job.status = "succeeded"
    job.error = None
    job.finished_at = _utcnow()


def _gagalkan(db: Session, job: Job, pesan: str) -> None:
    job.status = "failed"
    job.error = pesan[:500]
    job.finished_at = _utcnow()


def execute_job(job_id: int, settings: AnalyzerSettings) -> int:
    """Jalankan satu job yang sudah diklaim. 0 berarti berhasil."""

    engine = create_db_engine(settings.database_url)
    factory: sessionmaker[Session] = create_session_factory(engine)
    try:
        with factory() as db:
            job = db.get(Job, job_id)
            if job is None:
                logger.error("Job #%s tidak ditemukan.", job_id)
                return 2
            if job.status != "running":
                logger.error(
                    "Job #%s berstatus %s, bukan running.", job_id, job.status
                )
                return 2

            sample = job.sample
            try:
                path = _sample_path(settings, sample)
                result = analyze_document(path, sample.detected_kind or "")
            except UnsupportedKind as exc:
                _gagalkan(db, job, str(exc))
                db.commit()
                logger.warning("Job #%s gagal: %s", job_id, exc)
                return 1
            except JobError as exc:
                _gagalkan(db, job, str(exc))
                db.commit()
                logger.warning("Job #%s gagal: %s", job_id, exc)
                return 1
            except Exception:
                # Jangan simpan detail internal atau isi dokumen ke database.
                logger.exception("Job #%s gagal saat analisis.", job_id)
                _gagalkan(db, job, "Analyzer gagal membaca dokumen.")
                db.commit()
                return 1

            _simpan_hasil(db, job, sample, result)
            db.commit()
            logger.info(
                "Job #%s selesai: sampel #%s, %s temuan.",
                job_id,
                sample.id,
                len(result.findings),
            )
            return 0
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Jalankan satu job analyzer.")
    parser.add_argument("job_id", type=int)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    return execute_job(args.job_id, AnalyzerSettings.from_env())


if __name__ == "__main__":
    raise SystemExit(main())
