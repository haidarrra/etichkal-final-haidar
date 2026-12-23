"""Worker analyzer: klaim job, jalankan proses terpisah, catat hasil.

Batas waktu per job ditegakkan di proses induk: subprocess dimatikan saat
melewati ANALYZER_JOB_TIMEOUT_SECONDS, lalu job ditandai failed.

Jalankan sekali:  python -m analyzer.worker --once
Terus-menerus:   python -m analyzer.worker
"""

from __future__ import annotations

import argparse
import logging
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from analyzer.config import AnalyzerSettings
from app.core.db import create_db_engine, create_session_factory
from app.models import AuditLog, Job

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMMAND = (sys.executable, "-m", "analyzer.run_job")


@dataclass(frozen=True, slots=True)
class JobOutcome:
    """Hasil eksekusi subprocess analyzer."""

    ok: bool
    error: str | None = None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def claim_next_job(
    factory: sessionmaker[Session], worker_name: str
) -> int | None:
    """Klaim satu job queued secara atomik; None jika antrean kosong."""

    with factory() as db:
        candidate = db.scalar(
            select(Job.id)
            .where(Job.status == "queued")
            .order_by(Job.created_at, Job.id)
            .limit(1)
        )
        if candidate is None:
            return None

        # Kondisi status di WHERE mencegah dua worker mengambil job yang sama.
        result = db.execute(
            update(Job)
            .where(Job.id == candidate, Job.status == "queued")
            .values(
                status="running",
                started_at=_utcnow(),
                attempts=Job.attempts + 1,
                worker=worker_name,
            )
        )
        if result.rowcount != 1:
            db.rollback()
            return None
        db.commit()
        return candidate


def run_job_subprocess(
    job_id: int,
    settings: AnalyzerSettings,
    *,
    command: tuple[str, ...] | None = None,
) -> JobOutcome:
    """Jalankan analyzer untuk satu job dengan batas waktu yang tegas.

    Parameter `command` hanya dipakai tes untuk mensimulasikan proses yang
    menggantung; produksi memakai `python -m analyzer.run_job`.
    """

    prefix = list(command) if command is not None else list(DEFAULT_COMMAND)
    command_line = [*prefix, str(job_id)]

    env = os.environ.copy()
    env["DATABASE_URL"] = settings.database_url
    env["QUARANTINE_DIR"] = str(settings.quarantine_dir)
    env.setdefault("PYTHONUNBUFFERED", "1")

    try:
        completed = subprocess.run(
            command_line,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=settings.job_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning(
            "Job #%s melewati batas %s detik dan dihentikan.",
            job_id,
            settings.job_timeout_seconds,
        )
        return JobOutcome(
            ok=False,
            error=(
                "Analisis melewati batas waktu "
                f"{settings.job_timeout_seconds} detik dan dihentikan."
            ),
        )
    except OSError:
        logger.exception("Job #%s tidak dapat menjalankan analyzer.", job_id)
        return JobOutcome(ok=False, error="Analyzer tidak dapat dijalankan.")

    if completed.returncode != 0:
        # Simpan hanya ringkasan; stderr bisa panjang dan tidak perlu masuk DB.
        logger.warning(
            "Job #%s berhenti dengan kode %s.", job_id, completed.returncode
        )
        return JobOutcome(
            ok=False,
            error=f"Analyzer berhenti dengan kode {completed.returncode}.",
        )
    return JobOutcome(ok=True)


def _finalize_job(
    factory: sessionmaker[Session], job_id: int, outcome: JobOutcome, worker_name: str
) -> None:
    """Pastikan job tidak tertinggal running dan catat satu entri audit."""

    with factory() as db:
        job = db.get(Job, job_id)
        if job is None:
            logger.error("Job #%s hilang sebelum hasil dicatat.", job_id)
            return

        if job.status == "running":
            if outcome.ok:
                # Proses keluar 0 tetapi tidak menyimpan hasil: tetap gagal.
                job.status = "failed"
                job.error = "Analyzer selesai tanpa menyimpan hasil."
            else:
                job.status = "failed"
                job.error = (outcome.error or "Analisis gagal.")[:500]
            job.finished_at = _utcnow()

        action = (
            "analysis.succeeded" if job.status == "succeeded" else "analysis.failed"
        )
        db.add(
            AuditLog(
                actor_user_id=None,
                action=action,
                target_type="sample",
                target_id=str(job.sample_id),
                detail={
                    "job_id": job.id,
                    "status": job.status,
                    "worker": worker_name,
                    "error": job.error,
                },
            )
        )
        db.commit()


def process_queue(
    factory: sessionmaker[Session],
    settings: AnalyzerSettings,
    *,
    command: tuple[str, ...] | None = None,
) -> int:
    """Proses semua job yang tersedia saat ini; kembalikan jumlah job."""

    processed = 0
    while True:
        job_id = claim_next_job(factory, settings.worker_name)
        if job_id is None:
            return processed
        outcome = run_job_subprocess(job_id, settings, command=command)
        _finalize_job(factory, job_id, outcome, settings.worker_name)
        processed += 1


def worker_loop(
    settings: AnalyzerSettings,
    *,
    once: bool = False,
    command: tuple[str, ...] | None = None,
) -> int:
    """Loop worker. Dengan once=True, keluar setelah antrean kosong."""

    engine = create_db_engine(settings.database_url)
    factory: sessionmaker[Session] = create_session_factory(engine)
    try:
        while True:
            processed = process_queue(factory, settings, command=command)
            if once:
                return processed
            if processed == 0:
                time.sleep(settings.poll_interval_seconds)
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Worker analyzer DocSentinel.")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Proses antrean yang ada lalu keluar (untuk demo/uji).",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = AnalyzerSettings.from_env()
    try:
        processed = worker_loop(settings, once=args.once)
    except KeyboardInterrupt:
        logger.info("Worker dihentikan.")
        return 0
    if args.once:
        logger.info("%s job diproses.", processed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
