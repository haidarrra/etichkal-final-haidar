"""Skenario uji T1-T7 lewat Intake + analyzer (Langkah E)."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import func, select

from analyzer.config import AnalyzerSettings
from analyzer.run_job import execute_job
from app.intel.watchlist import ensure_seed_watchlist
from app.models import AuditLog, Job, Sample
from scripts.make_samples import build_all
from tests.conftest import csrf_token, login

# Angka acuan AGENTS.md setelah watchlist seed aktif.
ACCEPTED = {
    "T1": (0, None),
    "T2": (70, None),
    "T3": (70, None),
    "T4": (50, None),
    "T5": (0, 100),
}
REJECTED = {
    "T6": "executable",
    "T7": "zip_bomb",
}


def _upload(client, path: Path):
    token = csrf_token(client, "/analisis")
    return client.post(
        "/analisis/unggah",
        data={"csrf_token": token},
        files={"file": (path.name, path.read_bytes(), "application/octet-stream")},
        follow_redirects=False,
    )


def test_t1_sampai_t7_hasil_sesuai_acuan(app, client, settings, tmp_path: Path) -> None:
    samples = build_all(tmp_path / "samples")
    assert login(client).status_code == 303

    with app.state.sessionmaker() as db:
        ensure_seed_watchlist(db)

    analyzer_settings = AnalyzerSettings(
        database_url=settings.database_url,
        quarantine_dir=settings.quarantine_dir,
    )

    for code, (expected_risk, expected_privacy) in ACCEPTED.items():
        path = samples[code]
        assert _upload(client, path).status_code == 303
        with app.state.sessionmaker() as db:
            sample = db.scalar(
                select(Sample).where(Sample.original_name == path.name)
            )
            assert sample is not None
            sample_id = sample.id
            job = db.scalar(select(Job).where(Job.sample_id == sample_id))
            assert job is not None
            job_id = job.id
            job.status = "running"
            db.commit()

        assert execute_job(job_id, analyzer_settings) == 0
        with app.state.sessionmaker() as db:
            done = db.get(Sample, sample_id)
            assert done is not None
            assert done.risk_score == expected_risk, code
            if expected_privacy is not None:
                assert done.privacy_score == expected_privacy, code
            assert done.rules_version

    for code, expected_reason in REJECTED.items():
        path = samples[code]
        assert _upload(client, path).status_code == 303

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == len(ACCEPTED)
        reasons = {
            row["reason"]
            for row in db.scalars(select(AuditLog.detail)).all()
            if isinstance(row, dict) and "reason" in row
        }
    assert set(REJECTED.values()).issubset(reasons)
