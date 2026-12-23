"""Uji worker analyzer end-to-end dan halaman status antrean."""

from __future__ import annotations

import hashlib
import itertools
import sys
from pathlib import Path

import pytest
from sqlalchemy import func, select

from analyzer.config import AnalyzerSettings
from analyzer.parsers import UnsupportedKind, analyze_document
from analyzer.types import AnalysisResult, Finding as ResultFinding
from analyzer.worker import claim_next_job, worker_loop
from app.core.db import Base, create_db_engine, create_session_factory
from app.models import AuditLog, Finding, Ioc, Job, Sample, SampleIoc
from tests.conftest import login

COUNTER = itertools.count(1)


def make_settings(tmp_path: Path, **overrides: object) -> AnalyzerSettings:
    values: dict[str, object] = {
        "database_url": f"sqlite:///{(tmp_path / 'analyzer.db').as_posix()}",
        "quarantine_dir": tmp_path / "quarantine",
        "job_timeout_seconds": 10,
        "poll_interval_seconds": 0.1,
        "worker_name": "uji-worker",
    }
    values.update(overrides)
    settings = AnalyzerSettings(**values)  # type: ignore[arg-type]
    settings.quarantine_dir.mkdir(parents=True, exist_ok=True)

    engine = create_db_engine(settings.database_url)
    Base.metadata.create_all(engine)
    engine.dispose()
    return settings


@pytest.fixture()
def analyzer_env(tmp_path: Path) -> AnalyzerSettings:
    return make_settings(tmp_path)


def make_clean_pdf() -> bytes:
    """PDF minimal valid untuk uji alur worker."""

    import pikepdf

    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(595, 842))
    pdf.docinfo["/Title"] = "Laporan Bersih"
    out = Path(pdf.filename) if False else None  # no-op for type checkers
    import io

    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def seed_job(
    settings: AnalyzerSettings,
    *,
    name: str = "contoh.pdf",
    kind: str = "pdf",
    content: bytes | None = None,
    create_file: bool = True,
    status: str = "queued",
) -> tuple[int, int]:
    """Buat Sample + Job dan (opsional) berkas di karantina."""

    number = next(COUNTER)
    body = content if content is not None else make_clean_pdf()
    stored = f"{number:032x}.bin"
    if create_file:
        (settings.quarantine_dir / stored).write_bytes(body)

    engine = create_db_engine(settings.database_url)
    try:
        with create_session_factory(engine)() as db:
            sample = Sample(
                sha256=hashlib.sha256(f"{number}".encode() + body).hexdigest(),
                original_name=name,
                stored_name=stored,
                size_bytes=len(body),
                detected_kind=kind,
            )
            db.add(sample)
            db.flush()
            job = Job(
                sample_id=sample.id,
                status=status,
                attempts=0 if status == "queued" else 1,
            )
            db.add(job)
            db.commit()
            return job.id, sample.id
    finally:
        engine.dispose()


def job_state(settings: AnalyzerSettings, job_id: int) -> dict[str, object]:
    engine = create_db_engine(settings.database_url)
    try:
        with create_session_factory(engine)() as db:
            job = db.get(Job, job_id)
            assert job is not None
            sample = db.get(Sample, job.sample_id)
            assert sample is not None
            findings = db.scalar(
                select(func.count())
                .select_from(Finding)
                .where(Finding.sample_id == sample.id)
            )
            audits = list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))
            return {
                "status": job.status,
                "error": job.error,
                "attempts": job.attempts,
                "worker": job.worker,
                "started_at": job.started_at,
                "finished_at": job.finished_at,
                "sample_id": sample.id,
                "kind": sample.detected_kind,
                "analyzed_at": sample.analyzed_at,
                "rules_version": sample.rules_version,
                "meta": sample.meta,
                "entries": sample.entries,
                "findings": findings,
                "audits": audits,
            }
    finally:
        engine.dispose()


def test_worker_memproses_job_pdf_bersih_end_to_end(
    analyzer_env: AnalyzerSettings,
) -> None:
    job_id, sample_id = seed_job(analyzer_env)

    assert worker_loop(analyzer_env, once=True) == 1

    state = job_state(analyzer_env, job_id)
    assert state["status"] == "succeeded"
    assert state["error"] is None
    assert state["attempts"] == 1
    assert state["worker"] == "uji-worker"
    assert state["started_at"] is not None
    assert state["finished_at"] is not None
    assert state["sample_id"] == sample_id
    assert state["analyzed_at"] is not None
    assert state["rules_version"] == "2026-12-step7-1"
    assert isinstance(state["meta"], list)
    assert state["entries"] == 0
    assert state["kind"] == "pdf"
    # PDF bersih tidak memicu temuan berbahaya.
    assert state["findings"] == 0
    assert state["audits"] == ["analysis.succeeded"]


def test_worker_menandai_job_gagal_saat_timeout(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, job_timeout_seconds=1)
    job_id, _ = seed_job(settings)

    # Proses pengganti yang sengaja menggantung melewati batas 1 detik.
    slow = (sys.executable, "-c", "import time; time.sleep(5)")
    assert worker_loop(settings, once=True, command=slow) == 1

    state = job_state(settings, job_id)
    assert state["status"] == "failed"
    assert "batas waktu" in str(state["error"])
    assert state["finished_at"] is not None
    assert state["attempts"] == 1
    assert state["audits"] == ["analysis.failed"]


def test_job_tanpa_berkas_karantina_ditandai_gagal(
    analyzer_env: AnalyzerSettings,
) -> None:
    job_id, _ = seed_job(analyzer_env, create_file=False)

    assert worker_loop(analyzer_env, once=True) == 1

    state = job_state(analyzer_env, job_id)
    assert state["status"] == "failed"
    assert "tidak ditemukan" in str(state["error"])
    assert state["audits"] == ["analysis.failed"]


def test_analisis_ulang_mengganti_temuan_lama(analyzer_env: AnalyzerSettings) -> None:
    job_id, sample_id = seed_job(analyzer_env)
    engine = create_db_engine(analyzer_env.database_url)
    try:
        with create_session_factory(engine)() as db:
            db.add(
                Finding(
                    sample_id=sample_id,
                    rule_id="pdf.js.lama",
                    title="Temuan lama",
                    severity="high",
                    evidence="",
                    attack=[],
                    recommendation="",
                    rules_version="stub-0",
                )
            )
            db.commit()
    finally:
        engine.dispose()

    assert worker_loop(analyzer_env, once=True) == 1
    assert job_state(analyzer_env, job_id)["findings"] == 0


def test_worker_antrean_kosong_tidak_menunggu(
    analyzer_env: AnalyzerSettings,
) -> None:
    assert worker_loop(analyzer_env, once=True) == 0


def test_claim_hanya_untuk_job_queued(analyzer_env: AnalyzerSettings) -> None:
    running_id, _ = seed_job(analyzer_env, status="running")
    queued_id, _ = seed_job(analyzer_env)

    engine = create_db_engine(analyzer_env.database_url)
    try:
        factory = create_session_factory(engine)
        assert claim_next_job(factory, "uji") == queued_id
        assert claim_next_job(factory, "uji") is None
    finally:
        engine.dispose()

    assert job_state(analyzer_env, running_id)["attempts"] == 1


def test_pdf_rusak_tidak_crash_pada_dispatcher(tmp_path: Path) -> None:
    path = tmp_path / "dokumen.pdf"
    # Isi bukan PDF valid: parser harus aman (tidak crash) dan tetap bertipe PDF.
    path.write_bytes(b"bukan pdf")

    result = analyze_document(path, "pdf")
    assert result.kind == "pdf"
    assert isinstance(result.findings, tuple)
    # Parser sungguhan memakai versi rules; stub lama tidak lagi dipakai.
    assert result.rules_version != "stub-1"

    assert analyze_document(path, "docx").kind == "docx"

    with pytest.raises(UnsupportedKind):
        analyze_document(path, "exe")


def test_analysis_result_menolak_aturan_ganda() -> None:
    finding = ResultFinding(
        rule_id="pdf.js", title="JavaScript", severity="high"
    )
    with pytest.raises(ValueError):
        AnalysisResult(kind="pdf", findings=(finding, finding))
    with pytest.raises(ValueError):
        AnalysisResult(
            kind="pdf",
            findings=(
                ResultFinding(
                    rule_id="pdf.js", title="JavaScript", severity="berat"
                ),
            ),
        )


def test_sqlite_memakai_wal_dan_busy_timeout(
    analyzer_env: AnalyzerSettings,
) -> None:
    engine = create_db_engine(analyzer_env.database_url)
    try:
        with engine.connect() as connection:
            assert (
                connection.exec_driver_sql("PRAGMA journal_mode").scalar()
                == "wal"
            )
            assert (
                connection.exec_driver_sql("PRAGMA busy_timeout").scalar()
                == 5000
            )
    finally:
        engine.dispose()


def _seed_for_page(app, *, name: str = "contoh-status.pdf") -> tuple[int, int]:
    engine = app.state.engine
    with app.state.sessionmaker() as db:
        sample = Sample(
            sha256=hashlib.sha256(name.encode()).hexdigest(),
            original_name=name,
            stored_name=f"{next(COUNTER):032x}.bin",
            size_bytes=128,
            detected_kind="pdf",
        )
        db.add(sample)
        db.flush()
        job = Job(sample_id=sample.id, status="queued")
        db.add(job)
        db.commit()
        return job.id, sample.id


def test_halaman_analisis_menampilkan_status_dan_partial(app, client) -> None:
    _seed_for_page(app)
    assert login(client).status_code == 303

    page = client.get("/analisis")
    assert page.status_code == 200
    assert 'id="job-status"' in page.text
    assert 'hx-get="/analisis/status"' in page.text
    assert "Status antrean" in page.text
    assert "contoh-status.pdf" in page.text
    assert "Antre 1" in page.text

    partial = client.get("/analisis/status", headers={"HX-Request": "true"})
    assert partial.status_code == 200
    assert "contoh-status.pdf" in partial.text
    assert "Antre 1" in partial.text
    assert "Selesai 0" in partial.text


def test_status_butuh_login_dan_htmx_diarahkan_ke_login(client) -> None:
    response = client.get("/analisis/status", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?next=")

    htmx = client.get("/analisis/status", headers={"HX-Request": "true"})
    assert htmx.status_code == 200
    assert htmx.headers["hx-redirect"].startswith("/login?next=")
    assert "name=\"csrf_token\"" not in htmx.text


def test_job_gagal_tampil_dengan_keterangan(app, client) -> None:
    job_id, _ = _seed_for_page(app, name="gagal.pdf")
    with app.state.sessionmaker() as db:
        job = db.get(Job, job_id)
        assert job is not None
        job.status = "failed"
        job.error = "Analisis melewati batas waktu 30 detik dan dihentikan."
        db.commit()

    assert login(client).status_code == 303
    page = client.get("/analisis/status")
    assert page.status_code == 200
    assert "Gagal 1" in page.text
    assert "melewati batas waktu" in page.text


def test_ioc_lama_dihapus_saat_analisis_ulang(analyzer_env: AnalyzerSettings) -> None:
    job_id, sample_id = seed_job(analyzer_env)
    engine = create_db_engine(analyzer_env.database_url)
    try:
        with create_session_factory(engine)() as db:
            ioc = Ioc(type="domain", value="evil-lab.example")
            db.add(ioc)
            db.flush()
            db.add(SampleIoc(sample_id=sample_id, ioc_id=ioc.id))
            db.commit()
    finally:
        engine.dispose()

    assert worker_loop(analyzer_env, once=True) == 1

    engine = create_db_engine(analyzer_env.database_url)
    try:
        with create_session_factory(engine)() as db:
            links = db.scalar(
                select(func.count())
                .select_from(SampleIoc)
                .where(SampleIoc.sample_id == sample_id)
            )
            # Stub belum menghasilkan IOC; tautan lama tidak boleh tertinggal.
            assert links == 0
    finally:
        engine.dispose()

    assert job_state(analyzer_env, job_id)["status"] == "succeeded"
