"""Intake: validasi unggahan, karantina, duplikat, audit, dan rate limit."""

from __future__ import annotations

import hashlib
import re
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from sqlalchemy import func, select

from app.models import AuditLog, Job, Sample
from tests.conftest import csrf_token, login

STORED_NAME = re.compile(r"^[0-9a-f]{32}\.bin$")


def make_pdf(body: bytes = b"1 0 obj\n<< /Type /Catalog >>\nendobj\n") -> bytes:
    return b"%PDF-1.4\n" + body + b"\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"


def make_ooxml(kind: str = "docx") -> bytes:
    prefix = {"docx": "word", "xlsx": "xl", "pptx": "ppt"}[kind]
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(f"{prefix}/document.xml", "<dokumen/>")
    return buffer.getvalue()


def make_zip_bomb() -> bytes:
    """OOXML dengan satu entri 8 MB nol; rasio kompresi jauh di atas 100:1."""

    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", b"\x00" * (8 * 1024 * 1024))
    return buffer.getvalue()


def upload(client, filename: str, content: bytes, *, follow_redirects: bool = False):
    token = csrf_token(client, "/analisis")
    return client.post(
        "/analisis/unggah",
        data={"csrf_token": token},
        files={"file": (filename, content, "application/octet-stream")},
        follow_redirects=follow_redirects,
    )


def audit_actions(app) -> list[str]:
    with app.state.sessionmaker() as db:
        return list(db.scalars(select(AuditLog.action)).all())


def audit_reasons(app) -> list[str]:
    with app.state.sessionmaker() as db:
        rows = db.scalars(select(AuditLog.detail)).all()
    return [row["reason"] for row in rows if isinstance(row, dict) and "reason" in row]


def test_unggah_pdf_valid_membuat_sample_dan_job(app, client, settings):
    assert login(client).status_code == 303

    content = make_pdf()
    response = upload(client, "laporan.pdf", content)
    assert response.status_code == 303
    assert response.headers["location"] == "/analisis"

    halaman = client.get("/analisis")
    assert halaman.status_code == 200
    assert "diterima dan masuk antrean" in halaman.text
    assert "laporan.pdf" in halaman.text

    with app.state.sessionmaker() as db:
        sample = db.scalar(select(Sample))
        assert sample is not None
        assert sample.sha256 == hashlib.sha256(content).hexdigest()
        assert sample.original_name == "laporan.pdf"
        assert STORED_NAME.fullmatch(sample.stored_name)
        assert sample.detected_kind == "pdf"
        assert sample.size_bytes == len(content)
        job = db.scalar(select(Job))
        assert job is not None and job.status == "queued"
        assert job.sample_id == sample.id
        stored_name = sample.stored_name

    stored = settings.quarantine_dir / stored_name
    assert stored.is_file()
    assert stored.read_bytes() == content
    assert "upload.accepted" in audit_actions(app)


def test_berkas_kosong_ditolak_tanpa_sample(app, client, settings):
    assert login(client).status_code == 303
    response = upload(client, "kosong.pdf", b"", follow_redirects=True)
    assert "Berkas kosong" in response.text

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == 0
    assert list(settings.quarantine_dir.iterdir()) == []
    assert "kosong" in audit_reasons(app)


def test_pdf_berisi_header_mz_ditolak_sebagai_eksekutabel(app, client, settings):
    assert login(client).status_code == 303
    content = b"MZ\x90\x00" + b"\x00" * 200 + b"%PDF-1.4\n%%EOF\n"

    response = upload(client, "t6.pdf", content, follow_redirects=True)
    assert "program eksekutabel" in response.text

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == 0
    assert list(settings.quarantine_dir.iterdir()) == []
    assert "executable" in audit_reasons(app)


def test_ooxml_rasio_kompresi_ekstrem_ditolak(app, client, settings):
    assert login(client).status_code == 303

    response = upload(client, "t7.docx", make_zip_bomb(), follow_redirects=True)
    assert "rasio kompresi" in response.text.lower()

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == 0
        assert db.scalar(select(func.count()).select_from(Job)) == 0
    # Tidak ada berkas tersisa: pemeriksaan memakai central directory.
    assert list(settings.quarantine_dir.iterdir()) == []
    assert "zip_bomb" in audit_reasons(app)


def test_ukuran_melebihi_batas_ditolak(app, client, settings):
    assert login(client).status_code == 303
    app.state.settings.max_upload_mb = 1

    content = make_pdf(b"A" * (1024 * 1024 + 200_000))
    response = upload(client, "besar.pdf", content, follow_redirects=True)
    assert "melebihi batas 1 MB" in response.text

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == 0
    assert list(settings.quarantine_dir.iterdir()) == []
    assert "ukuran" in audit_reasons(app)


def test_nama_berbahaya_hanya_disimpan_sebagai_teks(app, client, settings):
    assert login(client).status_code == 303

    response = upload(client, "../../evil.pdf", make_pdf(), follow_redirects=True)
    assert "diterima" in response.text.lower()

    with app.state.sessionmaker() as db:
        sample = db.scalar(select(Sample))
        assert sample is not None
        assert sample.original_name == "evil.pdf"
        assert STORED_NAME.fullmatch(sample.stored_name)
        assert sample.stored_name != sample.original_name

    # Hanya satu berkas di dalam karantina; tidak ada path traversal.
    files = list(settings.quarantine_dir.iterdir())
    assert len(files) == 1
    assert files[0].parent == settings.quarantine_dir
    assert not (settings.quarantine_dir.parent / "evil.pdf").exists()


def test_nama_berbahaya_di_escape_saat_ditampilkan(app, client):
    assert login(client).status_code == 303
    response = upload(
        client,
        "<img src=x onerror=alert(1)>.pdf",
        make_pdf(),
        follow_redirects=True,
    )
    assert "&lt;img" in response.text
    assert "<img src=x onerror" not in response.text


def test_duplikat_memakai_sample_yang_sama(app, client, settings):
    assert login(client).status_code == 303
    content = make_pdf()

    assert upload(client, "sama.pdf", content).status_code == 303
    kedua = upload(client, "salinan.pdf", content, follow_redirects=True)
    assert "sudah pernah diunggah" in kedua.text

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == 1
        assert db.scalar(select(func.count()).select_from(Job)) == 1
        sample = db.scalar(select(Sample))
        assert sample is not None
        # Nama asli dari unggahan pertama dipertahankan.
        assert sample.original_name == "sama.pdf"

    assert len(list(settings.quarantine_dir.iterdir())) == 1
    assert "upload.duplicate" in audit_actions(app)


def test_ekstensi_dan_magic_tidak_cocok_ditolak(app, client, settings):
    assert login(client).status_code == 303

    salah_ekstensi = upload(client, "catatan.txt", b"halo", follow_redirects=True)
    assert "tidak diizinkan" in salah_ekstensi.text

    png_palsu = upload(
        client,
        "gambar.pdf",
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,
        follow_redirects=True,
    )
    assert "bukan PDF" in png_palsu.text

    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(Sample)) == 0
    assert list(settings.quarantine_dir.iterdir()) == []
    reasons = audit_reasons(app)
    assert "ekstensi" in reasons
    assert "magic_tidak_cocok" in reasons


def test_riwayat_menampilkan_unggahan_ditolak(app, client):
    assert login(client).status_code == 303
    upload(client, "t6.pdf", b"MZ" + b"\x00" * 100, follow_redirects=True)

    riwayat = client.get("/riwayat")
    assert riwayat.status_code == 200
    assert "t6.pdf" in riwayat.text
    assert "Ditolak" in riwayat.text
    assert "eksekutabel" in riwayat.text


def test_unggah_butuh_login(app, client):
    token = csrf_token(client, "/login")
    response = client.post(
        "/analisis/unggah",
        data={"csrf_token": token},
        files={"file": ("contoh.pdf", make_pdf(), "application/pdf")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?next=")


def test_rate_limit_unggahan(app, client):
    from app.core.security import SlidingWindowRateLimiter

    assert login(client).status_code == 303
    app.state.upload_limiter = SlidingWindowRateLimiter(2, 60)

    assert upload(client, "satu.pdf", make_pdf(b"satu")).status_code == 303
    assert upload(client, "dua.pdf", make_pdf(b"dua")).status_code == 303

    ketiga = upload(client, "tiga.pdf", make_pdf(b"tiga"))
    assert ketiga.status_code == 429
    assert "Terlalu banyak unggahan" in ketiga.text
    assert int(ketiga.headers["retry-after"]) >= 1


def test_content_length_besar_ditolak_sebelum_parsing(tmp_path):
    from fastapi.testclient import TestClient

    from app.core.config import Settings
    from app.core.db import Base
    from app.core.security import hash_password
    from app.main import create_app
    from app.models import User
    from tests.conftest import PASSWORD

    settings = Settings(
        _env_file=None,
        secret_key="uji-" + "x" * 44,
        database_url=f"sqlite:///{(tmp_path / 'middleware.db').as_posix()}",
        quarantine_dir=tmp_path / "quarantine",
        max_upload_mb=1,
    )
    app = create_app(settings)
    Base.metadata.create_all(app.state.engine)
    try:
        with app.state.sessionmaker() as db:
            db.add(
                User(
                    username="analis",
                    password_hash=hash_password(PASSWORD),
                    role="analyst",
                )
            )
            db.commit()

        with TestClient(app) as client:
            assert login(client).status_code == 303
            response = upload(
                client, "raksasa.pdf", make_pdf(b"A" * (3 * 1024 * 1024))
            )
            assert response.status_code == 413
            assert "melebihi batas" in response.text
            assert "Content-Security-Policy" in response.headers
    finally:
        app.state.engine.dispose()

    assert list(settings.quarantine_dir.iterdir()) == []
