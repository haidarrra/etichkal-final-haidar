"""Tes laporan Markdown dan riwayat (Langkah D)."""

from __future__ import annotations

from pathlib import Path

from app.core.security import hash_password
from app.models import AuditLog, Finding, Ioc as IocRow, Sample, SampleIoc, User

PASSWORD = "kata-sandi-uji-123"


def _login(client):
    resp = client.get("/login")
    assert resp.status_code == 200
    # ambil csrf
    import re
    m = re.search(r'name="csrf_token" value="([^"]+)"', resp.text)
    assert m
    return client.post("/login", data={"username": "analis", "password": PASSWORD, "csrf_token": m.group(1)}, follow_redirects=False)


def test_laporan_t3_memuat_skor_temuan_dan_ioc_defanged(app, client) -> None:
    with app.state.sessionmaker() as db:
        s = Sample(sha256="d" * 64, original_name="t3.docx", stored_name="t3.bin", size_bytes=10, detected_kind="docx")
        db.add(s); db.flush()
        db.add(Finding(sample_id=s.id, rule_id="off.template", title="Remote template", severity="high", evidence="http://evil-lab.example/t.dotx", attack=["T1221"], recommendation="Hapus template"))
        i = IocRow(type="domain", value="evil-lab.example")
        db.add(i); db.flush()
        db.add(SampleIoc(sample_id=s.id, ioc_id=i.id))
        db.commit()
        sid = s.id

    assert _login(client).status_code in (302, 303)
    r = client.get(f"/sampel/{sid}/laporan.md")
    assert r.status_code == 200
    body = r.text
    assert "t3.docx" in body
    assert "Risiko" in body
    assert "Remote template" in body
    assert "evil-lab[.]example" in body
    assert "evil-lab.example" not in body.split("SHA-256")[0]  # defanged in IOC section


def test_riwayat_menampilkan_t6_t7_ditolak(app, client) -> None:
    with app.state.sessionmaker() as db:
        db.add(AuditLog(action="upload.rejected", actor_user_id=None, detail={"filename": "T6_exe_palsu.pdf", "message": "Magic bytes tidak cocok", "size_bytes": 123}))
        db.add(AuditLog(action="upload.rejected", actor_user_id=None, detail={"filename": "T7_zip_bomb.xlsx", "message": "Rasio kompresi mencurigakan", "size_bytes": 456}))
        db.commit()

    assert _login(client).status_code in (302, 303)
    r = client.get("/riwayat")
    assert r.status_code == 200
    assert "T6_exe_palsu.pdf" in r.text
    assert "T7_zip_bomb.xlsx" in r.text
    assert "Ditolak" in r.text
