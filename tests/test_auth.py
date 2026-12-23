"""Login, logout, CSRF, session, dan rate limit."""

from __future__ import annotations

from sqlalchemy import func, select

from app.models import AuditLog
from tests.conftest import PASSWORD, csrf_token, login


def test_semua_halaman_butuh_login(client):
    for path in ("/analisis", "/ioc", "/riwayat", "/arsitektur"):
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login?next=")


def test_login_tanpa_csrf_ditolak(client):
    response = client.post(
        "/login",
        data={"username": "analis", "password": PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert "Token CSRF" in response.text
    assert "Content-Security-Policy" in response.headers


def test_login_dengan_csrf_salah_ditolak(client):
    response = client.post(
        "/login",
        data={
            "username": "analis",
            "password": PASSWORD,
            "csrf_token": "token-palsu-yang-tidak-cocok",
        },
        follow_redirects=False,
    )
    assert response.status_code == 403


def test_login_gagal_lalu_berhasil_dan_audit_tercatat(app, client):
    token = csrf_token(client)
    gagal = client.post(
        "/login",
        data={
            "username": "analis",
            "password": "kata-sandi-salah",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert gagal.status_code == 401
    assert "Nama pengguna atau kata sandi salah" in gagal.text
    assert 'value="analis"' in gagal.text

    with app.state.sessionmaker() as db:
        jumlah_gagal = db.scalar(
            select(func.count()).select_from(AuditLog).where(
                AuditLog.action == "login.failed"
            )
        )
    assert jumlah_gagal == 1

    berhasil = login(client)
    assert berhasil.status_code == 303
    assert berhasil.headers["location"] == "/analisis"

    halaman = client.get("/analisis")
    assert halaman.status_code == 200
    assert "Analisis dokumen" in halaman.text

    with app.state.sessionmaker() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert "login.success" in actions


def test_username_tidak_dikenal_tetap_gagal(client):
    response = login(client, username="tidak-ada", password="apa-saja-123")
    assert response.status_code == 401
    assert "Nama pengguna atau kata sandi salah" in response.text


def test_token_csrf_diperbarui_setelah_login(client):
    token_sebelum = csrf_token(client)
    assert login(client).status_code == 303
    token_sesudah = csrf_token(client, "/analisis")
    assert token_sesudah != token_sebelum


def test_logout_menghapus_session(app, client):
    assert login(client).status_code == 303

    token = csrf_token(client, "/analisis")
    response = client.post(
        "/logout", data={"csrf_token": token}, follow_redirects=False
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    halaman = client.get("/analisis", follow_redirects=False)
    assert halaman.status_code == 303

    with app.state.sessionmaker() as db:
        actions = set(db.scalars(select(AuditLog.action)).all())
    assert "logout" in actions


def test_login_saat_sudah_masuk_diarahkan_ke_analisis(client):
    assert login(client).status_code == 303
    response = client.get("/login", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/analisis"


def test_rate_limit_setelah_lima_kegagalan(client):
    token = csrf_token(client)
    for _ in range(5):
        response = client.post(
            "/login",
            data={
                "username": "analis",
                "password": "salah-terus",
                "csrf_token": token,
            },
            follow_redirects=False,
        )
        assert response.status_code == 401

    terkunci = client.post(
        "/login",
        data={
            "username": "analis",
            "password": PASSWORD,
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert terkunci.status_code == 429
    assert int(terkunci.headers["retry-after"]) >= 1
    assert "Terlalu banyak percobaan" in terkunci.text


def test_next_hanya_boleh_redirect_lokal(client):
    response = login(client, next_url="//evil.example/masuk")
    assert response.status_code == 303
    assert response.headers["location"] == "/analisis"


def test_next_lokal_dipakai(client):
    response = login(client, next_url="/riwayat")
    assert response.status_code == 303
    assert response.headers["location"] == "/riwayat"
