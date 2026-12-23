"""Header keamanan, CSP, dan HSTS."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def _assert_header_umum(headers) -> None:
    csp = headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert "camera=()" in headers["permissions-policy"]


def test_header_keamanan_pada_halaman_login(client):
    response = client.get("/login")
    assert response.status_code == 200
    _assert_header_umum(response.headers)
    assert response.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in response.headers


def test_css_statis_disajikan_dan_tetap_berheader(client):
    response = client.get("/static/app.css")
    assert response.status_code == 200
    assert "text/css" in response.headers["content-type"]
    _assert_header_umum(response.headers)
    assert ":root" in response.text


def test_halaman_404_memakai_template_dan_header(client):
    response = client.get("/halaman-tidak-ada")
    assert response.status_code == 404
    assert "Halaman tidak ditemukan." in response.text
    _assert_header_umum(response.headers)


def test_hsts_hanya_aktif_di_produksi(tmp_path):
    settings = Settings(
        _env_file=None,
        environment="production",
        secret_key="produksi-" + "y" * 40,
        database_url=f"sqlite:///{(tmp_path / 'prod.db').as_posix()}",
        quarantine_dir=tmp_path / "quarantine",
        session_cookie_secure=True,
    )
    app = create_app(settings)
    try:
        with TestClient(app) as client:
            response = client.get("/login")
        assert response.status_code == 200
        assert (
            response.headers["strict-transport-security"]
            == "max-age=31536000; includeSubDomains"
        )
    finally:
        app.state.engine.dispose()


def test_healthz_tanpa_login(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
