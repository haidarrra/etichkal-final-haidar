"""Konfigurasi, migrasi Alembic, dan pembuatan akun lewat CLI."""

from __future__ import annotations

import pytest
from pydantic import ValidationError
from sqlalchemy import inspect, select

from app.cli import create_user, upgrade_database
from app.core.config import Settings
from app.core.db import create_db_engine, create_session_factory
from app.core.security import verify_password
from app.models import User


def test_secret_key_pendek_ditolak():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, secret_key="pendek")


def test_placeholder_ditolak_di_produksi(tmp_path):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            environment="production",
            secret_key="ganti-dengan-token-acak-minimal-32-karakter",
            database_url=f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
            quarantine_dir=tmp_path / "q",
        )


def test_default_konfigurasi_aman(settings: Settings):
    assert settings.max_upload_mb == 20
    assert settings.ai_enabled is False
    assert settings.session_cookie_secure is False
    assert settings.login_max_attempts == 5


def test_migrasi_membuat_semua_tabel(settings: Settings):
    upgrade_database(settings)
    engine = create_db_engine(settings.database_url)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    assert {
        "users",
        "samples",
        "jobs",
        "findings",
        "iocs",
        "sample_iocs",
        "watchlist_entries",
        "audit_logs",
    } <= tables


def test_create_user_menyimpan_hash_dan_role(settings: Settings):
    upgrade_database(settings)
    user = create_user(settings, "Auditor", "analyst", "kata-sandi-kuat-123")
    assert user.username == "auditor"
    assert user.role == "analyst"

    engine = create_db_engine(settings.database_url)
    try:
        with create_session_factory(engine)() as db:
            tersimpan = db.scalar(select(User).where(User.username == "auditor"))
            assert tersimpan is not None
            assert tersimpan.password_hash != "kata-sandi-kuat-123"
            assert verify_password(tersimpan.password_hash, "kata-sandi-kuat-123")
            assert not verify_password(tersimpan.password_hash, "kata-sandi-salah")
    finally:
        engine.dispose()


def test_create_user_menolak_input_tidak_valid(settings: Settings):
    upgrade_database(settings)
    create_user(settings, "auditor", "analyst", "kata-sandi-kuat-123")

    with pytest.raises(ValueError, match="sudah dipakai"):
        create_user(settings, "auditor", "analyst", "kata-sandi-kuat-123")

    with pytest.raises(ValueError, match="Role"):
        create_user(settings, "lain", "root", "kata-sandi-kuat-123")

    with pytest.raises(ValueError, match="minimal"):
        create_user(settings, "pendek", "analyst", "pendek")

    with pytest.raises(ValueError, match="Username"):
        create_user(settings, "../escape", "analyst", "kata-sandi-kuat-123")
