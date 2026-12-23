"""Fixture bersama untuk pengujian DocSentinel."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator

# Konfigurasi wajib tersedia sebelum modul app diimpor.
os.environ.setdefault("SECRET_KEY", "kunci-uji-" + "x" * 48)

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.db import Base
from app.core.security import hash_password
from app.main import create_app
from app.models import User

PASSWORD = "kata-sandi-uji-123"
CSRF_PATTERN = re.compile(r'name="csrf_token" value="([^"]+)"')


@pytest.fixture()
def settings(tmp_path) -> Settings:
    # _env_file=None mengisolasi tes dari .env pengembang.
    return Settings(
        _env_file=None,
        secret_key="uji-" + "x" * 44,
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        quarantine_dir=tmp_path / "quarantine",
        environment="development",
        ai_enabled=False,
        login_max_attempts=5,
        login_window_seconds=300,
    )


@pytest.fixture()
def app(settings: Settings):
    application = create_app(settings)
    Base.metadata.create_all(application.state.engine)

    with application.state.sessionmaker() as db:
        db.add_all(
            [
                User(
                    username="analis",
                    password_hash=hash_password(PASSWORD),
                    role="analyst",
                ),
                User(
                    username="admin",
                    password_hash=hash_password(PASSWORD),
                    role="admin",
                ),
            ]
        )
        db.commit()

    yield application
    application.state.engine.dispose()


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def csrf_from(response) -> str:
    match = CSRF_PATTERN.search(response.text)
    assert match is not None, "form CSRF tidak ditemukan pada halaman"
    return match.group(1)


def csrf_token(client: TestClient, path: str = "/login") -> str:
    return csrf_from(client.get(path))


def login(
    client: TestClient,
    username: str = "analis",
    password: str = PASSWORD,
    *,
    next_url: str = "",
):
    token = csrf_token(client)
    data = {
        "username": username,
        "password": password,
        "csrf_token": token,
    }
    if next_url:
        data["next"] = next_url
    return client.post("/login", data=data, follow_redirects=False)
