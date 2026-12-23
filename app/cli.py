"""Perintah CLI: migrasi database dan pembuatan akun.

Contoh:
    python -m app.cli init-db
    python -m app.cli create-admin --username admin
    python -m app.cli create-user --username analis --role analyst
"""

from __future__ import annotations

import argparse
import getpass
import re
import sys

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from app.core.config import BASE_DIR, Settings, get_settings
from app.core.db import (
    create_db_engine,
    create_session_factory,
    prepare_sqlite_directory,
)
from app.core.security import hash_password
from app.models import User

USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]{3,64}$")
# Minimal 8 agar akun demo lokal bisa dibuat; untuk produksi gunakan 12+.
MIN_PASSWORD_LENGTH = 8
ROLES = ("admin", "analyst")


def upgrade_database(settings: Settings) -> None:
    """Jalankan Alembic sampai revisi terbaru."""

    prepare_sqlite_directory(settings.database_url)
    config = Config(str(BASE_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BASE_DIR / "migrations"))
    config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
    command.upgrade(config, "head")


def create_user(
    settings: Settings, username: str, role: str, password: str
) -> User:
    """Buat akun baru tanpa pernah menaruh password di kode atau argumen CLI."""

    username_clean = username.strip().lower()
    if role not in ROLES:
        raise ValueError("Role harus 'admin' atau 'analyst'.")
    if not USERNAME_PATTERN.fullmatch(username_clean):
        raise ValueError(
            "Username 3-64 karakter: huruf kecil, angka, titik, garis bawah, atau tanda hubung."
        )
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Kata sandi minimal {MIN_PASSWORD_LENGTH} karakter."
        )

    prepare_sqlite_directory(settings.database_url)
    engine = create_db_engine(settings.database_url)
    factory = create_session_factory(engine)
    try:
        with factory() as db:
            existing = db.scalar(select(User).where(User.username == username_clean))
            if existing is not None:
                raise ValueError(f"Username '{username_clean}' sudah dipakai.")
            user = User(
                username=username_clean,
                password_hash=hash_password(password),
                role=role,
            )
            db.add(user)
            db.commit()
            return user
    finally:
        engine.dispose()


def _minta_password() -> str:
    pertama = getpass.getpass("Kata sandi: ")
    kedua = getpass.getpass("Ulangi kata sandi: ")
    if pertama != kedua:
        raise ValueError("Kata sandi tidak sama.")
    return pertama


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Utilitas administrasi DocSentinel.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init-db", help="Jalankan migrasi database.")

    admin_parser = subparsers.add_parser(
        "create-admin", help="Buat akun admin baru."
    )
    admin_parser.add_argument("--username", required=True)

    user_parser = subparsers.add_parser(
        "create-user", help="Buat akun analis atau admin baru."
    )
    user_parser.add_argument("--username", required=True)
    user_parser.add_argument("--role", choices=ROLES, required=True)

    args = parser.parse_args(argv)

    try:
        settings = get_settings()
        if args.command == "init-db":
            upgrade_database(settings)
            print("Database sudah diperbarui ke revisi terbaru.")
            return 0

        role = "admin" if args.command == "create-admin" else args.role
        password = _minta_password()
        user = create_user(settings, args.username, role, password)
        print(f"Akun '{user.username}' dengan role '{user.role}' dibuat.")
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"Gagal: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
