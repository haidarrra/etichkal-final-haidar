"""Koneksi SQLAlchemy untuk web dan analyzer."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Base deklaratif SQLAlchemy 2 untuk seluruh model."""


def prepare_sqlite_directory(database_url: str) -> None:
    """Buat folder induk SQLite agar koneksi pertama tidak gagal."""

    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        return
    if not url.database or url.database == ":memory:":
        return
    Path(url.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(database_url: str) -> Engine:
    """Buat engine; aktifkan foreign key SQLite secara eksplisit."""

    is_sqlite = make_url(database_url).get_backend_name() == "sqlite"
    engine = create_engine(
        database_url,
        connect_args={"check_same_thread": False} if is_sqlite else {},
        pool_pre_ping=True,
    )

    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _siapkan_sqlite(dbapi_connection: object, _record: object) -> None:
            cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
            # SQLite mematikan foreign key secara default.
            cursor.execute("PRAGMA foreign_keys=ON")
            # Web dan analyzer menulis ke berkas yang sama. WAL memungkinkan
            # pembaca tetap jalan saat penulis mengunci sebentar.
            cursor.execute("PRAGMA journal_mode=WAL")
            # Tunggu maksimal 5 detik alih-alih langsung "database is locked".
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Sesi dengan expire_on_commit=False agar objek tetap terbaca di template."""

    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
