"""Dependency FastAPI yang membutuhkan Request.

Dipisah dari app/core/db.py agar modul database dan model bisa diimpor
analyzer tanpa menarik FastAPI sama sekali.
"""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session, sessionmaker


def get_db(request: Request) -> Iterator[Session]:
    """Dependency FastAPI: satu sesi per request, selalu ditutup."""

    factory: sessionmaker[Session] = request.app.state.sessionmaker
    with factory() as session:
        yield session
