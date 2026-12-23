"""Konfigurasi analyzer dari environment.

Tidak memakai pydantic-settings atau app.core.config agar container analyzer
cukup memasang dependensi yang benar-benar dibutuhkan.
"""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DATABASE_URL = "sqlite:///data/docsentinel.db"
DEFAULT_QUARANTINE_DIR = "quarantine"
DEFAULT_JOB_TIMEOUT_SECONDS = 30
DEFAULT_POLL_INTERVAL_SECONDS = 2.0


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    """Baca bilangan bulat dari environment; nilai rusak memakai default."""

    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        return default
    return max(minimum, value)


def _env_float(name: str, default: float, minimum: float = 0.1) -> float:
    try:
        value = float(os.environ.get(name, str(default)))
    except ValueError:
        return default
    return max(minimum, value)


@dataclass(frozen=True, slots=True)
class AnalyzerSettings:
    """Setelan worker; semua bisa diubah lewat environment."""

    database_url: str = DEFAULT_DATABASE_URL
    quarantine_dir: Path = Path(DEFAULT_QUARANTINE_DIR)
    job_timeout_seconds: int = DEFAULT_JOB_TIMEOUT_SECONDS
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    worker_name: str = f"analyzer-{socket.gethostname()}-{os.getpid()}"[:64]

    @classmethod
    def from_env(cls) -> "AnalyzerSettings":
        return cls(
            database_url=os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL),
            quarantine_dir=Path(
                os.environ.get("QUARANTINE_DIR", DEFAULT_QUARANTINE_DIR)
            ),
            job_timeout_seconds=_env_int(
                "ANALYZER_JOB_TIMEOUT_SECONDS", DEFAULT_JOB_TIMEOUT_SECONDS
            ),
            poll_interval_seconds=_env_float(
                "ANALYZER_POLL_SECONDS", DEFAULT_POLL_INTERVAL_SECONDS
            ),
        )
