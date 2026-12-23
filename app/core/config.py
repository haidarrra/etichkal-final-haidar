"""Konfigurasi aplikasi dari environment atau berkas .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Semua konfigurasi lewat environment; tidak ada secret di dalam kode."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "DocSentinel"
    environment: Literal["development", "production"] = "development"

    # Wajib diisi. Session cookie ditandatangani dengan kunci ini.
    secret_key: str = Field(min_length=32)

    database_url: str = "sqlite:///data/docsentinel.db"
    quarantine_dir: Path = Path("quarantine")
    max_upload_mb: int = Field(default=20, ge=1, le=100)

    # Cookie Secure hanya untuk deployment HTTPS.
    session_cookie_secure: bool = False
    session_max_age_seconds: int = Field(default=8 * 60 * 60, ge=300)

    # Batas percobaan login; nilai IP dua kali nilai pasangan IP+username.
    login_max_attempts: int = Field(default=5, ge=1, le=100)
    login_window_seconds: int = Field(default=300, ge=10)

    # Batas unggahan per pengguna dalam satu jendela waktu.
    upload_max_per_window: int = Field(default=10, ge=1, le=1000)
    upload_window_seconds: int = Field(default=60, ge=1)

    # AI opsional; fitur inti tidak boleh bergantung pada nilai ini.
    ai_enabled: bool = False
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:3b"

    @model_validator(mode="after")
    def _tolak_secret_placeholder(self) -> "Settings":
        """Cegah nilai contoh .env.example dipakai di produksi."""

        if self.environment == "production" and self.secret_key.startswith("ganti-"):
            raise ValueError("SECRET_KEY masih placeholder; isi nilai acak di .env")
        return self


@lru_cache
def get_settings() -> Settings:
    """Cache konfigurasi agar environment hanya dibaca sekali."""

    return Settings()
