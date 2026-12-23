"""Konfigurasi Jinja2 bersama. Autoescape aktif untuk semua template .html."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.core.security import get_csrf_token

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.globals["app_name"] = "DocSentinel"
templates.env.globals["csrf_token"] = get_csrf_token


def set_flash(request: Request, kind: str, text: str) -> None:
    """Simpan pesan sekali-tampil di session (pola redirect setelah POST)."""

    request.session["flash"] = {"kind": kind, "text": text}


def pop_flash(request: Request) -> dict[str, str] | None:
    """Ambil dan hapus pesan flash; abaikan isi session yang tidak valid."""

    value = request.session.pop("flash", None)
    if not isinstance(value, dict):
        return None
    kind = value.get("kind")
    text = value.get("text")
    if kind not in ("ok", "error", "warn") or not isinstance(text, str):
        return None
    return {"kind": kind, "text": text[:500]}


def render(
    request: Request,
    name: str,
    context: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    """Render template dengan request di context (wajib di Starlette baru)."""

    values: dict[str, Any] = {"request": request}
    if context:
        values.update(context)
    return templates.TemplateResponse(
        request,
        name,
        values,
        status_code=status_code,
        headers=headers,
    )
