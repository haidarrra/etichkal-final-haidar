"""Middleware batas ukuran unggahan sebelum body multipart diurai."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.responses import PlainTextResponse
from starlette.types import Message, Receive, Scope, Send

UPLOAD_PATH = "/analisis/unggah"
# Ruang tambahan untuk header multipart dan field CSRF.
OVERHEAD_BYTES = 1024 * 1024


class UploadSizeLimitMiddleware:
    """Tolak unggahan berdasarkan Content-Length sebelum Starlette membaca body.

    Pemeriksaan ukuran berkas sesungguhnya tetap dilakukan saat streaming di
    app/intake/service.py. Middleware ini hanya lapisan pertama agar body besar
    tidak sempat diuraikan dan disimpan ke berkas sementara.
    """

    def __init__(
        self,
        app: Callable[[Scope, Receive, Send], Awaitable[None]],
        max_upload_bytes: int,
    ) -> None:
        self.app = app
        self.limit = max_upload_bytes + OVERHEAD_BYTES

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] == "http"
            and scope["method"] == "POST"
            and scope["path"] == UPLOAD_PATH
        ):
            for name, value in scope["headers"]:
                if name == b"content-length":
                    try:
                        length = int(value)
                    except ValueError:
                        length = -1
                    if length > self.limit:
                        response = PlainTextResponse(
                            "Ukuran unggahan melebihi batas yang diizinkan.",
                            status_code=413,
                        )
                        await response(scope, receive, send)
                        return
        await self.app(scope, receive, send)
