"""Analyzer statis DocSentinel.

Paket ini sengaja tidak mengimpor FastAPI: worker berjalan di container
terpisah dan hanya memakai SQLAlchemy serta model database.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
