"""Pencatatan audit log terpusat."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.security import client_ip, client_user_agent
from app.models import AuditLog, User


def record_audit(
    db: Session,
    action: str,
    *,
    request: Request | None = None,
    actor: User | None = None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    detail: dict[str, object] | None = None,
) -> AuditLog:
    """Tambahkan entri audit; pemanggil yang melakukan commit.

    Jangan pernah menaruh password, token session, atau isi dokumen di detail.
    """

    entry = AuditLog(
        actor_user_id=actor.id if actor is not None else None,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        detail=detail,
        ip_address=client_ip(request) if request is not None else None,
        user_agent=client_user_agent(request) if request is not None else None,
    )
    db.add(entry)
    return entry
