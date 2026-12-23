"""Watchlist: seed, pencocokan, dan hitung ulang skor cache."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from analyzer.scoring import calculate_privacy, calculate_risk, has_watchlist_hit, normalize_watch_value
from app.models import AuditLog, Finding, Ioc, Sample, SampleIoc, WatchlistEntry

SEED_ENTRIES = [
    ("domain", "evil-lab.example", "Seed lab"),
    ("ip", "203.0.113.66", "Seed lab"),
    ("email", "billing@evil-lab.example", "Seed lab"),
]

ALLOWED_TYPES = {"domain", "ip", "email"}


def ensure_seed_watchlist(db: Session) -> None:
    """Isi watchlist awal bila kosong (idempotent)."""
    existing = db.execute(select(func.count()).select_from(WatchlistEntry)).scalar_one()
    if existing:
        return
    for wtype, value, label in SEED_ENTRIES:
        db.add(WatchlistEntry(type=wtype, value=normalize_watch_value(value, wtype), label=label, source="seed"))
    db.commit()


def list_watchlist(db: Session) -> list[WatchlistEntry]:
    return db.execute(select(WatchlistEntry).order_by(WatchlistEntry.type.asc(), WatchlistEntry.value.asc())).scalars().all()


def upsert_watchlist(db: Session, *, wtype: str, value: str, label: str, source: str = "manual", created_by_id: int | None = None) -> WatchlistEntry | None:
    wtype = (wtype or "").strip().lower()
    value = normalize_watch_value(value, wtype)
    label = (label or "").strip()[:255]
    if wtype not in ALLOWED_TYPES or not value:
        return None
    row = db.execute(select(WatchlistEntry).where(WatchlistEntry.type == wtype, WatchlistEntry.value == value)).scalar_one_or_none()
    if row is None:
        row = WatchlistEntry(type=wtype, value=value, label=label, source=source, created_by_id=created_by_id)
        db.add(row)
        db.flush()
    else:
        if label:
            row.label = label
    return row


def delete_watchlist(db: Session, entry_id: int) -> bool:
    row = db.get(WatchlistEntry, entry_id)
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True


def import_watchlist_csv(db: Session, content: str, *, created_by_id: int | None = None) -> int:
    """Impor CSV kolom: type,value,label. Mengembalikan jumlah entri diproses."""
    reader = csv.DictReader(io.StringIO(content))
    count = 0
    for raw in reader:
        # dukung header variasi
        lower = {str(k).strip().lower(): (v or "") for k, v in raw.items() if k is not None}
        wtype = lower.get("type") or lower.get("tipe") or ""
        value = lower.get("value") or lower.get("nilai") or lower.get("ioc") or ""
        label = lower.get("label") or lower.get("keterangan") or ""
        if upsert_watchlist(db, wtype=wtype, value=value, label=label, source="import", created_by_id=created_by_id):
            count += 1
    return count


def _sample_iocs(db: Session, sample_id: int) -> list[Ioc]:
    return db.execute(
        select(Ioc).join(SampleIoc, SampleIoc.ioc_id == Ioc.id).where(SampleIoc.sample_id == sample_id)
    ).scalars().all()


def watchlist_hit_for_sample(db: Session, sample_id: int, watch_entries: list[WatchlistEntry] | None = None) -> bool:
    watches = watch_entries if watch_entries is not None else list_watchlist(db)
    iocs = _sample_iocs(db, sample_id)
    return has_watchlist_hit(iocs, watches)


def recalculate_all_scores(db: Session) -> int:
    """Hitung ulang cache skor semua sampel. Dipanggil saat watchlist/FP berubah."""
    watches = list_watchlist(db)
    samples = db.execute(select(Sample)).scalars().all()
    changed = 0
    for sample in samples:
        findings = db.execute(select(Finding).where(Finding.sample_id == sample.id)).scalars().all()
        hit = has_watchlist_hit(_sample_iocs(db, sample.id), watches)
        risk = calculate_risk(findings, watchlist_hit=hit)
        privacy = calculate_privacy(sample.meta or [])
        if (
            sample.risk_score != risk.score
            or sample.risk_level != risk.level
            or sample.privacy_score != privacy.score
            or sample.privacy_level != privacy.level
        ):
            sample.risk_score = risk.score
            sample.risk_level = risk.level
            sample.privacy_score = privacy.score
            sample.privacy_level = privacy.level
            changed += 1
    return changed
