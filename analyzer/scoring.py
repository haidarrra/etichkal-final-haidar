"""Perhitungan skor risiko dan privasi (fungsi murni).

Skor dihitung ulang dari temuan + status false positive + konteks watchlist.
Kolom skor di DB hanya cache. Tidak ada state global.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

from analyzer.rules import load_rule_defs
from analyzer.types import MetaItem

# Bobot privasi sesuai AGENTS.md.
PRIVACY_POINTS = {
    "author": 10,
    "last_modified_by": 10,
    "company": 15,
    "app": 5,
    "comments": 15,
    "tracked_changes": 20,
    "gps": 30,
}


@dataclass(frozen=True, slots=True)
class RiskSummary:
    score: int
    level: str
    attack: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PrivacySummary:
    score: int
    level: str


def risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def privacy_level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _iter_rule_ids(findings: Iterable[object]) -> list[str]:
    """Ambil rule_id dari objek Finding/row ORM/dict tanpa bergantung tipe keras."""
    ids: list[str] = []
    for item in findings:
        if item is None:
            continue
        if isinstance(item, str):
            ids.append(item)
            continue
        if isinstance(item, dict):
            rid = item.get("rule_id")
        else:
            rid = getattr(item, "rule_id", None)
        if isinstance(rid, str) and rid:
            # Lewati false positive.
            fp = item.get("false_positive") if isinstance(item, dict) else getattr(item, "false_positive", False)
            if fp:
                continue
            ids.append(rid)
    return ids


def calculate_risk(
    findings: Sequence[object] | Iterable[object],
    *,
    rules: Mapping[str, object] | None = None,
    watchlist_hit: bool = False,
) -> RiskSummary:
    """Hitung skor risiko. Tiap aturan dihitung sekali (dedup rule_id)."""

    rule_defs = rules or load_rule_defs()
    seen: set[str] = set()
    score = 0
    techniques: list[str] = []

    for rule_id in _iter_rule_ids(findings):
        if rule_id in seen:
            continue
        seen.add(rule_id)
        rule = rule_defs.get(rule_id) if isinstance(rule_defs, dict) else rule_defs.get(rule_id)  # type: ignore[attr-defined]
        if rule is None:
            continue
        points = int(getattr(rule, "points", 0) or 0)
        score += max(0, points)
        for tech in getattr(rule, "attack", ()) or ():
            if tech not in techniques:
                techniques.append(tech)

    # Bonus watchlist: +30 sekali per sampel.
    if watchlist_hit:
        score += 30
        # Jika watchlist match, tidak ada teknik baru spesifik dari AGENTS selain konteks;
        # teknik tetap berasal dari rule temuan.

    score = min(100, score)
    level = risk_level(score)

    # Aturan AGENTS: jika >=25 tambahkan T1566.001 (phishing attachment) sebagai konteks.
    if score >= 25 and "T1566.001" not in techniques:
        techniques.append("T1566.001")

    return RiskSummary(score=score, level=level, attack=tuple(techniques))


def _iter_meta_items(meta: Iterable[object]) -> list[MetaItem]:
    items: list[MetaItem] = []
    for item in meta:
        if item is None:
            continue
        if isinstance(item, MetaItem):
            items.append(item)
            continue
        if isinstance(item, dict):
            key = str(item.get("key", ""))
            value = str(item.get("value", ""))
            label = str(item.get("label", ""))
            points = int(item.get("points", 0) or 0)
            items.append(MetaItem(key=key, value=value, label=label, points=points))
            continue
        # objek generik
        key = str(getattr(item, "key", ""))
        if not key:
            continue
        value = str(getattr(item, "value", ""))
        label = str(getattr(item, "label", ""))
        points = int(getattr(item, "points", 0) or 0)
        items.append(MetaItem(key=key, value=value, label=label, points=points))
    return items


def calculate_privacy(meta: Sequence[object] | Iterable[object]) -> PrivacySummary:
    """Hitung skor paparan privasi dari MetaItem (maks 100)."""

    score = 0
    seen_keys: set[str] = set()
    for item in _iter_meta_items(meta):
        if not item.value:
            continue
        # Hitung per indikator (key) sekali.
        if item.key in seen_keys:
            continue
        seen_keys.add(item.key)
        points = item.points
        if points <= 0:
            points = PRIVACY_POINTS.get(item.key, 0)
        score += max(0, int(points))
    score = min(100, score)
    return PrivacySummary(score=score, level=privacy_level(score))


def _norm_text(value: object) -> str:
    return str(value or "").strip().lower()


def normalize_watch_value(value: str, watch_type: str) -> str:
    v = _norm_text(value)
    if watch_type in {"domain", "email"}:
        return v.rstrip(".")
    return v


def matches_watchlist(ioc_type: str, ioc_value: str, watch_type: str, watch_value: str) -> bool:
    """Cocokkan IOC dengan entri watchlist.

    Domain: cocok persis atau subdomain (foo.evil-lab.example cocok evil-lab.example).
    IP/email: persis.
    """
    ioc_type = _norm_text(ioc_type)
    watch_type = _norm_text(watch_type)
    if ioc_type != watch_type:
        return False
    iv = normalize_watch_value(ioc_value, ioc_type)
    wv = normalize_watch_value(watch_value, watch_type)
    if not iv or not wv:
        return False
    if watch_type == "domain":
        return iv == wv or iv.endswith("." + wv)
    return iv == wv


def has_watchlist_hit(iocs: Sequence[object] | Iterable[object], watch_entries: Sequence[object] | Iterable[object]) -> bool:
    """True jika ada IOC yang cocok watchlist (cukup satu untuk bonus +30)."""
    watches: list[tuple[str, str]] = []
    for w in watch_entries:
        if isinstance(w, dict):
            wt, wv = _norm_text(w.get("type")), str(w.get("value") or "")
        else:
            wt, wv = _norm_text(getattr(w, "type", "")), str(getattr(w, "value", "") or "")
        wt_n = wt
        wv_n = normalize_watch_value(wv, wt_n)
        if wt_n and wv_n:
            watches.append((wt_n, wv_n))
    if not watches:
        return False
    for ioc in iocs:
        if isinstance(ioc, dict):
            it, iv = _norm_text(ioc.get("type")), str(ioc.get("value") or "")
        else:
            it, iv = _norm_text(getattr(ioc, "type", "")), str(getattr(ioc, "value", "") or "")
        if it not in {"domain", "ip", "email"}:
            continue
        for wt, wv in watches:
            if matches_watchlist(it, iv, wt, wv):
                return True
    return False
