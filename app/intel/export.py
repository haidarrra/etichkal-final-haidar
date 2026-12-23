"""Ekspor IOC (CSV / STIX 2.1) dan ringkasan hub."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from analyzer.ioc import defang
from analyzer.scoring import matches_watchlist, normalize_watch_value
from app.intel.watchlist import list_watchlist
from app.models import Ioc, Sample, SampleIoc


def _stix_pattern(ioc_type: str, value: str) -> str | None:
    # Escaping sederhana untuk kutip tunggal.
    v = value.replace("\\", "\\\\").replace("'", "\\'")
    if ioc_type == "domain":
        return f"[domain-name:value = '{v}']"
    if ioc_type == "ip":
        return f"[ipv4-addr:value = '{v}']"
    if ioc_type == "email":
        return f"[email-addr:value = '{v}']"
    if ioc_type == "url":
        return f"[url:value = '{v}']"
    if ioc_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{v.lower()}']"
    return None


def _stix_id(prefix: str) -> str:
    return f"{prefix}--{uuid4()}"


def build_stix_bundle(iocs: list[dict[str, str]]) -> dict[str, object]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects: list[dict[str, object]] = []
    for item in iocs:
        itype = item.get("type", "")
        value = item.get("value", "")
        pattern = _stix_pattern(itype, value)
        if not pattern:
            continue
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _stix_id("indicator"),
                "created": now,
                "modified": now,
                "name": f"{itype}:{value}",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
            }
        )
    return {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }


def export_iocs_csv(iocs: list[dict[str, object]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["type", "value", "defanged", "sample_count", "watchlist_hit"])
    writer.writeheader()
    for row in iocs:
        writer.writerow({k: row.get(k, "") for k in writer.fieldnames})
    return buf.getvalue()


def export_iocs_json_stix(iocs: list[dict[str, object]]) -> str:
    bundle = build_stix_bundle([{"type": str(r.get("type", "")), "value": str(r.get("value", ""))} for r in iocs])
    return json.dumps(bundle, ensure_ascii=False, indent=2)


def collect_hub_rows(db: Session, *, sample_id: int | None = None) -> list[dict[str, object]]:
    watches = list_watchlist(db)
    q = (
        select(Ioc, func.count(func.distinct(SampleIoc.sample_id)).label("sample_count"), func.group_concat(func.distinct(Sample.original_name)))
        .join(SampleIoc, SampleIoc.ioc_id == Ioc.id)
        .join(Sample, Sample.id == SampleIoc.sample_id)
        .group_by(Ioc.id)
        .order_by(Ioc.type.asc(), Ioc.value.asc())
    )
    if sample_id is not None:
        q = q.where(SampleIoc.sample_id == sample_id)
    rows = db.execute(q).all()
    result: list[dict[str, object]] = []
    for ioc, sample_count, sample_names in rows:
        hit = False
        for w in watches:
            if matches_watchlist(ioc.type, ioc.value, w.type, w.value):
                hit = True
                break
        names = str(sample_names or "")
        result.append(
            {
                "type": ioc.type,
                "value": ioc.value,
                "defanged": defang(ioc.value, ioc.type),
                "sample_count": int(sample_count or 0),
                "samples": names,
                "watchlist_hit": hit,
                "cluster": int(sample_count or 0) >= 2,
            }
        )
    return result
