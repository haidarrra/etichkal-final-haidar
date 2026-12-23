"""Ekstraksi metadata OOXML untuk skor paparan privasi.

Metadata diperlakukan sebagai data sensitif: hanya field terstruktur yang
disimpan (bukan teks isi dokumen). Pengecekan GPS hanya membaca EXIF JPEG.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from zipfile import BadZipFile, ZipFile

import piexif
from defusedxml import ElementTree as ET
from PIL import Image

from analyzer.types import MetaItem

logger = logging.getLogger(__name__)

MAX_META_TEXT = 200
MAX_MEDIA_FILES = 20
MAX_COMMENTS_FILES = 20

_NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
}


@dataclass(frozen=True, slots=True)
class PrivacySummary:
    score: int
    level: str


def _clip(value: str, limit: int = MAX_META_TEXT) -> str:
    text = " ".join(str(value).replace("\x00", " ").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def summarize_privacy(items: list[MetaItem]) -> PrivacySummary:
    score = min(100, sum(max(0, item.points) for item in items))
    return PrivacySummary(score=score, level=_level(score))


def _read_zip_bytes(zf: ZipFile, name: str, *, max_bytes: int = 2 * 1024 * 1024) -> bytes | None:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > max_bytes:
        return None
    try:
        return zf.read(name)
    except Exception:
        return None


def _read_zip_text(zf: ZipFile, name: str) -> str | None:
    data = _read_zip_bytes(zf, name)
    if data is None:
        return None
    return data.decode("utf-8", errors="replace")


def _parse_xml(text: str):
    return ET.fromstring(text.encode("utf-8", errors="replace"))


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _text_of(root: Any, tag: str) -> str:
    element = root.find(tag)
    if element is None or element.text is None:
        return ""
    return _clip(element.text.strip())


def _add(items: list[MetaItem], *, key: str, label: str, value: str, points: int) -> None:
    cleaned = _clip(value)
    if not cleaned:
        return
    items.append(MetaItem(key=key, label=label, value=cleaned, points=points))


def _ratio_to_float(value: Any) -> float | None:
    try:
        num, den = value
        den_f = float(den)
        if den_f == 0:
            return None
        return float(num) / den_f
    except Exception:
        return None


def _dms_to_decimal(values: Any, ref: bytes | str | None) -> float | None:
    try:
        parts = list(values)
        if len(parts) != 3:
            return None
        deg = _ratio_to_float(parts[0])
        minute = _ratio_to_float(parts[1])
        sec = _ratio_to_float(parts[2])
        if deg is None or minute is None or sec is None:
            return None
        decimal = deg + (minute / 60.0) + (sec / 3600.0)
        ref_text = ref.decode("utf-8", errors="ignore") if isinstance(ref, bytes) else str(ref or "")
        ref_text = ref_text.strip().upper()
        if ref_text in {"S", "W"}:
            decimal = -decimal
        return decimal
    except Exception:
        return None


def _gps_from_exif_bytes(data: bytes) -> tuple[float, float] | None:
    try:
        exif = piexif.load(data)
    except Exception:
        return None
    gps = exif.get("GPS") if isinstance(exif, dict) else None
    if not isinstance(gps, dict):
        return None
    lat = _dms_to_decimal(gps.get(piexif.GPSIFD.GPSLatitude), gps.get(piexif.GPSIFD.GPSLatitudeRef))
    lon = _dms_to_decimal(gps.get(piexif.GPSIFD.GPSLongitude), gps.get(piexif.GPSIFD.GPSLongitudeRef))
    if lat is None or lon is None:
        return None
    # Validasi rentang sederhana.
    if abs(lat) > 90 or abs(lon) > 180:
        return None
    return (lat, lon)


def _gps_from_jpeg_part(data: bytes) -> tuple[float, float] | None:
    # Coba via piexif dulu (paling langsung), lalu fallback Pillow.
    coords = _gps_from_exif_bytes(data)
    if coords is not None:
        return coords
    try:
        from io import BytesIO

        with Image.open(BytesIO(data)) as img:
            exif_blob = img.info.get("exif")
            if isinstance(exif_blob, bytes):
                return _gps_from_exif_bytes(exif_blob)
    except Exception:
        return None
    return None


def _count_comments(zf: ZipFile, names: list[str]) -> int:
    total = 0
    checked = 0
    for name in names:
        lower = name.lower()
        if not lower.startswith("word/") or "comment" not in lower or not lower.endswith(".xml"):
            continue
        checked += 1
        if checked > MAX_COMMENTS_FILES:
            break
        text = _read_zip_text(zf, name)
        if not text:
            continue
        try:
            root = _parse_xml(text)
        except Exception:
            # Fallback kasar: hitung tag comment.
            total += text.count("<w:comment")
            continue
        count = 0
        for elem in root.iter():
            if _local_name(elem.tag) == "comment":
                count += 1
        # word/comments.xml bisa punya node container; minimal 0.
        total += count
    return total


def _count_tracked_changes(zf: ZipFile) -> tuple[int, int]:
    text = _read_zip_text(zf, "word/document.xml")
    if not text:
        return (0, 0)
    try:
        root = _parse_xml(text)
    except Exception:
        # Fallback regex-like count sederhana.
        return (text.count("<w:ins"), text.count("<w:del"))
    ins = 0
    dels = 0
    for elem in root.iter():
        name = _local_name(elem.tag)
        if name == "ins":
            ins += 1
        elif name == "del":
            dels += 1
    return (ins, dels)


def collect_ooxml_metadata(path: Path) -> list[MetaItem]:
    """Kumpulkan metadata OOXML + indikator privasi.

    Mengembalikan MetaItem dengan poin privasi (bobot AGENTS.md). Nilai poin
    ini nanti dipakai analyzer/scoring.py (Langkah 9) untuk skor privasi.
    """

    items: list[MetaItem] = []
    try:
        with ZipFile(path) as zf:
            names = zf.namelist()

            core_text = _read_zip_text(zf, "docProps/core.xml")
            app_text = _read_zip_text(zf, "docProps/app.xml")

            if core_text:
                try:
                    root = _parse_xml(core_text)
                    _add(
                        items,
                        key="author",
                        label="Penulis",
                        value=_text_of(root, f"{{{_NS['dc']}}}creator"),
                        points=10,
                    )
                    _add(
                        items,
                        key="last_modified_by",
                        label="Pengubah terakhir",
                        value=_text_of(root, f"{{{_NS['cp']}}}lastModifiedBy"),
                        points=10,
                    )
                    # Field tanpa poin privasi tapi berguna untuk konteks forensik.
                    title = _text_of(root, f"{{{_NS['dc']}}}title")
                    if title:
                        items.append(MetaItem(key="title", label="Judul", value=title, points=0))
                    created = _text_of(root, f"{{{_NS['dcterms']}}}created")
                    if created:
                        items.append(MetaItem(key="created", label="Dibuat", value=created, points=0))
                    modified = _text_of(root, f"{{{_NS['dcterms']}}}modified")
                    if modified:
                        items.append(MetaItem(key="modified", label="Diubah", value=modified, points=0))
                    revision = _text_of(root, f"{{{_NS['cp']}}}revision")
                    if revision:
                        items.append(MetaItem(key="revision", label="Revisi", value=revision, points=0))
                except Exception as exc:
                    logger.debug("Gagal parse core.xml %s: %s", path.name, exc)

            if app_text:
                try:
                    root = _parse_xml(app_text)
                    company = _text_of(root, f"{{{_NS['ep']}}}Company")
                    _add(items, key="company", label="Perusahaan", value=company, points=15)
                    app_name = _text_of(root, f"{{{_NS['ep']}}}Application")
                    app_ver = _text_of(root, f"{{{_NS['ep']}}}AppVersion")
                    app_value = " ".join(part for part in [app_name, app_ver] if part).strip()
                    _add(items, key="app", label="Aplikasi pembuat", value=app_value, points=5)
                except Exception as exc:
                    logger.debug("Gagal parse app.xml %s: %s", path.name, exc)

            comment_count = _count_comments(zf, names)
            if comment_count > 0:
                items.append(
                    MetaItem(
                        key="comments",
                        label="Komentar",
                        value=f"{comment_count} komentar",
                        points=15,
                    )
                )

            ins_count, del_count = _count_tracked_changes(zf)
            if ins_count > 0 or del_count > 0:
                items.append(
                    MetaItem(
                        key="tracked_changes",
                        label="Tracked changes",
                        value=f"{ins_count} penyisipan, {del_count} penghapusan",
                        points=20,
                    )
                )

            # EXIF GPS pada JPEG di folder media/ (statis, hanya baca metadata).
            gps_found = 0
            for name in names:
                lower = name.lower()
                if not ("/media/" in lower or lower.startswith("word/media/")):
                    continue
                if not lower.endswith((".jpg", ".jpeg")):
                    continue
                gps_found += 1
                if gps_found > MAX_MEDIA_FILES:
                    break
                data = _read_zip_bytes(zf, name, max_bytes=5 * 1024 * 1024)
                if not data:
                    continue
                coords = _gps_from_jpeg_part(data)
                if coords is None:
                    continue
                lat, lon = coords
                items.append(
                    MetaItem(
                        key="gps",
                        label="GPS pada gambar",
                        value=f"{lat:.5f}, {lon:.5f} ({name.rsplit('/', 1)[-1]})",
                        points=30,
                    )
                )
                # Satu bukti GPS sudah cukup untuk skor privasi.
                break

    except BadZipFile:
        return []
    except Exception as exc:
        logger.warning("Gagal ekstrak metadata OOXML %s: %s", path.name, exc.__class__.__name__)
        return []

    return items
