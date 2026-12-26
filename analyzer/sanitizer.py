"""Sanitasi statis dokumen OOXML (DOCX/XLSX/PPTX).

Berkas asli tidak pernah diubah. Semua perubahan ditulis ke salinan baru di
karantina. XML diparse dengan defusedxml; JPEG hanya dipangkas segmen APP1
(EXIF) pada level byte tanpa decode/render.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

from defusedxml import ElementTree as ET
from xml.etree import ElementTree as StdET

logger = logging.getLogger(__name__)

MAX_PART_BYTES = 20 * 1024 * 1024
MAX_ENTRIES = 2000

CP = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC = "http://purl.org/dc/elements/1.1/"
DCTERMS = "http://purl.org/dc/terms/"
EP = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
REL = "http://schemas.openxmlformats.org/package/2006/relationships"
CT = "http://schemas.openxmlformats.org/package/2006/content-types"

_NAMESPACE_PREFIXES = {
    "cp": CP,
    "dc": DC,
    "dcterms": DCTERMS,
    "ep": EP,
    "w": W,
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    "rel": REL,
    "ct": CT,
}
for _prefix, _uri in _NAMESPACE_PREFIXES.items():
    StdET.register_namespace(_prefix, _uri)

_DDE_RE = re.compile(r"\bDDE(?:AUTO)?\b", re.IGNORECASE)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _is_dropped_part(name: str) -> bool:
    lower = name.lower()
    return (
        lower.endswith("vbaproject.bin")
        or "/embeddings/" in lower
        or "/activex/" in lower
        or re.search(r"/comments[^/]*\.xml$", lower) is not None
    )


def _to_bytes(root: ET.Element) -> bytes:
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _sanitize_content_types(data: bytes, dropped_names: list[str], actions: list[str]) -> bytes:
    try:
        root = ET.fromstring(data)
    except Exception:
        return data
    removed = 0
    for child in list(root):
        if _local_name(child.tag) != "Override":
            continue
        part = (child.attrib.get("PartName") or "").lstrip("/").lower()
        if any(part == n.lower() for n in dropped_names):
            root.remove(child)
            removed += 1
    # Hapus DefaultExtension untuk bin bila tidak ada lagi vbaProject.
    if not any(n.lower().endswith(".bin") for n in dropped_names):
        pass
    else:
        for child in list(root):
            if _local_name(child.tag) == "Default" and (child.attrib.get("Extension") or "").lower() == "bin":
                root.remove(child)
                removed += 1
    if removed:
        actions.append(f"Hapus {removed} entri Content_Types untuk bagian berbahaya.")
    return _to_bytes(root)


def _sanitize_rels(data: bytes, actions: list[str]) -> bytes:
    try:
        root = ET.fromstring(data)
    except Exception:
        return data
    neutralized = 0
    removed = 0
    for rel in list(root):
        if _local_name(rel.tag) != "Relationship":
            continue
        if (rel.attrib.get("TargetMode") or "").strip().lower() != "external":
            continue
        rtype = (rel.attrib.get("Type") or "").lower()
        target = (rel.attrib.get("Target") or "").strip()
        if not target or target.lower() == "about:blank":
            continue
        if rtype.endswith("/attachedtemplate") or "externallink" in rtype:
            root.remove(rel)
            removed += 1
        else:
            rel.attrib["Target"] = "about:blank"
            neutralized += 1
    if removed:
        actions.append(f"Hapus {removed} relasi eksternal template/link.")
    if neutralized:
        actions.append(f"Netralisasi {neutralized} relasi eksternal ke about:blank.")
    return _to_bytes(root) if (removed or neutralized) else data


def _clear_docprops(data: bytes, label: str, actions: list[str]) -> bytes:
    try:
        root = ET.fromstring(data)
    except Exception:
        return b""
    for child in list(root):
        root.remove(child)
    actions.append(f"Kosongkan {label}.")
    return _to_bytes(root)


def _strip_dde(root: ET.Element, actions: list[str]) -> bool:
    changed = False
    for elem in list(root.iter()):
        name = _local_name(elem.tag)
        if name == "instrText":
            text = "".join(elem.itertext())
            if _DDE_RE.search(text):
                parent = None
                for candidate in root.iter():
                    if elem in list(candidate):
                        parent = candidate
                        break
                if parent is not None:
                    parent.remove(elem)
                    changed = True
        for attr_name, attr_val in list(elem.attrib.items()):
            if _local_name(attr_name) == "instr" and _DDE_RE.search(attr_val or ""):
                del elem.attrib[attr_name]
                changed = True
    if changed:
        actions.append("Hapus field/atruktur DDE dari dokumen.")
    return changed


def _accept_tracked_changes(root: ET.Element, actions: list[str]) -> bool:
    changed = False
    # Hapus w:del sepenuhnya, buka bungkus w:ins (pindahkan anak ke posisi induk).
    for parent in list(root.iter()):
        for child in list(parent):
            name = _local_name(child.tag)
            if name == "del":
                parent.remove(child)
                changed = True
            elif name == "ins":
                index = list(parent).index(child)
                children = list(child)
                parent.remove(child)
                for offset, grandchild in enumerate(children):
                    parent.insert(index + offset, grandchild)
                changed = True
    if changed:
        actions.append("Terima tracked changes (hapus w:del, buka w:ins).")
    return changed


def _strip_hidden_sheets(root: ET.Element, actions: list[str]) -> bool:
    changed = False
    for elem in root.iter():
        if _local_name(elem.tag) != "sheet":
            continue
        for attr in list(elem.attrib):
            if _local_name(attr) == "state" and (elem.attrib[attr] or "").strip().lower() in {"hidden", "veryhidden"}:
                del elem.attrib[attr]
                changed = True
    if changed:
        actions.append("Hapus atribut state hidden/veryHidden pada sheet.")
    return changed


def _strip_jpeg_exif(data: bytes) -> tuple[bytes, bool]:
    """Hapus segmen APP1 berisi EXIF tanpa mendekode gambar."""
    if not data.startswith(b"\xff\xd8"):
        return data, False
    out = bytearray(data[:2])
    pos = 2
    n = len(data)
    changed = False
    while pos + 4 <= n:
        if data[pos] != 0xFF:
            out.extend(data[pos:])
            break
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker in {0xD8, 0xD9} or 0xD0 <= marker <= 0xD7:
            out.extend(b"\xff" + bytes([marker]))
            continue
        if pos + 2 > n:
            out.extend(b"\xff" + bytes([marker]))
            break
        length = int.from_bytes(data[pos : pos + 2], "big")
        if length < 2 or pos + length > n:
            out.extend(data[pos - 2 :])
            break
        seg = data[pos : pos + length]
        if marker == 0xE1 and seg[2:8] == b"Exif\x00\x00":
            changed = True
            pos += length
            continue
        out.extend(b"\xff" + bytes([marker]) + seg)
        pos += length
        if marker == 0xDA:
            out.extend(data[pos:])
            break
    return bytes(out), changed


def sanitize_ooxml(src: Path, dst: Path) -> list[str]:
    """Buat salinan bersih dari src ke dst; kembalikan daftar tindakan."""

    actions: list[str] = []
    try:
        with ZipFile(src) as zin:
            names = zin.namelist()
            if len(names) > MAX_ENTRIES:
                raise ValueError("Terlalu banyak entri OOXML untuk disanitasi.")
            dropped = [n for n in names if _is_dropped_part(n)]
            if dropped:
                actions.append(f"Hapus {len(dropped)} bagian berbahaya (makro/OLE/ActiveX/komentar).")

            dst.parent.mkdir(parents=True, exist_ok=True)
            with ZipFile(dst, "w", compression=ZIP_DEFLATED) as zout:
                for info in zin.infolist():
                    name = info.filename
                    if _is_dropped_part(name):
                        continue
                    try:
                        data = zin.read(name)
                    except Exception:
                        continue
                    if len(data) > MAX_PART_BYTES:
                        continue
                    lower = name.lower()

                    if lower == "[content_types].xml":
                        data = _sanitize_content_types(data, dropped, actions)
                    elif lower.endswith(".rels"):
                        data = _sanitize_rels(data, actions)
                    elif lower == "docprops/core.xml":
                        data = _clear_docprops(data, "docProps/core.xml", actions)
                    elif lower == "docprops/app.xml":
                        data = _clear_docprops(data, "docProps/app.xml", actions)
                    elif lower.endswith((".xml", ".rels")):
                        try:
                            root = ET.fromstring(data)
                        except Exception:
                            pass
                        else:
                            changed = False
                            if lower.startswith(("word/", "xl/", "ppt/")):
                                changed = _strip_dde(root, actions) or changed
                                changed = _accept_tracked_changes(root, actions) or changed
                            if lower == "xl/workbook.xml":
                                changed = _strip_hidden_sheets(root, actions) or changed
                            if changed:
                                data = _to_bytes(root)
                    elif "/media/" in lower and lower.endswith((".jpg", ".jpeg")):
                        clean, had_exif = _strip_jpeg_exif(data)
                        if had_exif:
                            actions.append("Hapus EXIF/GPS dari gambar media.")
                            data = clean
                    zout.writestr(name, data)
    except (BadZipFile, OSError, ValueError) as exc:
        logger.warning("Gagal sanitasi %s: %s", src.name, exc.__class__.__name__)
        raise
    return actions or ["Tidak ada perubahan yang diperlukan."]
