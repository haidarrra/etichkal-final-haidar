"""Parser OOXML statis (DOCX/XLSX/PPTX).

Arsip dibaca dengan zipfile tanpa diekstrak ke disk. Semua XML diparse dengan
defusedxml. Dokumen tidak pernah dibuka, dirender, atau dijalankan.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from defusedxml import ElementTree as ET

from analyzer.ioc import extract_iocs, should_ignore_domain
from analyzer.parsers.metadata import collect_ooxml_metadata
from analyzer.rules import load_rule_defs, rules_version
from analyzer.types import AnalysisResult, Finding, Ioc, MetaItem
from analyzer.vba import scan_vba_source

logger = logging.getLogger(__name__)

MAX_XML_PARTS = 80
MAX_PART_BYTES = 2 * 1024 * 1024
MAX_EVIDENCE = 240

_NS = {
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
}

_SAFE_URL_RE = re.compile(r"^(https?|mailto|ftp)://", re.IGNORECASE)
_MAILTO_RE = re.compile(r"^mailto:(.+)$", re.IGNORECASE)


def _clip(value: str, limit: int = MAX_EVIDENCE) -> str:
    text = " ".join(value.replace("\x00", " ").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _finding(rule_id: str, evidence: str = "") -> Finding:
    rule = load_rule_defs()[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        evidence=_clip(evidence) if evidence else "",
        attack=rule.attack,
        recommendation=rule.recommendation,
    )


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _read_zip_text(zf: ZipFile, name: str) -> str | None:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_PART_BYTES:
        return None
    try:
        return zf.read(name).decode("utf-8", errors="replace")
    except Exception:
        return None


def _iter_xml_parts(names: list[str]) -> list[str]:
    parts: list[str] = []
    for name in names:
        lower = name.lower()
        if not (lower.endswith(".xml") or lower.endswith(".rels")):
            continue
        if lower == "[content_types].xml" or lower.startswith("docprops/"):
            # docProps tetap diparse terpisah untuk metadata.
            parts.append(name)
            continue
        parts.append(name)
    # Batasi jumlah part yang dipindai untuk menjaga kinerja/batas waktu.
    priority = [n for n in parts if n.endswith(".rels") or n in ("word/document.xml", "xl/workbook.xml")]
    rest = [n for n in parts if n not in priority]
    ordered = priority + rest
    return ordered[:MAX_XML_PARTS]


def _add_iocs(target: list[Ioc], seen: set[tuple[str, str]], text: str) -> None:
    for ioc in extract_iocs(text):
        key = (ioc.type, ioc.value)
        if key in seen:
            continue
        seen.add(key)
        target.append(ioc)


def _add_ioc_value(target: list[Ioc], seen: set[tuple[str, str]], kind: str, value: str) -> None:
    key = (kind, value)
    if not value or key in seen:
        return
    seen.add(key)
    target.append(Ioc(type=kind, value=value))


def _extract_target_iocs(target: list[Ioc], seen: set[tuple[str, str]], target_value: str) -> None:
    value = target_value.strip()
    if not value:
        return
    mail = _MAILTO_RE.match(value)
    if mail:
        addr = mail.group(1).split("?", 1)[0].strip().lower()
        if addr:
            _add_ioc_value(target, seen, "email", addr)
            domain = addr.rsplit("@", 1)[-1]
            if domain and not should_ignore_domain(domain):
                _add_ioc_value(target, seen, "domain", domain)
        return
    # Jangan masukkan namespace/schema OOXML sebagai IOC.
    if value.startswith(("http://", "https://", "ftp://")):
        lower = value.lower()
        if "schemas.openxmlformats.org" in lower or "purl.org" in lower or lower.startswith("http://www.w3.org/"):
            return
        _add_iocs(target, seen, value)


def _parse_xml(text: str):
    # defusedxml melindungi dari XXE/entity expansion.
    return ET.fromstring(text.encode("utf-8", errors="replace"))


def _scan_relationships(root, part_name: str, findings: dict[str, list[str]], iocs: list[Ioc], seen_iocs: set[tuple[str, str]]) -> None:
    for rel in root.iter():
        if _local_name(rel.tag) != "Relationship":
            continue
        attrs = rel.attrib
        target_mode = (attrs.get("TargetMode") or "").strip().lower()
        if target_mode != "external":
            continue
        rel_type = (attrs.get("Type") or "").strip()
        target = (attrs.get("Target") or "").strip()
        if not target or target.lower() == "about:blank":
            continue
        rel_type_lower = rel_type.lower()
        if rel_type_lower.endswith("/attachedtemplate"):
            findings.setdefault("off.template", []).append(_clip(target, 180))
        elif "externallink" in rel_type_lower or rel_type_lower.endswith("/externallinkpath"):
            findings.setdefault("off.extlink", []).append(_clip(target, 180))
        elif rel_type_lower.endswith("/hyperlink"):
            # Hyperlink eksternal tetap jadi IOC; tidak selalu temuan risiko tinggi.
            pass
        else:
            # Relasi eksternal lain tetap diperiksa sebagai IOC.
            pass
        _extract_target_iocs(iocs, seen_iocs, target)


def _scan_dde(root, part_name: str, findings: dict[str, list[str]]) -> None:
    # Field DDE bisa muncul sebagai <w:instrText>...DDE...</w:instrText>
    # atau atribut w:instr="DDE ...".
    for elem in root.iter():
        name = _local_name(elem.tag)
        if name == "instrText":
            text = "".join(elem.itertext())
            if re.search(r"\bDDE(?:AUTO)?\b", text, re.IGNORECASE):
                findings.setdefault("off.dde", []).append(part_name)
                return
        for attr_name, attr_val in elem.attrib.items():
            if _local_name(attr_name) == "instr" and re.search(r"\bDDE(?:AUTO)?\b", attr_val or "", re.IGNORECASE):
                findings.setdefault("off.dde", []).append(part_name)
                return


def _scan_hidden_sheets(root, part_name: str, findings: dict[str, list[str]]) -> None:
    if part_name != "xl/workbook.xml":
        return
    for elem in root.iter():
        if _local_name(elem.tag) != "sheet":
            continue
        state = (elem.attrib.get("state") or "").strip().lower()
        sheet_name = (elem.attrib.get("name") or "").strip()
        label = sheet_name or "(tanpa nama)"
        if state == "hidden":
            findings.setdefault("off.hidden", []).append(label)
        elif state == "veryhidden":
            findings.setdefault("off.veryhidden", []).append(label)


def _scan_xml_text_for_iocs(root, part_name: str, iocs: list[Ioc], seen_iocs: set[tuple[str, str]]) -> None:
    # Hindari memindai skema/namespace sebagai IOC; ambil teks node dan atribut
    # yang tampak seperti URL/email.
    lower = part_name.lower()
    if lower.endswith(".rels") or lower == "[content_types].xml":
        return
    # Fokus pada part konten utama; docProps dipindai terbatas.
    if not (lower.startswith("word/") or lower.startswith("xl/") or lower.startswith("ppt/")):
        if not lower.startswith("docprops/"):
            return

    for elem in root.iter():
        for attr_val in elem.attrib.values():
            if not isinstance(attr_val, str):
                continue
            val = attr_val.strip()
            if not val:
                continue
            if val.startswith(("http://", "https://", "mailto:", "ftp://")):
                _extract_target_iocs(iocs, seen_iocs, val)
        # teks node
        if elem.text:
            text = elem.text.strip()
            if text and ("http://" in text or "https://" in text or "mailto:" in text or "@" in text):
                _add_iocs(iocs, seen_iocs, text)



def analyze(path: Path) -> AnalysisResult:
    """Analisis OOXML statis. XML diparse dengan defusedxml, tanpa ekstraksi."""

    findings_map: dict[str, list[str]] = {}
    iocs: list[Ioc] = []
    seen_iocs: set[tuple[str, str]] = set()
    entries = 0

    try:
        with ZipFile(path) as zf:
            names = zf.namelist()
            entries = len(names)
            lower_names = [n.lower() for n in names]

            # VBA macro + scan isi macro secara statis (auto-exec/IOC/keyword).
            vba_parts = [n for n in names if n.lower().endswith("vbaproject.bin")]
            if vba_parts:
                findings_map["off.macro"] = vba_parts[:5]
                for part_name in vba_parts[:3]:
                    try:
                        data = zf.read(part_name)
                    except Exception:
                        continue
                    scan = scan_vba_source(path / part_name, data=data)
                    if scan.autoexec:
                        findings_map.setdefault("off.macro_autoexec", []).extend(scan.autoexec)
                    # Tambahkan bukti keyword mencurigakan ke temuan makro.
                    if scan.suspicious:
                        findings_map.setdefault("off.macro", []).extend(
                            [f"keyword: {k}" for k in scan.suspicious[:6]]
                        )
                    for ioc in scan.iocs:
                        key = (ioc.type, ioc.value)
                        if key not in seen_iocs:
                            seen_iocs.add(key)
                            iocs.append(ioc)

            # OLE / ActiveX embeddings
            ole_parts = [n for n in names if "/embeddings/" in n.lower() or "/activex/" in n.lower()]
            if ole_parts:
                findings_map["off.ole"] = ole_parts[:5]

            meta = collect_ooxml_metadata(path)

            for name in _iter_xml_parts(names):
                text = _read_zip_text(zf, name)
                if not text:
                    continue
                try:
                    root = _parse_xml(text)
                except Exception:
                    # XML rusak di satu part tidak boleh menggagalkan seluruh analisis.
                    continue

                if name.lower().endswith(".rels"):
                    _scan_relationships(root, name, findings_map, iocs, seen_iocs)
                else:
                    _scan_dde(root, name, findings_map)
                    _scan_hidden_sheets(root, name, findings_map)
                    _scan_xml_text_for_iocs(root, name, iocs, seen_iocs)

    except BadZipFile as exc:
        logger.warning("OOXML rusak %s: %s", path.name, exc.__class__.__name__)
        return AnalysisResult(kind="ooxml", findings=(), iocs=(), meta=(), entries=0, rules_version=rules_version())
    except Exception as exc:
        logger.warning("Gagal analisis OOXML %s: %s", path.name, exc.__class__.__name__)
        return AnalysisResult(kind="ooxml", findings=(), iocs=(), meta=(), entries=0, rules_version=rules_version())

    findings: list[Finding] = []
    for rule_id in [
        "off.macro",
        "off.macro_autoexec",
        "off.template",
        "off.dde",
        "off.ole",
        "off.extlink",
        "off.hidden",
        "off.veryhidden",
    ]:
        evidence_items = findings_map.get(rule_id)
        if not evidence_items:
            continue
        # Dedup evidence
        uniq: list[str] = []
        for item in evidence_items:
            if item not in uniq:
                uniq.append(item)
        findings.append(_finding(rule_id, "\n".join(uniq[:8])))

    return AnalysisResult(
        kind="ooxml",
        findings=tuple(findings),
        meta=tuple(meta),
        iocs=tuple(iocs),
        entries=entries,
        rules_version=rules_version(),
    )
