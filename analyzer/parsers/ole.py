"""Parser OLE legacy (DOC/XLS) dan vbaProject.bin secara statis.

Menggunakan olefile/olevba untuk membaca metadata/stream VBA tanpa menjalankan
makro apa pun. Berkas rusak harus ditangani aman (tanpa crash).
"""

from __future__ import annotations

import logging
from pathlib import Path

import olefile

from analyzer.ioc import extract_iocs
from analyzer.rules import load_rule_defs, rules_version
from analyzer.types import AnalysisResult, Finding, Ioc
from analyzer.vba import scan_vba_source

logger = logging.getLogger(__name__)

MAX_EVIDENCE_ITEMS = 8


def _dedupe(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        item = " ".join(str(value).split()).strip()
        if not item:
            continue
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _dedupe_iocs(items: list[Ioc]) -> list[Ioc]:
    out: list[Ioc] = []
    seen: set[tuple[str, str]] = set()
    for ioc in items:
        key = (ioc.type, ioc.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(ioc)
    return out


def _finding(rule_id: str, evidence: str = "") -> Finding:
    rule = load_rule_defs()[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        evidence=evidence,
        attack=rule.attack,
        recommendation=rule.recommendation,
    )


def analyze(path: Path) -> AnalysisResult:
    """Analisis berkas OLE/VBA secara statis."""

    findings: list[Finding] = []
    iocs: list[Ioc] = []
    evidence_macro: list[str] = []
    evidence_auto: list[str] = []
    is_ole = False
    has_macros = False

    try:
        raw = path.read_bytes()
    except Exception as exc:
        logger.warning("Gagal membaca berkas OLE %s: %s", path.name, exc.__class__.__name__)
        return AnalysisResult(kind="ole", findings=(), iocs=(), rules_version=rules_version())

    try:
        is_ole = bool(olefile.isOleFile(path))
    except Exception:
        is_ole = False

    # Konfirmasi struktur OLE secara statis (tanpa eksekusi).
    ole_vba_streams: list[str] = []
    if is_ole:
        try:
            with olefile.OleFileIO(path) as ole:
                for entry in ole.listdir(streams=True, storages=False):
                    name = "/".join(entry)
                    lower = name.lower()
                    if "vba" in lower or lower.endswith("macros") or "module" in lower:
                        ole_vba_streams.append(name)
                        evidence_macro.append(f"Aliran: {name}")
                # Metadata OLE sederhana (best-effort).
                meta = ole.get_metadata()
                for attr in ("author", "last_saved_by", "creating_application"):
                    value = getattr(meta, attr, None)
                    if value:
                        evidence_macro.append(f"Metadata OLE {attr}: {str(value)[:120]}")
        except Exception as exc:
            logger.debug("Gagal membaca struktur OLE %s: %s", path.name, exc)
    if ole_vba_streams:
        has_macros = True

    scan = scan_vba_source(path, data=raw)
    if scan.has_macros or scan.autoexec or scan.streams:
        has_macros = True
    if scan.streams:
        evidence_macro.extend([f"VBA: {s}" for s in scan.streams[:4]])
    if scan.suspicious:
        evidence_macro.append("Keyword: " + ", ".join(scan.suspicious[:8]))
    if scan.autoexec:
        evidence_auto.extend(scan.autoexec)
    if scan.error and not has_macros:
        # Berkas mungkin stub vbaProject.bin tanpa struktur OLE/VBA yang bisa diparse.
        # Tetap beri sinyal aman jika namanya memang vbaProject.bin.
        pass
    iocs.extend(scan.iocs)

    # Kasus stub vbaProject.bin (placeholder teks, bukan OLE valid) harus tetap
    # ditandai sebagai makro/indikator VBA tanpa crash.
    name_lower = path.name.lower()
    text_fallback = raw.decode("utf-8", errors="ignore")
    if not has_macros and name_lower.endswith("vbaproject.bin"):
        has_macros = True
        evidence_macro.append("vbaProject.bin terdeteksi (struktur OLE/VBA tidak lengkap)")
    if not has_macros and ("attribute vb_name" in text_fallback.lower() or "sub " in text_fallback.lower()):
        # Berkas teks VBA mentah.
        if "end sub" in text_fallback.lower() or "end function" in text_fallback.lower():
            has_macros = True
            evidence_macro.append("Teks VBA terdeteksi")

    # Auto-exec fallback dari teks mentah (aman, statis).
    if has_macros:
        for marker in ("autoopen", "document_open", "workbook_open", "auto_open"):
            if marker in text_fallback.lower() and marker not in [x.lower() for x in evidence_auto]:
                evidence_auto.append(marker)

    # IOC dari teks fallback: ambil URL/email/IP; domain telanjang dari biner
    # OLE sering false positive, jadi domain disimpan hanya jika muncul sebagai URL.
    for ioc in extract_iocs(text_fallback):
        if ioc.type == "domain":
            lowered = text_fallback.lower()
            if (
                f"http://{ioc.value}" not in lowered
                and f"https://{ioc.value}" not in lowered
                and f"@{ioc.value}" not in lowered
            ):
                continue
        iocs.append(ioc)
    iocs = _dedupe_iocs(iocs)

    if has_macros:
        findings.append(
            _finding(
                "off.macro",
                "\n".join(_dedupe(evidence_macro)[:MAX_EVIDENCE_ITEMS]) or "Makro VBA terdeteksi",
            )
        )
    if evidence_auto:
        findings.append(
            _finding(
                "off.macro_autoexec",
                "Auto-exec: " + ", ".join(_dedupe(evidence_auto)[:MAX_EVIDENCE_ITEMS]),
            )
        )

    return AnalysisResult(
        kind="ole",
        findings=tuple(findings),
        iocs=tuple(iocs),
        rules_version=rules_version(),
    )
