"""Analisis makro VBA secara statis menggunakan oletools.olevba.

Modul ini TIDAK menjalankan makro. Ia hanya membaca aliran VBA dan string,
lalu mengekstrak indikator (auto-exec, kata kunci mencurigakan, IOC).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from oletools.olevba import VBA_Parser

from analyzer.ioc import extract_iocs
from analyzer.types import Ioc

logger = logging.getLogger(__name__)

# Prosedur auto-exec yang umum pada dokumen Office.
AUTOEXEC_NAMES = {
    "autoopen",
    "autoclose",
    "autoexec",
    "document_open",
    "document_close",
    "documentopen",
    "workbook_open",
    "workbook_activate",
    "workbookopen",
    "auto_open",
    "auto_close",
    "autoexit",
}

AUTOEXEC_RE = re.compile(
    r"\b(?:autoopen|autoclose|autoexec|document_open|document_close|"
    r"workbook_open|workbook_activate|auto_open|auto_close|autoexit)\b",
    re.IGNORECASE,
)

SUSPICIOUS_KEYWORDS = (
    "Shell",
    "CreateObject",
    "WScript",
    "URLDownloadToFile",
    "powershell",
    "cmd.exe",
    "Environ",
    "Lib ",
    "CallByName",
)


@dataclass(slots=True)
class VbaScanResult:
    """Hasil scan VBA statis untuk satu berkas/stream."""

    has_macros: bool = False
    autoexec: list[str] = field(default_factory=list)
    suspicious: list[str] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)
    streams: list[str] = field(default_factory=list)
    error: str | None = None

    def evidence_lines(self) -> list[str]:
        lines: list[str] = []
        if self.streams:
            uniq_streams: list[str] = []
            for name in self.streams:
                if name and name not in uniq_streams:
                    uniq_streams.append(name)
            if uniq_streams:
                lines.append("Stream: " + ", ".join(uniq_streams[:6]))
        if self.autoexec:
            lines.append("Auto-exec: " + ", ".join(self.autoexec[:8]))
        if self.suspicious:
            lines.append("Keyword: " + ", ".join(self.suspicious[:8]))
        if self.error:
            lines.append("Catatan: " + self.error)
        return lines


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        key = item.strip()
        if not key:
            continue
        low = key.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append(key)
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


def scan_vba_source(path: Path, *, data: bytes | None = None) -> VbaScanResult:
    """Scan VBA/OLE container secara statis. Tidak menjalankan macro."""

    result = VbaScanResult()
    parser: VBA_Parser | None = None
    try:
        if data is not None:
            parser = VBA_Parser(str(path), data=data)
        else:
            parser = VBA_Parser(str(path))

        try:
            detected = bool(parser.detect_vba_macros())
        except Exception:
            detected = False
        result.has_macros = detected

        macros = []
        try:
            macros = list(parser.extract_macros() or [])
        except Exception as exc:
            # Stub vbaProject.bin (placeholder teks) bisa memicu error parse OLE;
            # tetap tandai sebagai macro-like container bila ada data.
            result.error = f"ekstraksi VBA terbatas ({exc.__class__.__name__})"
            macros = []

        for item in macros:
            if not isinstance(item, (tuple, list)) or len(item) < 4:
                continue
            stream_path = str(item[1] or "")
            vba_filename = str(item[2] or "")
            vba_code = str(item[3] or "")
            name = vba_filename or stream_path or str(path.name)
            result.streams.append(name)

            # Deteksi auto-exec dari nama stream/prosedur.
            lowered_name = name.lower()
            for auto in AUTOEXEC_NAMES:
                if auto in lowered_name:
                    result.autoexec.append(auto)

            # Deteksi dari isi kode (statis).
            for match in AUTOEXEC_RE.finditer(vba_code):
                result.autoexec.append(match.group(0))
            # Bentuk "Sub Auto_Open()" / "Sub Workbook_Open()"
            for match in re.finditer(r"\bSub\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", vba_code, re.IGNORECASE):
                proc = match.group(1)
                if proc.lower() in AUTOEXEC_NAMES:
                    result.autoexec.append(proc)

            for keyword in SUSPICIOUS_KEYWORDS:
                if keyword.lower() in vba_code.lower():
                    result.suspicious.append(keyword)

            # IOC dari string macro (hanya ekstraksi teks; tidak fetch).
            # Simpan URL/email/IP; domain telanjang dari kode VBA sering false positive.
            for ioc in extract_iocs(vba_code):
                if ioc.type == "domain":
                    lowered = vba_code.lower()
                    if (
                        f"http://{ioc.value}" not in lowered
                        and f"https://{ioc.value}" not in lowered
                        and f"@{ioc.value}" not in lowered
                    ):
                        continue
                result.iocs.append(ioc)

        # analyze_macros memberi sinyal autoexec/suspicious/IOC tambahan.
        try:
            analysis = list(parser.analyze_macros() or [])
        except Exception:
            analysis = []
        for row in analysis:
            if not isinstance(row, (tuple, list)) or len(row) < 2:
                continue
            kind = str(row[0] or "")
            keyword = str(row[1] or "")
            desc = str(row[2] or "") if len(row) > 2 else ""
            kind_l = kind.lower()
            if kind_l == "autoexec":
                result.autoexec.append(keyword)
            elif kind_l in {"suspicious", "hex string"}:
                result.suspicious.append(keyword)
            elif kind_l == "ioc":
                # desc biasanya berisi tipe (URL, User-Agent, Executable name, etc.)
                raw = keyword.strip()
                if desc.lower() == "url" or raw.lower().startswith(("http://", "https://")):
                    result.iocs.extend(extract_iocs(raw))
                elif "@" in raw:
                    result.iocs.extend(extract_iocs(raw))
                # nama executable tidak dimasukkan sebagai IOC jaringan.

        # Jika olevba tidak mendeteksi macro tapi teks terlihat seperti VBA,
        # tetap beri sinyal minimal (kasus stub/stream teks).
        if not result.has_macros and data is not None:
            text = data.decode("utf-8", errors="ignore")
            if "sub " in text.lower() and "end sub" in text.lower():
                result.has_macros = True
                result.streams.append(path.name)
                for match in AUTOEXEC_RE.finditer(text):
                    result.autoexec.append(match.group(0))
                for keyword in SUSPICIOUS_KEYWORDS:
                    if keyword.lower() in text.lower():
                        result.suspicious.append(keyword)
                result.iocs.extend(extract_iocs(text))

        result.autoexec = _dedupe(result.autoexec)
        result.suspicious = _dedupe(result.suspicious)
        result.streams = _dedupe(result.streams)
        result.iocs = _dedupe_iocs(result.iocs)

    except Exception as exc:
        logger.warning("Gagal scan VBA %s: %s", path.name, exc.__class__.__name__)
        result.error = exc.__class__.__name__
        # fallback aman: deteksi string auto-exec dari bytes mentah bila ada
        if data is None:
            try:
                data = path.read_bytes()
            except Exception:
                data = b""
        text = data.decode("latin-1", errors="ignore")
        if AUTOEXEC_RE.search(text):
            result.has_macros = True
            result.autoexec = _dedupe([m.group(0) for m in AUTOEXEC_RE.finditer(text)])
            result.iocs = _dedupe_iocs(extract_iocs(text))
    finally:
        if parser is not None:
            try:
                parser.close()
            except Exception:
                pass

    return result
