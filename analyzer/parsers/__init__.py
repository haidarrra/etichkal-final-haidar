"""Pemilihan parser berdasarkan jenis dokumen.

Parser stub Langkah 3 hanya mengembalikan AnalysisResult kosong. Kontrak
setiap modul parser tetap `def analyze(path: Path) -> AnalysisResult`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from analyzer.parsers import ole, ooxml, pdf
from analyzer.types import AnalysisResult

PARSERS: dict[str, Callable[[Path], AnalysisResult]] = {
    "pdf": pdf.analyze,
    "docx": ooxml.analyze,
    "xlsx": ooxml.analyze,
    "pptx": ooxml.analyze,
    "doc": ole.analyze,
    "xls": ole.analyze,
}


class UnsupportedKind(Exception):
    """Jenis dokumen tidak punya parser; job ditandai gagal, bukan crash."""


def analyze_document(path: Path, kind: str) -> AnalysisResult:
    """Panggil parser sesuai jenis; berkas tidak pernah dieksekusi."""

    parser = PARSERS.get(kind)
    if parser is None:
        raise UnsupportedKind(f"Jenis dokumen tidak didukung: {kind!r}")
    result = parser(path)
    # Parser OOXML dipakai untuk docx/xlsx/pptx; selaraskan jenis hasil
    # dengan jenis yang dideteksi Intake.
    if result.kind != kind:
        return replace(result, kind=kind)
    return result
