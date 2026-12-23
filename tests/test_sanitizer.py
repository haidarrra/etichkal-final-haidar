"""Tes sanitasi OOXML statis (Langkah C)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
from zipfile import ZipFile

import piexif
from PIL import Image

from analyzer.parsers import analyze_document
from analyzer.sanitizer import sanitize_ooxml
from analyzer.scoring import calculate_privacy, calculate_risk

CT = """<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="bin" ContentType="application/octet-stream"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""

ROOT_RELS = """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

DOCUMENT = """<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Isi aman</w:t></w:r></w:p></w:body>
</w:document>"""


def _make_zip(path: Path, files: dict[str, str | bytes]) -> Path:
    with ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data.encode("utf-8") if isinstance(data, str) else data)
    return path


def _jpeg_with_gps() -> bytes:
    exif = {
        "0th": {},
        "Exif": {},
        "GPS": {
            piexif.GPSIFD.GPSLatitudeRef: b"S",
            piexif.GPSIFD.GPSLatitude: ((6, 1), (58, 1), (0, 1)),
            piexif.GPSIFD.GPSLongitudeRef: b"E",
            piexif.GPSIFD.GPSLongitude: ((110, 1), (25, 1), (0, 1)),
        },
        "1st": {},
        "thumbnail": None,
    }
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), "white").save(buf, format="JPEG", exif=piexif.dump(exif))
    return buf.getvalue()


def _t3_docx(path: Path) -> Path:
    rels = """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://evil-lab.example/template.dotx" TargetMode="External"/>
</Relationships>"""
    return _make_zip(
        path,
        {
            "[Content_Types].xml": CT,
            "_rels/.rels": ROOT_RELS,
            "word/document.xml": DOCUMENT,
            "word/_rels/document.xml.rels": rels,
        },
    )


def _t4_xlsx(path: Path) -> Path:
    ct = CT.replace(
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>',
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    )
    workbook = """<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
 xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Data" sheetId="1" r:id="rId1" state="hidden"/></sheets>
</workbook>"""
    rels = """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="data.contoh.example/book.xlsx" TargetMode="External"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/vbaProject" Target="vbaProject.bin"/>
</Relationships>"""
    return _make_zip(
        path,
        {
            "[Content_Types].xml": ct,
            "_rels/.rels": ROOT_RELS.replace("word/document.xml", "xl/workbook.xml"),
            "xl/workbook.xml": workbook,
            "xl/_rels/workbook.xml.rels": rels,
            "xl/vbaProject.bin": b"placeholder-vba-stub-not-macro",
            "xl/worksheets/sheet1.xml": '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>',
        },
    )


def _t5_docx(path: Path) -> Path:
    core = """<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/">
 <dc:creator>Budi Santoso</dc:creator><cp:lastModifiedBy>Siti Rahma</cp:lastModifiedBy>
</cp:coreProperties>"""
    app = """<?xml version="1.0" encoding="UTF-8"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
 <Application>Microsoft Office Word</Application><Company>PT Contoh</Company>
</Properties>"""
    doc = """<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
 <w:body><w:p><w:ins w:id="1"><w:r><w:t>tambahan</w:t></w:r></w:ins><w:del w:id="2"><w:r><w:delText>hapus</w:delText></w:r></w:del></w:p></w:body>
</w:document>"""
    comments = """<?xml version="1.0" encoding="UTF-8"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
 <w:comment w:id="1"><w:p><w:r><w:t>Catatan</w:t></w:r></w:p></w:comment>
</w:comments>"""
    return _make_zip(
        path,
        {
            "[Content_Types].xml": CT,
            "_rels/.rels": ROOT_RELS,
            "word/document.xml": doc,
            "word/comments.xml": comments,
            "docProps/core.xml": core,
            "docProps/app.xml": app,
            "word/media/image1.jpg": _jpeg_with_gps(),
        },
    )


def _scores(path: Path, kind: str) -> tuple[int, int]:
    result = analyze_document(path, kind)
    risk = calculate_risk(result.findings, watchlist_hit=False)
    privacy = calculate_privacy(result.meta)
    return risk.score, privacy.score


def test_t3_sanitasi_turun_ke_nol(tmp_path: Path) -> None:
    src = _t3_docx(tmp_path / "t3.docx")
    before_hash = hashlib.sha256(src.read_bytes()).hexdigest()
    dst = tmp_path / "t3-bersih.docx"
    actions = sanitize_ooxml(src, dst)

    assert hashlib.sha256(src.read_bytes()).hexdigest() == before_hash
    assert analyze_document(dst, "docx").findings == ()
    assert _scores(dst, "docx")[0] == 0
    assert any("relasi eksternal" in a for a in actions)


def test_t4_sanitasi_turun_ke_nol(tmp_path: Path) -> None:
    src = _t4_xlsx(tmp_path / "t4.xlsx")
    before_hash = hashlib.sha256(src.read_bytes()).hexdigest()
    dst = tmp_path / "t4-bersih.xlsx"
    sanitize_ooxml(src, dst)

    assert hashlib.sha256(src.read_bytes()).hexdigest() == before_hash
    risk, _ = _scores(dst, "xlsx")
    assert risk == 0
    with ZipFile(dst) as zf:
        assert not any("vbaproject" in n.lower() for n in zf.namelist())


def test_t5_sanitasi_privasi_turun_ke_nol(tmp_path: Path) -> None:
    src = _t5_docx(tmp_path / "t5.docx")
    before_hash = hashlib.sha256(src.read_bytes()).hexdigest()
    assert _scores(src, "docx") == (0, 100)
    dst = tmp_path / "t5-bersih.docx"
    sanitize_ooxml(src, dst)

    assert hashlib.sha256(src.read_bytes()).hexdigest() == before_hash
    risk, privacy = _scores(dst, "docx")
    assert risk == 0
    assert privacy == 0
    with ZipFile(dst) as zf:
        jpg = zf.read("word/media/image1.jpg")
        assert b"Exif\x00\x00" not in jpg
