"""Tes metadata inspector OOXML (Langkah 7 / T5)."""

from __future__ import annotations

import io
from pathlib import Path
from zipfile import ZipFile

import piexif
from PIL import Image

from analyzer.parsers.metadata import collect_ooxml_metadata, summarize_privacy


def _write_zip(path: Path, files: dict[str, str | bytes]) -> Path:
    with ZipFile(path, "w") as zf:
        for name, data in files.items():
            if isinstance(data, str):
                data = data.encode("utf-8")
            zf.writestr(name, data)
    return path


def _content_types() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="jpeg" ContentType="image/jpeg"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )


def _rels() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )


def _core_xml(
    *,
    creator: str = "",
    last_modified_by: str = "",
    title: str = "",
    revision: str = "",
) -> str:
    return f"""<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>
<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\"
 xmlns:dc=\"http://purl.org/dc/elements/1.1/\"
 xmlns:dcterms=\"http://purl.org/dc/terms/\"
 xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">
  <dc:title>{title}</dc:title>
  <dc:creator>{creator}</dc:creator>
  <cp:lastModifiedBy>{last_modified_by}</cp:lastModifiedBy>
  <cp:revision>{revision}</cp:revision>
  <dcterms:created xsi:type=\"dcterms:W3CDTF\">2026-10-02T03:10:00Z</dcterms:created>
  <dcterms:modified xsi:type=\"dcterms:W3CDTF\">2026-11-28T09:41:00Z</dcterms:modified>
</cp:coreProperties>"""


def _app_xml(*, app: str = "", company: str = "", app_version: str = "") -> str:
    return f"""<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>
<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"
 xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\">
  <Application>{app}</Application>
  <Company>{company}</Company>
  <AppVersion>{app_version}</AppVersion>
</Properties>"""


def _document_xml(*, ins: int = 0, dels: int = 0) -> str:
    ins_xml = "".join(
        f'<w:ins w:id="{i}" w:author="Budi"><w:r><w:t>tambahan</w:t></w:r></w:ins>'
        for i in range(ins)
    )
    del_xml = "".join(
        f'<w:del w:id="{i}" w:author="Siti"><w:r><w:delText>hapus</w:delText></w:r></w:del>'
        for i in range(dels)
    )
    return f"""<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">
  <w:body><w:p><w:r><w:t>Isi</w:t></w:r>{ins_xml}{del_xml}</w:p></w:body>
</w:document>"""


def _comments_xml(count: int) -> str:
    items = "".join(
        f'<w:comment w:id="{i}" w:author="Budi"><w:p><w:r><w:t>Komentar {i}</w:t></w:r></w:p></w:comment>'
        for i in range(count)
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"{items}</w:comments>"
    )


def _jpeg_with_gps(lat_deg: float = -6.9667, lon_deg: float = 110.4167) -> bytes:
    """Buat JPEG kecil dengan EXIF GPS (koordinat desimal -> DMS)."""

    def to_dms_rational(value: float) -> tuple[tuple[int, int], tuple[int, int], tuple[int, int]]:
        value = abs(value)
        deg = int(value)
        minutes_float = (value - deg) * 60
        minute = int(minutes_float)
        sec = round((minutes_float - minute) * 60 * 100)
        return ((deg, 1), (minute, 1), (sec, 100))

    lat_ref = b"S" if lat_deg < 0 else b"N"
    lon_ref = b"W" if lon_deg < 0 else b"E"
    exif_dict = {
        "0th": {},
        "Exif": {},
        "GPS": {
            piexif.GPSIFD.GPSLatitudeRef: lat_ref,
            piexif.GPSIFD.GPSLatitude: to_dms_rational(lat_deg),
            piexif.GPSIFD.GPSLongitudeRef: lon_ref,
            piexif.GPSIFD.GPSLongitude: to_dms_rational(lon_deg),
        },
        "1st": {},
        "thumbnail": None,
    }
    exif_bytes = piexif.dump(exif_dict)
    img = Image.new("RGB", (8, 8), "white")
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif_bytes)
    return buf.getvalue()


def _make_docx(path: Path, *, core: str, app: str, document: str, extra: dict[str, str | bytes] | None = None) -> Path:
    files: dict[str, str | bytes] = {
        "[Content_Types].xml": _content_types(),
        "_rels/.rels": _rels(),
        "word/document.xml": document,
        "docProps/core.xml": core,
        "docProps/app.xml": app,
    }
    if extra:
        files.update(extra)
    return _write_zip(path, files)


def test_docx_tanpa_metadata_skor_rendah(tmp_path: Path) -> None:
    path = _make_docx(
        tmp_path / "bersih.docx",
        core=_core_xml(),
        app=_app_xml(),
        document=_document_xml(),
    )

    items = collect_ooxml_metadata(path)
    summary = summarize_privacy(items)

    assert summary.score < 30
    assert summary.level == "low"
    # Tidak ada indikator privasi berbobot.
    assert all(item.points == 0 for item in items)


def test_t5_metadata_bocor_skor_100(tmp_path: Path) -> None:
    # T5: penulis, pengubah terakhir, perusahaan, aplikasi, komentar,
    # tracked changes, GPS pada gambar -> privasi Tinggi (100).
    path = _make_docx(
        tmp_path / "t5.docx",
        core=_core_xml(
            creator="Budi Santoso",
            last_modified_by="Siti Rahma",
            title="Proposal Klien",
            revision="14",
        ),
        app=_app_xml(app="Microsoft Office Word", company="PT Contoh Nusantara", app_version="16.0000"),
        document=_document_xml(ins=2, dels=1),
        extra={
            "word/comments.xml": _comments_xml(2),
            "word/media/image1.jpg": _jpeg_with_gps(-6.9667, 110.4167),
        },
    )

    items = collect_ooxml_metadata(path)
    summary = summarize_privacy(items)
    by_key = {item.key: item for item in items}

    assert by_key["author"].points == 10
    assert by_key["author"].value == "Budi Santoso"
    assert by_key["last_modified_by"].points == 10
    assert by_key["company"].points == 15
    assert by_key["app"].points == 5
    assert by_key["comments"].points == 15
    assert "2 komentar" in by_key["comments"].value
    assert by_key["tracked_changes"].points == 20
    assert "2 penyisipan" in by_key["tracked_changes"].value
    assert "1 penghapusan" in by_key["tracked_changes"].value
    assert by_key["gps"].points == 30
    assert "-6.9" in by_key["gps"].value
    assert "110.4" in by_key["gps"].value

    # Total 105 dibatasi ke 100 (sesuai prototipe/AGENTS).
    assert summary.score == 100
    assert summary.level == "high"


def test_jpeg_tanpa_gps_tidak_memberi_poin(tmp_path: Path) -> None:
    img = Image.new("RGB", (8, 8), "white")
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    path = _make_docx(
        tmp_path / "nogps.docx",
        core=_core_xml(creator="Ani"),
        app=_app_xml(),
        document=_document_xml(),
        extra={"word/media/image1.jpg": buf.getvalue()},
    )

    items = collect_ooxml_metadata(path)
    keys = {item.key for item in items}
    assert "gps" not in keys
    assert summarize_privacy(items).score == 10  # hanya author
