"""Tes parser PDF statis (Langkah 4)."""

from __future__ import annotations

import io
from pathlib import Path

import pikepdf
from pikepdf import Array, Dictionary, Name, String

from analyzer.parsers.pdf import analyze


def _save(pdf: pikepdf.Pdf) -> bytes:
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def make_clean_pdf() -> bytes:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(595, 842))
    pdf.docinfo["/Title"] = "Laporan Triwulan"
    pdf.docinfo["/Author"] = "Bagian Keuangan"
    pdf.docinfo["/Producer"] = "LibreOffice 24.2"
    return _save(pdf)


def make_t2_pdf() -> bytes:
    """T2: PDF dengan OpenAction + JavaScript uji + URI (seperti prototipe)."""
    pdf = pikepdf.Pdf.new()
    page = pdf.add_blank_page(page_size=(595, 842))
    js = pdf.make_stream(b"app.alert('Uji DocSentinel: tidak berbahaya');")
    pdf.Root.OpenAction = Dictionary(S=Name("/JavaScript"), JS=js)
    uri = Dictionary(
        S=Name("/URI"), URI=String("http://evil-lab.example/lapor?id=1")
    )
    annot = Dictionary(
        Type=Name("/Annot"),
        Subtype=Name("/Link"),
        Rect=Array([0, 0, 10, 10]),
        A=uri,
    )
    page.Annots = Array([annot])
    pdf.docinfo["/Author"] = "Tim Lab"
    pdf.docinfo["/Producer"] = "make_samples"
    return _save(pdf)


def make_embedded_pdf() -> bytes:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(595, 842))
    pdf.attachments["lampiran.txt"] = b"isi lampiran uji"
    return _save(pdf)


def make_encrypted_pdf() -> bytes:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(595, 842))
    buf = io.BytesIO()
    pdf.save(buf, encryption=pikepdf.Encryption(owner="owner", user="user", R=4))
    return buf.getvalue()


def make_hex_name_pdf() -> bytes:
    """PDF valid dengan nama objek ber-hex escape (#4A = J) di raw bytes."""
    # Bangun PDF minimal valid lalu sisipkan token nama hex yang tetap aman.
    base = make_clean_pdf()
    # Sisipkan nama hex sebagai komentar PDF agar struktur tetap valid.
    marker = b"\n% /Java#53cript marker\n"
    return base.replace(b"%%EOF", marker + b"%%EOF", 1)


def make_objstm_pdf() -> bytes:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(595, 842))
    buf = io.BytesIO()
    pdf.save(
        buf,
        compress_streams=True,
        object_stream_mode=pikepdf.ObjectStreamMode.generate,
    )
    return buf.getvalue()


def rule_ids(result) -> list[str]:
    return [finding.rule_id for finding in result.findings]


def test_pdf_bersih_tanpa_temuan_berbahaya(tmp_path: Path) -> None:
    path = _write(tmp_path, "bersih.pdf", make_clean_pdf())
    result = analyze(path)

    assert result.kind == "pdf"
    assert result.rules_version == "2026-12-step7-1"
    assert result.findings == ()
    keys = {item.key for item in result.meta}
    assert {"title", "author", "producer"}.issubset(keys)


def test_t2_openaction_js_dan_uri(tmp_path: Path) -> None:
    path = _write(tmp_path, "t2.pdf", make_t2_pdf())
    result = analyze(path)

    ids = rule_ids(result)
    # Hasil T2 prototipe: JS, OpenAction, URI.
    assert "pdf.js" in ids
    assert "pdf.openaction" in ids
    assert "pdf.uri" in ids

    js = next(f for f in result.findings if f.rule_id == "pdf.js")
    assert js.severity == "high"
    assert "app.alert" in js.evidence
    assert "T1059.005" in js.attack

    uri = next(f for f in result.findings if f.rule_id == "pdf.uri")
    assert "evil-lab.example" in uri.evidence

    ioc_pairs = {(ioc.type, ioc.value) for ioc in result.iocs}
    assert ("domain", "evil-lab.example") in ioc_pairs
    assert ("url", "http://evil-lab.example/lapor?id=1") in ioc_pairs


def test_pdf_dengan_file_tertanam(tmp_path: Path) -> None:
    path = _write(tmp_path, "embed.pdf", make_embedded_pdf())
    result = analyze(path)

    assert "pdf.embedded" in rule_ids(result)
    finding = next(f for f in result.findings if f.rule_id == "pdf.embedded")
    assert finding.severity == "high"


def test_pdf_dengan_nama_objek_hex(tmp_path: Path) -> None:
    path = _write(tmp_path, "hex.pdf", make_hex_name_pdf())
    result = analyze(path)

    assert "pdf.obf" in rule_ids(result)
    evidence = next(f for f in result.findings if f.rule_id == "pdf.obf").evidence
    assert "#53" in evidence or "hex" in evidence.lower()


def test_pdf_terenkripsi(tmp_path: Path) -> None:
    path = _write(tmp_path, "encrypted.pdf", make_encrypted_pdf())
    result = analyze(path)

    assert "pdf.encrypt" in rule_ids(result)
    finding = next(f for f in result.findings if f.rule_id == "pdf.encrypt")
    assert finding.severity in {"low", "info", "medium", "high", "critical"}


def test_pdf_rusak_tidak_crash(tmp_path: Path) -> None:
    path = _write(tmp_path, "rusak.pdf", b"%PDF-1.4\nini bukan struktur pdf valid\x00\xff")
    result = analyze(path)

    assert result.kind == "pdf"
    # Tidak crash; boleh ada temuan parse_error atau kosong aman.
    assert isinstance(result.findings, tuple)
    assert result.rules_version


def test_pdf_dengan_object_stream(tmp_path: Path) -> None:
    path = _write(tmp_path, "objstm.pdf", make_objstm_pdf())
    result = analyze(path)

    # Object stream adalah indikator obfuscation/struktur yang perlu dicatat.
    # pikepdf dapat membaca isinya; minimal parser tidak crash.
    assert result.kind == "pdf"
    # Jika /ObjStm terdeteksi, rule muncul. Pada PDF object-stream nyata biasanya ada.
    assert "pdf.objstm" in rule_ids(result)


def test_pdf_launch_dan_aa(tmp_path: Path) -> None:
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(595, 842))
    pdf.Root.AA = Dictionary(O=Dictionary(S=Name("/Launch"), F=String("cmd.exe")))
    path = _write(tmp_path, "launch.pdf", _save(pdf))
    result = analyze(path)

    ids = rule_ids(result)
    assert "pdf.launch" in ids
    assert "pdf.openaction" in ids  # /AA dipetakan sebagai aksi otomatis/additional action
