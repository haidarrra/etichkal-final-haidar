"""Tes parser OLE/VBA statis (Langkah 6).

Kasus: stub vbaProject.bin placeholder (tanpa struktur OLE) tetap ditandai,
berkas OLE uji kecil buatan sendiri dengan teks Auto_Open, dan berkas rusak.
"""

from __future__ import annotations

import struct
from pathlib import Path

from analyzer.parsers.ole import analyze


def _build_minimal_ole_with_stream(stream_name: str, payload: bytes) -> bytes:
    """Bangun berkas OLE2 minimal yang berisi satu stream teks.

    Hanya untuk uji statis; tidak berisi makro berbahaya.
    """

    sector = 512

    def u16(value: int) -> bytes:
        return struct.pack("<H", value)

    def u32(value: int) -> bytes:
        return struct.pack("<I", value)

    def u64(value: int) -> bytes:
        return struct.pack("<Q", value)

    def dir_entry(
        name: str,
        etype: int,
        color: int,
        left: int,
        right: int,
        child: int,
        sid: int,
        clsid: bytes,
        start_sid: int,
        size: int,
    ) -> bytes:
        entry = bytearray(128)
        raw_name = name.encode("utf-16-le")
        entry[0 : len(raw_name)] = raw_name
        entry[64:66] = u16(len(raw_name) + 2)
        entry[66] = etype
        entry[67] = color
        entry[68:72] = u32(left)
        entry[72:76] = u32(right)
        entry[76:80] = u32(child)
        entry[80:96] = clsid
        entry[96:100] = u32(0)
        entry[116:120] = u32(start_sid)
        entry[120:128] = u64(size)
        return bytes(entry)

    nostream = 0xFFFFFFFF
    endofchain = 0xFFFFFFFE
    freesect = 0xFFFFFFFF

    # Simpan payload di sektor reguler (>= 4096 byte).
    data = payload + b"\x00" * (4096 - len(payload))
    empty_clsid = b"\x00" * 16

    # Root -> Macros (storage) -> VBA (storage) -> Module1 (stream)
    root = dir_entry("Root Entry", 5, 1, nostream, nostream, 1, nostream, empty_clsid, endofchain, 0)
    macros = dir_entry("Macros", 1, 1, nostream, nostream, 2, nostream, empty_clsid, nostream, 0)
    vba_storage = dir_entry("VBA", 1, 1, nostream, nostream, 3, nostream, empty_clsid, nostream, 0)
    module1 = dir_entry(stream_name, 2, 1, nostream, nostream, nostream, nostream, empty_clsid, 2, len(data))

    data_sectors = (len(data) + sector - 1) // sector
    fat = [freesect] * (sector // 4)
    fat[0] = 0xFFFFFFFD  # FAT sector
    fat[1] = endofchain  # directory sector
    for index in range(data_sectors):
        sid = 2 + index
        fat[sid] = 2 + index + 1 if index < data_sectors - 1 else endofchain
    fat_sector = b"".join(u32(value) for value in fat)

    directory_sector = (root + macros + vba_storage + module1).ljust(sector, b"\x00")
    data_blob = data.ljust(data_sectors * sector, b"\x00")

    header = bytearray(sector)
    header[0:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    header[0x18:0x1A] = u16(0x3E)
    header[0x1A:0x1C] = u16(0x03)
    header[0x1C:0x1E] = u16(0xFFFE)
    header[0x1E:0x20] = u16(9)
    header[0x20:0x22] = u16(6)
    header[0x28:0x2C] = u32(1)  # num dir sectors
    header[0x2C:0x30] = u32(1)  # num FAT sectors
    header[0x30:0x34] = u32(1)  # first dir sector
    header[0x38:0x3C] = u32(0x1000)
    header[0x3C:0x40] = u32(endofchain)
    header[0x40:0x44] = u32(0)
    header[0x44:0x48] = u32(endofchain)
    header[0x48:0x4C] = u32(0)
    difat = [0] + [freesect] * 108
    for index, value in enumerate(difat):
        header[0x4C + index * 4 : 0x50 + index * 4] = u32(value)

    return bytes(header) + fat_sector + directory_sector + data_blob


def rule_ids(result) -> list[str]:
    return [finding.rule_id for finding in result.findings]


def test_stub_vbaproject_bin_tanpa_struktur_ole_tetap_terdeteksi(tmp_path: Path) -> None:
    # Sesuai prototipe: placeholder teks, bukan makro nyata; harus aman.
    path = tmp_path / "vbaProject.bin"
    path.write_bytes(b"DOCSENTINEL-TEST-STUB: placeholder, bukan makro nyata")

    result = analyze(path)

    assert result.kind == "ole"
    assert "off.macro" in rule_ids(result)
    macro = next(f for f in result.findings if f.rule_id == "off.macro")
    assert macro.severity == "critical"
    assert macro.attack == ("T1059.005", "T1204.002")


def test_ole_dengan_auto_open_terdeteksi_macro_dan_autoexec(tmp_path: Path) -> None:
    # Berkas OLE uji kecil buatan sendiri: hanya nama/prosedur sebagai teks.
    payload = (
        b'Attribute VB_Name = "Module1"\r\n'
        b"Sub Auto_Open()\r\n"
        b'MsgBox "uji aman"\r\n'
        b"End Sub\r\n"
    )
    path = tmp_path / "sample.doc"
    path.write_bytes(_build_minimal_ole_with_stream("Module1", payload))

    result = analyze(path)

    ids = rule_ids(result)
    assert "off.macro" in ids
    assert "off.macro_autoexec" in ids

    auto = next(f for f in result.findings if f.rule_id == "off.macro_autoexec")
    assert auto.severity == "critical"
    assert "T1137" in auto.attack
    assert "Auto_Open" in auto.evidence or "auto_open" in auto.evidence.lower()


def test_ole_mengekstrak_ioc_dari_string_macro(tmp_path: Path) -> None:
    payload = (
        b'Attribute VB_Name = "Module1"\r\n'
        b"Sub Auto_Open()\r\n"
        b'x = "http://evil-lab.example/payload"\r\n'
        b"End Sub\r\n"
    )
    path = tmp_path / "ioc.doc"
    path.write_bytes(_build_minimal_ole_with_stream("Module1", payload))

    result = analyze(path)

    pairs = {(ioc.type, ioc.value) for ioc in result.iocs}
    assert ("url", "http://evil-lab.example/payload") in pairs
    assert ("domain", "evil-lab.example") in pairs
    # Nama fungsi/kode bukan IOC jaringan.
    assert ("domain", "cmd.exe") not in pairs


def test_ole_rusak_tidak_crash(tmp_path: Path) -> None:
    path = tmp_path / "rusak.doc"
    path.write_bytes(b"\xd0\xcf\x11\xe0 garbage-not-a-real-ole")

    result = analyze(path)

    assert result.kind == "ole"
    assert isinstance(result.findings, tuple)
    assert result.rules_version
