"""Validasi Intake: ekstensi, tanda tangan berkas, dan keamanan arsip OOXML.

Semua pemeriksaan hanya membaca struktur berkas. Tidak ada ekstraksi isi,
tidak ada dokumen yang dibuka, dirender, atau dijalankan.
"""

from __future__ import annotations

from pathlib import Path
from zipfile import BadZipFile, ZipFile

# Ekstensi yang diterima dan jenis internalnya.
ALLOWED_EXTENSIONS: dict[str, str] = {
    ".pdf": "pdf",
    ".docx": "docx",
    ".xlsx": "xlsx",
    ".pptx": "pptx",
    ".doc": "doc",
    ".xls": "xls",
}

OOXML_PREFIX: dict[str, str] = {
    "docx": "word/",
    "xlsx": "xl/",
    "pptx": "ppt/",
}

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

# Program yang tidak boleh masuk meskipun namanya diubah menjadi .pdf.
EXECUTABLE_MAGIC: tuple[bytes, ...] = (
    b"MZ",  # DOS/PE (Windows)
    b"\x7fELF",  # ELF (Linux)
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit (little endian)
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit (little endian)
    b"\xca\xfe\xba\xbe",  # Mach-O universal / Java class
)

# Batas zip bomb dari central directory, sebelum ekstraksi apa pun.
MAX_ZIP_ENTRIES = 2_000
MAX_ZIP_TOTAL_UNCOMPRESSED = 200 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
PER_ENTRY_RATIO_THRESHOLD = 1024 * 1024  # periksa rasio per entri di atas 1 MB


class IntakeRejected(Exception):
    """Penolakan yang aman ditampilkan ke pengguna (tanpa detail internal)."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


def executable_signature(head: bytes) -> bytes | None:
    """Kembalikan tanda tangan program jika berkas diawali format eksekutabel."""

    for signature in EXECUTABLE_MAGIC:
        if head.startswith(signature):
            return signature
    return None


def is_zip(head: bytes) -> bool:
    return any(head.startswith(signature) for signature in ZIP_MAGIC)


def check_signature(path: Path, kind: str) -> None:
    """Cocokkan isi berkas dengan ekstensinya; tolak program dan format lain."""

    with path.open("rb") as handle:
        head = handle.read(1024)

    if executable_signature(head) is not None:
        raise IntakeRejected(
            "executable",
            "Berkas ini berisi program eksekutabel dan tidak diterima.",
        )

    if not head:
        raise IntakeRejected("kosong", "Berkas kosong tidak dapat dianalisis.")

    if kind == "pdf":
        # Spesifikasi PDF mengizinkan header di 1024 byte pertama berkas.
        if PDF_MAGIC not in head:
            raise IntakeRejected(
                "magic_tidak_cocok",
                "Isi berkas bukan PDF yang sah meskipun berekstensi .pdf.",
            )
        return

    if kind in OOXML_PREFIX:
        if not is_zip(head):
            raise IntakeRejected(
                "magic_tidak_cocok",
                f"Isi berkas bukan arsip Office Open XML untuk .{kind}.",
            )
        return

    if kind in ("doc", "xls"):
        if not head.startswith(OLE_MAGIC):
            raise IntakeRejected(
                "magic_tidak_cocok",
                f"Isi berkas bukan dokumen OLE untuk .{kind}.",
            )
        return

    # Seharusnya tidak tercapai karena ekstensi sudah disaring lebih dulu.
    raise IntakeRejected("jenis_tidak_dikenal", "Jenis berkas tidak dikenali.")


def check_zip_safety(path: Path, kind: str) -> None:
    """Periksa jumlah entri, ukuran, dan rasio kompresi dari central directory.

    Tidak ada entri yang diekstrak di sini. Pemeriksaan ini mencegah zip bomb
    sebelum analyzer membaca isi dokumen.
    """

    try:
        with ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise IntakeRejected(
                    "zip_entri",
                    f"Arsip memiliki lebih dari {MAX_ZIP_ENTRIES:,} entri dan ditolak.",
                )

            total_uncompressed = 0
            total_compressed = 0
            for info in infos:
                if info.flag_bits & 0x1:
                    raise IntakeRejected(
                        "zip_terenkripsi",
                        "Arsip terenkripsi tidak dapat dianalisis.",
                    )
                total_uncompressed += info.file_size
                total_compressed += info.compress_size
                if (
                    info.file_size > PER_ENTRY_RATIO_THRESHOLD
                    and info.compress_size > 0
                    and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO
                ):
                    raise IntakeRejected(
                        "zip_bomb",
                        "Satu entri arsip memiliki rasio kompresi di atas 100:1.",
                    )

            if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED:
                raise IntakeRejected(
                    "zip_ukuran",
                    "Total isi arsip melebihi batas 200 MB.",
                )

            if (
                total_uncompressed > PER_ENTRY_RATIO_THRESHOLD
                and total_compressed > 0
                and total_uncompressed / total_compressed > MAX_COMPRESSION_RATIO
            ):
                raise IntakeRejected(
                    "zip_bomb",
                    "Rasio kompresi total arsip di atas 100:1 dan ditolak.",
                )

            names = set(archive.namelist())
    except BadZipFile as exc:
        raise IntakeRejected(
            "zip_rusak", "Arsip OOXML rusak atau tidak dapat dibaca."
        ) from exc

    if "[Content_Types].xml" not in names:
        raise IntakeRejected(
            "ooxml_tidak_valid",
            "Arsip tidak memiliki [Content_Types].xml sehingga bukan dokumen Office.",
        )

    prefix = OOXML_PREFIX[kind]
    if not any(name.startswith(prefix) for name in names):
        raise IntakeRejected(
            "ooxml_tidak_cocok",
            f"Struktur arsip tidak sesuai dengan ekstensi .{kind}.",
        )
