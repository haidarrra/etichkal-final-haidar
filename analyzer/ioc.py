"""Ekstraksi IOC dari teks dokumen.

Dokumen diperlakukan sebagai data tidak tepercaya. Fungsi di modul ini hanya
mengekstrak string indikator; tidak ada fetch, resolve DNS, atau koneksi
jaringan. Nilai disimpan mentah (normalized) untuk korelasi; defang hanya di UI.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from analyzer.types import Ioc

# Domain dan email dibatasi ke bentuk umum agar false positive rendah.
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:[a-zA-Z]{2,24})\b"
)
_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+-]{1,64}@(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,24}\b"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>'\"`()]+", re.IGNORECASE)

# Objek bernama berawalan schema/namespace OOXML umum yang bukan IOC.
_IGNORED_DOMAIN_SUFFIXES = (
    ".openxmlformats.org",
    ".oasis-open.org",
    ".w3.org",
    ".xmlsoap.org",
    ".microsoft.com",
    ".purl.org",
)


def _trim_punct(value: str) -> str:
    return value.strip(" \t\r\n\"'<>[](){}.,;")


def _clean_url(raw: str) -> str:
    value = unquote(_trim_punct(raw))
    # Buang sisa entity XML/HTML yang kadang menempel di akhir atribut.
    value = value.replace("&amp;", "&").strip()
    return value.rstrip(".,;)]}>\"'")


def _normalize_domain(raw: str) -> str | None:
    value = _trim_punct(raw).lower().rstrip(".")
    if not value or value.startswith(".") or ".." in value:
        return None
    if any(not label or len(label) > 63 for label in value.split(".")):
        return None
    return value


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            return False
        number = int(part)
        if number < 0 or number > 255:
            return False
    return True


def _domain_from_url(url: str) -> str | None:
    # Ekstraksi ringan tanpa requests/urllib fetch. Cukup untuk korelasi IOC.
    match = re.match(r"^https?://([^/@\s]+@)?\[?([^\]/:?#\s]+)\]?", url, re.I)
    if not match:
        return None
    host = match.group(2)
    return _normalize_domain(host)


def should_ignore_domain(domain: str) -> bool:
    """Abaikan namespace/schema yang sering muncul di OOXML."""

    return any(
        domain == suffix.removeprefix(".") or domain.endswith(suffix)
        for suffix in _IGNORED_DOMAIN_SUFFIXES
    )


def extract_iocs(text: str) -> list[Ioc]:
    """Ekstrak IOC unik dari teks. Urutan stabil untuk hasil yang deterministik."""

    if not text:
        return []

    found: list[Ioc] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str) -> None:
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        found.append(Ioc(type=kind, value=value))

    for match in _URL_RE.finditer(text):
        url = _clean_url(match.group(0))
        if not url.lower().startswith(("http://", "https://")):
            continue
        add("url", url)
        domain = _domain_from_url(url)
        if domain and not should_ignore_domain(domain):
            if _valid_ipv4(domain):
                add("ip", domain)
            else:
                add("domain", domain)

    for match in _EMAIL_RE.finditer(text):
        email = _trim_punct(match.group(0)).lower()
        add("email", email)
        domain = _normalize_domain(email.rsplit("@", 1)[-1])
        if domain and not should_ignore_domain(domain):
            add("domain", domain)

    for match in _IPV4_RE.finditer(text):
        ip = match.group(0)
        if _valid_ipv4(ip):
            add("ip", ip)

    # Domain berdiri sendiri: hanya yang tidak sudah muncul lewat URL/email.
    for match in _DOMAIN_RE.finditer(text):
        domain = _normalize_domain(match.group(0))
        if not domain or should_ignore_domain(domain):
            continue
        # Hindari menangkap fragmen versi/angka seperti 1.2.3.4 yang bukan IP valid.
        if _valid_ipv4(domain):
            continue
        if ("domain", domain) in seen:
            continue
        # Lewati domain yang merupakan bagian dari email yang sudah diproses.
        span = match.span()
        left = text[span[0] - 1] if span[0] > 0 else ""
        if left == "@":
            continue
        add("domain", domain)

    return found
