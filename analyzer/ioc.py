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
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

# Namespace/schema jinak yang sering muncul di OOXML/PDF dan bukan IOC.
_IGNORED_DOMAIN_SUFFIXES = (
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "purl.org",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "openxmlformats.org",
    "xmlsoap.org",
    "microsoft.com",
)


def defang(value: str, ioc_type: str) -> str:
    """Ubah IOC jadi bentuk aman tampil (tidak bisa diklik/disalahpakai)."""

    raw = (value or "").strip()
    if not raw:
        return raw
    if ioc_type == "url":
        return raw.replace("http://", "hxxp://", 1).replace("https://", "hxxps://", 1).replace(".", "[.]")
    if ioc_type == "domain":
        return raw.replace(".", "[.]")
    if ioc_type == "ip":
        return raw.replace(".", "[.]")
    if ioc_type == "email":
        # user@example.com -> user[at]example[.]com
        if "@" in raw:
            local, domain = raw.split("@", 1)
            return f"{local}[at]{domain.replace('.', '[.]')}"
        return raw
    # sha256 dan tipe lain ditampilkan apa adanya.
    return raw


def _trim_punct(value: str) -> str:
    return value.strip(" \t\r\n\"'<>[](){}.,;")


def _clean_url(raw: str) -> str:
    value = unquote(_trim_punct(raw))
    # Buang sisa entity XML/HTML yang kadang menempel.
    for sep in ("&quot;", "&#", "&lt;", "&gt;"):
        if sep in value:
            value = value.split(sep, 1)[0]
    return value.rstrip(".,;)" )


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        num = int(part)
        if num < 0 or num > 255:
            return False
        # Tolak leading zero aneh seperti 01.2.3.4 (kecuali "0").
        if len(part) > 1 and part.startswith("0"):
            return False
    return True


def _normalize_domain(value: str) -> str:
    return _trim_punct(value).lower().rstrip(".")


def _normalize_ip(value: str) -> str:
    return _trim_punct(value)


def _normalize_email(value: str) -> str:
    return _trim_punct(value).lower()


def _normalize_url(value: str) -> str:
    return _clean_url(value)


def _normalize_sha256(value: str) -> str:
    return _trim_punct(value).lower()


def should_ignore_domain(domain: str) -> bool:
    d = _normalize_domain(domain)
    return any(d == suffix or d.endswith("." + suffix) for suffix in _IGNORED_DOMAIN_SUFFIXES)


def _host_from_url(url: str) -> str:
    rest = url.split("://", 1)[1] if "://" in url else url
    host = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    host = host.split("@", 1)[-1]  # buang userinfo jika ada
    if ":" in host:
        host = host.split(":", 1)[0]
    return host.lower().strip("[]")


def extract_iocs(text: str) -> list[Ioc]:
    """Ekstrak IOC dari teks mentah. Hasil dinormalisasi dan unik."""

    if not text:
        return []

    found: list[Ioc] = []
    seen: set[tuple[str, str]] = set()

    def add(ioc_type: str, raw: str) -> None:
        normalizers = {
            "url": _normalize_url,
            "domain": _normalize_domain,
            "ip": _normalize_ip,
            "email": _normalize_email,
            "sha256": _normalize_sha256,
        }
        normalizer = normalizers.get(ioc_type)
        if normalizer is None:
            return
        value = normalizer(raw)
        if not value:
            return
        if ioc_type == "ip" and not _valid_ipv4(value):
            return
        if ioc_type == "domain" and should_ignore_domain(value):
            return
        if ioc_type == "sha256" and len(value) != 64:
            return
        key = (ioc_type, value)
        if key in seen:
            return
        seen.add(key)
        found.append(Ioc(type=ioc_type, value=value))

    for match in _URL_RE.finditer(text):
        url = _normalize_url(match.group(0))
        if not url:
            continue
        host = _host_from_url(url)
        if host and not _valid_ipv4(host) and should_ignore_domain(host):
            # URL ke namespace jinak diabaikan.
            continue
        add("url", url)
        # Host URL juga diekstrak sebagai domain/IP untuk korelasi.
        if host:
            if _valid_ipv4(host):
                add("ip", host)
            else:
                add("domain", host)

    for match in _EMAIL_RE.finditer(text):
        add("email", match.group(0))

    for match in _IPV4_RE.finditer(text):
        add("ip", match.group(0))

    for match in _DOMAIN_RE.finditer(text):
        domain = _normalize_domain(match.group(0))
        if not domain or should_ignore_domain(domain):
            continue
        start, end = match.span()
        if start > 0 and text[start - 1] == "@":
            # bagian domain email; email sudah ditangani terpisah.
            continue
        add("domain", domain)

    for match in _SHA256_RE.finditer(text):
        add("sha256", match.group(0))

    return found
