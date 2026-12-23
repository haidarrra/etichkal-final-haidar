"""Parser PDF statis menggunakan pikepdf.

Dokumen hanya dibaca sebagai struktur PDF; tidak pernah dirender atau
dijalankan. JavaScript/aksi hanya diekstrak sebagai teks bukti.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import pikepdf
from pikepdf import Array, Dictionary, Name, Stream, String

from analyzer.ioc import extract_iocs
from analyzer.rules import load_rule_defs, rules_version
from analyzer.types import AnalysisResult, Finding, Ioc, MetaItem

logger = logging.getLogger(__name__)

MAX_EVIDENCE = 240
MAX_JS_SAMPLE = 200
MAX_URI_EVIDENCE = 8

_HEX_NAME_RE = re.compile(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*")
_LAYERED_FILTER_RE = re.compile(rb"/Filter\s*\[\s*/[A-Za-z0-9]+\s+/[A-Za-z0-9]+")

_METADATA_KEYS: tuple[tuple[str, str, str], ...] = (
    ("/Title", "title", "Judul"),
    ("/Author", "author", "Penulis"),
    ("/Creator", "creator", "Aplikasi pembuat"),
    ("/Producer", "producer", "Producer"),
    ("/CreationDate", "created", "Waktu dibuat"),
    ("/ModDate", "modified", "Waktu diubah"),
)


def _clip(value: str, limit: int = MAX_EVIDENCE) -> str:
    text = " ".join(value.replace("\x00", " ").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _safe_text(value: Any) -> str:
    """Ubah objek pikepdf/string/bytes menjadi teks aman untuk bukti."""

    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace")
    if isinstance(value, (str, Name)):
        return str(value)
    if isinstance(value, String):
        try:
            return str(value)
        except Exception:
            raw = bytes(value)
            return raw.decode("latin-1", errors="replace")
    return str(value)


def _decode_pdf_text(raw: bytes) -> str:
    """Decode ringan untuk metadata PDF; tidak mengeksekusi apa pun."""

    if raw.startswith(b"\xfe\xff"):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")
    # PDFDocEncoding/UTF-8 campuran: latin-1 menjaga byte tanpa crash.
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _string_value(value: Any) -> str:
    if isinstance(value, String):
        try:
            # pikepdf.String.__str__() sudah menangani PDFDocEncoding/UTF-16 BOM.
            return str(value)
        except Exception:
            return _decode_pdf_text(bytes(value))
    if isinstance(value, Name):
        name = str(value)
        return name[1:] if name.startswith("/") else name
    if isinstance(value, bytes):
        return _decode_pdf_text(value)
    if isinstance(value, str):
        return value
    return ""


def _looks_like_js(key: str, value: Any) -> bool:
    if key in ("/JS", "/JavaScript"):
        return True
    if isinstance(value, Dictionary):
        s = value.get("/S")
        if isinstance(s, Name) and str(s) == "/JavaScript":
            return True
    return False


def _extract_js_text(value: Any, *, depth: int = 0) -> str:
    """Ambil teks JavaScript dari string/stream/dictionary action."""

    if depth > 3 or value is None:
        return ""
    if isinstance(value, (String, bytes, str)):
        return _string_value(value)
    if isinstance(value, Stream):
        try:
            data = bytes(value.read_bytes())
        except Exception:
            return ""
        return data.decode("utf-8", errors="replace")
    if isinstance(value, Dictionary):
        for key in ("/JS", "/JavaScript"):
            if key in value:
                return _extract_js_text(value.get(key), depth=depth + 1)
    return ""


def _collect_uri_values(value: Any, out: list[str], *, depth: int = 0) -> None:
    if depth > 5 or value is None:
        return
    if isinstance(value, (Dictionary, Stream)):
        # /URI bisa langsung string atau di dalam aksi /S /URI.
        try:
            if "/URI" in value:
                uri = _string_value(value.get("/URI")).strip()
                if uri:
                    out.append(uri)
        except Exception:
            pass
        # Telusuri nilai lain untuk annotasi/nested action.
        try:
            items = list(value.items())
        except Exception:
            return
        for key, item in items:
            if str(key) in ("/Parent", "/P", "/Pg"):
                continue
            _collect_uri_values(item, out, depth=depth + 1)
        return
    if isinstance(value, Array):
        for item in value:
            _collect_uri_values(item, out, depth=depth + 1)


def _iter_objects(pdf: pikepdf.Pdf) -> list[Any]:
    """Ambil semua objek; gagal per objek tidak menggagalkan seluruh analisis."""

    objects: list[Any] = []
    try:
        for obj in pdf.objects:
            objects.append(obj)
    except Exception as exc:
        logger.debug("Gagal mengiterasi sebagian objek PDF: %s", exc)
    return objects


def _walk_values(value: Any, out: list[Any], *, depth: int = 0, seen: set[int] | None = None) -> None:
    """Kumpulkan Dictionary/Stream/Array yang dapat dijangkau dari sebuah nilai."""

    if depth > 6 or value is None:
        return
    if seen is None:
        seen = set()
    ident = id(value)
    if ident in seen:
        return
    if isinstance(value, (Dictionary, Stream, Array)):
        seen.add(ident)
        out.append(value)
    if isinstance(value, (Dictionary, Stream)):
        try:
            items = list(value.items())
        except Exception:
            return
        for _, item in items:
            _walk_values(item, out, depth=depth + 1, seen=seen)
        return
    if isinstance(value, Array):
        try:
            items = list(value)
        except Exception:
            return
        for item in items:
            _walk_values(item, out, depth=depth + 1, seen=seen)


def _object_name_keys(obj: Any) -> list[str]:
    if not isinstance(obj, Dictionary):
        return []
    keys: list[str] = []
    try:
        for key in obj.keys():
            keys.append(str(key))
    except Exception:
        return keys
    return keys


def _has_hex_name(raw: bytes, objects: list[Any]) -> list[str]:
    hits: list[str] = []
    for match in _HEX_NAME_RE.finditer(raw[:2_000_000]):
        token = match.group(0).decode("latin-1", errors="ignore")
        if token not in hits:
            hits.append(token)
        if len(hits) >= 4:
            return hits

    # Cadangan: beberapa nama bisa hanya tampak setelah parse.
    if hits:
        return hits
    for obj in objects:
        for key in _object_name_keys(obj):
            if "#" in key and re.search(r"#[0-9A-Fa-f]{2}", key):
                if key not in hits:
                    hits.append(key)
                if len(hits) >= 4:
                    return hits
    return hits


def _has_layered_filters(raw: bytes, objects: list[Any]) -> str | None:
    match = _LAYERED_FILTER_RE.search(raw[:2_000_000])
    if match:
        return _clip(match.group(0).decode("latin-1", errors="ignore"), 120)

    for obj in objects:
        if not isinstance(obj, Stream):
            continue
        try:
            filt = obj.get("/Filter")
        except Exception:
            continue
        if isinstance(filt, Array) and len(filt) >= 2:
            names = [_safe_text(item) for item in list(filt)[:4]]
            return "Filter berlapis: " + ", ".join(names)
    return None


def _metadata_items(pdf: pikepdf.Pdf) -> list[MetaItem]:
    items: list[MetaItem] = []
    seen: set[str] = set()

    def add(key: str, label: str, value: str) -> None:
        cleaned = _clip(value, 200)
        if not cleaned or key in seen:
            return
        seen.add(key)
        items.append(MetaItem(key=key, label=label, value=cleaned))

    try:
        docinfo = pdf.docinfo
    except Exception:
        docinfo = None

    if docinfo is not None:
        for raw_key, key, label in _METADATA_KEYS:
            try:
                value = docinfo.get(raw_key)
            except Exception:
                value = None
            if value is None:
                continue
            text = _string_value(value).strip()
            if text:
                add(key, label, text)

    # Fallback XMP metadata bila docinfo kosong/minim.
    try:
        with pdf.open_metadata() as meta:
            xmp_map = {
                "dc:title": ("title", "Judul"),
                "dc:creator": ("author", "Penulis"),
                "xmp:CreatorTool": ("creator", "Aplikasi pembuat"),
                "pdf:Producer": ("producer", "Producer"),
                "xmp:CreateDate": ("created", "Waktu dibuat"),
                "xmp:ModifyDate": ("modified", "Waktu diubah"),
            }
            for xmp_key, (key, label) in xmp_map.items():
                if key in seen:
                    continue
                try:
                    value = meta.get(xmp_key)
                except Exception:
                    value = None
                if value is None:
                    continue
                if isinstance(value, list):
                    text = ", ".join(_safe_text(v) for v in value if _safe_text(v))
                else:
                    text = _safe_text(value)
                if text.strip():
                    add(key, label, text.strip())
    except Exception:
        pass

    return items


def _finding(rule_id: str, evidence: str = "") -> Finding:
    rule = load_rule_defs()[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        evidence=_clip(evidence) if evidence else "",
        attack=rule.attack,
        recommendation=rule.recommendation,
    )


def analyze(path: Path) -> AnalysisResult:
    """Analisis PDF secara statis. Kesalahan parse menghasilkan hasil aman."""

    raw = path.read_bytes()
    findings: list[Finding] = []
    iocs: list[Ioc] = []
    meta: list[MetaItem] = []
    seen_ioc: set[tuple[str, str]] = set()

    def add_ioc(kind: str, value: str) -> None:
        item = (kind, value)
        if not value or item in seen_ioc:
            return
        seen_ioc.add(item)
        iocs.append(Ioc(type=kind, value=value))

    try:
        with pikepdf.open(path) as pdf:
            objects = _iter_objects(pdf)
            meta = _metadata_items(pdf)

            js_snippets: list[str] = []
            uri_values: list[str] = []
            has_openaction = False
            has_aa = False
            has_launch = False
            has_embedded = False
            has_objstm = False

            # Cek catalog/root untuk OpenAction/AA eksplisit.
            try:
                root = pdf.Root
            except Exception:
                root = None
            if isinstance(root, Dictionary):
                if "/OpenAction" in root:
                    has_openaction = True
                if "/AA" in root:
                    has_aa = True

            # Cek trailer/enkripsi.
            is_encrypted = False
            try:
                is_encrypted = bool(pdf.is_encrypted)
            except Exception:
                is_encrypted = False

            # Kumpulkan kandidat dari semua objek + tree yang dapat dijangkau
            # dari Root/Pages (menangkap objek inline seperti OpenAction dict).
            candidates: list[Any] = list(objects)
            seen_ids: set[int] = {id(x) for x in candidates}
            roots: list[Any] = []
            if root is not None:
                roots.append(root)
            try:
                roots.append(pdf.pages)
            except Exception:
                pass
            for src in roots:
                extra: list[Any] = []
                _walk_values(src, extra)
                for item in extra:
                    if id(item) not in seen_ids:
                        seen_ids.add(id(item))
                        candidates.append(item)

            for obj in candidates:
                try:
                    keys = _object_name_keys(obj)
                except Exception:
                    keys = []

                for key in keys:
                    if key == "/OpenAction":
                        has_openaction = True
                    elif key == "/AA":
                        has_aa = True
                    elif key == "/Launch":
                        has_launch = True
                    elif key == "/EmbeddedFile":
                        has_embedded = True
                    elif key == "/ObjStm":
                        has_objstm = True

                if isinstance(obj, (Dictionary, Stream)):
                    try:
                        obj_type = obj.get("/Type")
                        if isinstance(obj_type, Name) and str(obj_type) == "/ObjStm":
                            has_objstm = True
                        if isinstance(obj_type, Name) and str(obj_type) == "/EmbeddedFile":
                            has_embedded = True
                        if "/EmbeddedFiles" in obj or "/EmbeddedFile" in obj:
                            has_embedded = True
                    except Exception:
                        pass

                    # JavaScript: /JS, /JavaScript, atau action S=/JavaScript.
                    try:
                        for key in ("/JS", "/JavaScript"):
                            if key in obj:
                                text = _extract_js_text(obj.get(key))
                                if text:
                                    snippet = _clip(text, MAX_JS_SAMPLE)
                                    if snippet not in js_snippets:
                                        js_snippets.append(snippet)
                    except Exception:
                        pass
                    try:
                        action_type = obj.get("/S")
                        if isinstance(action_type, Name) and str(action_type) == "/JavaScript":
                            text = _extract_js_text(obj)
                            if text:
                                snippet = _clip(text, MAX_JS_SAMPLE)
                                if snippet not in js_snippets:
                                    js_snippets.append(snippet)
                        if isinstance(action_type, Name) and str(action_type) == "/Launch":
                            has_launch = True
                    except Exception:
                        pass

                    # /URI di annot/action apa pun.
                    _collect_uri_values(obj, uri_values)

                # Stream JavaScript yang tidak langsung berada di key JS.
                if isinstance(obj, Stream):
                    try:
                        subtype = obj.get("/Subtype")
                        if isinstance(subtype, Name) and str(subtype) == "/JavaScript":
                            text = _extract_js_text(obj)
                            if text:
                                snippet = _clip(text, MAX_JS_SAMPLE)
                                if snippet not in js_snippets:
                                    js_snippets.append(snippet)
                    except Exception:
                        pass

            # Bukti tambahan dari pola raw bytes (hex name / layered filter)
            # tetap dipakai karena prototipe melaporkannya sebagai indikator obfuscation.
            hex_names = _has_hex_name(raw, objects)
            layered = _has_layered_filters(raw, objects)

            if js_snippets:
                findings.append(_finding("pdf.js", "\n".join(js_snippets[:3])))
            if has_openaction:
                findings.append(_finding("pdf.openaction", "/OpenAction atau /AA terdeteksi"))
            if has_aa and not has_openaction:
                findings.append(_finding("pdf.openaction", "/AA (additional actions) terdeteksi"))
            if has_launch:
                findings.append(_finding("pdf.launch", "/Launch terdeteksi"))
            if has_embedded:
                findings.append(_finding("pdf.embedded", "/EmbeddedFile terdeteksi"))
            if is_encrypted or b"/Encrypt" in raw[:2_000_000]:
                findings.append(_finding("pdf.encrypt", "/Encrypt terdeteksi"))
            if has_objstm or b"/ObjStm" in raw[:2_000_000]:
                findings.append(_finding("pdf.objstm", "/ObjStm terdeteksi"))

            obf_evidence: list[str] = []
            if hex_names:
                obf_evidence.append("Nama objek hex: " + ", ".join(hex_names[:4]))
            if layered:
                obf_evidence.append(layered)
            if obf_evidence:
                findings.append(_finding("pdf.obf", " | ".join(obf_evidence)))

            if uri_values:
                clean_uris: list[str] = []
                for uri in uri_values:
                    value = uri.strip()
                    if not value or value in clean_uris:
                        continue
                    clean_uris.append(value)
                if clean_uris:
                    findings.append(
                        _finding("pdf.uri", "\n".join(clean_uris[:MAX_URI_EVIDENCE]))
                    )
                    for uri in clean_uris[:MAX_URI_EVIDENCE]:
                        for ioc in extract_iocs(uri):
                            add_ioc(ioc.type, ioc.value)

            # IOC tambahan dari teks JS: hanya URL/email/IP (bukan domain
            # telanjang seperti app.alert yang sering muncul di kode).
            for snippet in js_snippets:
                for ioc in extract_iocs(snippet):
                    if ioc.type == "domain" and "://" not in snippet.lower():
                        # Domain telanjang dari JS cenderung false positive; simpan
                        # hanya domain yang berasal dari URL yang terdeteksi.
                        if not any(u.startswith(("http://", "https://")) and ioc.value in u.lower() for u in uri_values):
                            continue
                    add_ioc(ioc.type, ioc.value)

    except pikepdf.PasswordError:
        findings.append(_finding("pdf.encrypt", "PDF terenkripsi / butuh kata sandi"))
    except Exception as exc:
        # PDF rusak: jangan crash worker, beri temuan info yang aman.
        logger.warning("Gagal parse PDF %s: %s", path.name, exc.__class__.__name__)
        return AnalysisResult(
            kind="pdf",
            findings=(_finding("pdf.parse_error", exc.__class__.__name__),),
            rules_version=rules_version(),
        )

    return AnalysisResult(
        kind="pdf",
        findings=tuple(findings),
        meta=tuple(meta),
        iocs=tuple(iocs),
        rules_version=rules_version(),
    )
