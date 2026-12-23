# DocSentinel

Aplikasi web (FastAPI) untuk analisis statis dokumen PDF dan Office, ekstraksi IOC, deteksi metadata bocor, dan sanitasi dokumen. Status: **dalam pengembangan**.

## Fitur yang sudah ada
- Login (argon2) + CSRF + audit log.
- Intake: batas 20 MB, validasi magic bytes vs ekstensi, SHA-256, nama acak, karantina, tolak zip bomb.
- Analyzer terisolasi (container terpisah, tanpa internet, non-root, read-only, batas 30 detik).
- Parser statis: PDF (pikepdf), OOXML (defusedxml), OLE/VBA (oletools), metadata/privasi (EXIF GPS, komentar, tracked changes).
- Antrean job analisis + status.

## Cara menjalankan
```bash
cp .env.example .env
docker compose up --build
```
Aplikasi web: `http://localhost:8000` (lihat `.env.example` untuk kredensial lokal).

Tes:
```bash
python -m pytest -q
```

## Struktur folder
- `app/` — web FastAPI (auth, intake, halaman, model DB).
- `analyzer/` — worker + parser statis (PDF/OOXML/OLE/metadata) + rules.
- `scripts/` — utilitas (sampel uji).
- `tests/` — pytest.
- `alembic/` — migrasi database.

## Screenshot
TODO: tambahkan screenshot hasil scan, IOC Hub, sanitasi sebelum/sesudah, penolakan intake.

## Video demo
TODO: tautan YouTube.