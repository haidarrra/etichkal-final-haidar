# DocSentinel

Analisis **statis** dokumen PDF dan Office untuk ekstraksi IOC, korelasi antarsampel, deteksi metadata bocor, dan sanitasi salinan bersih.

## 1. Identitas, latar belakang, tujuan, ruang lingkup

- **Nama / NIM:** Moh Haidar Fadhil Aufa / 3.34.24.3.14
- **Latar belakang:** Lampiran dokumen menjadi vektor phishing (remote template, makro, JavaScript PDF) sekaligus sumber kebocoran metadata (penulis, perusahaan, komentar, GPS).
- **Tujuan:** Membantu analis memeriksa dokumen secara aman tanpa pernah membuka, merender, atau mengeksekusinya, lalu menghasilkan laporan dan IOC yang dapat ditindaklanjuti.
- **Ruang lingkup:** Analisis statis PDF, OOXML (DOCX/XLSX/PPTX), dan OLE (DOC/XLS); IOC, watchlist, IOC Hub tabel, skor risiko/privasi, sanitasi OOXML, laporan Markdown, riwayat/audit. **Di luar ruang lingkup:** dinamik/sandbox eksekusi, sanitasi PDF, laporan PDF, grafik korelasi, fitur AI di dalam aplikasi.

## 2. Fitur dan contoh penggunaan

1. **Intake aman:** maks 20 MB, magic bytes vs ekstensi, SHA-256, nama acak di karantina, penolakan zip bomb (entri ≤ 2.000, total ≤ 200 MB, rasio ≤ 100:1).
2. **Analyzer terisolasi:** container terpisah, jaringan internal tanpa internet, non-root, read-only, batas 30 detik per job.
3. **Parser statis & skor:** pikepdf, defusedxml, oletools; bobot aturan di `analyzer/rules/rules.yaml`; skor dihitung ulang dari temuan, false positive, dan watchlist saat ini; `rules_version` disimpan per sampel; teknik ATT&CK ditampilkan bila risiko ≥ 25 (T1566.001).
4. **IOC & watchlist:** URL, domain, IP, email, SHA-256; tampilan default defanged (`hxxp`, `[.]`, `[at]`); IOC tidak pernah dihubungi; korelasi memakai domain/IP/email; IOC Hub berupa tabel dengan penanda **Cluster** untuk IOC yang muncul di ≥ 2 sampel; kelola watchlist (tambah, hapus, impor CSV) dan ekspor CSV/STIX 2.1.
5. **Sanitasi OOXML:** salinan bersih dibuat di karantina tanpa mengubah berkas asli, lalu dianalisis ulang; tampilan sebelum/sesudah dan unduhan salinan bersih.
6. **Laporan & riwayat:** unduh laporan `.md` dari halaman hasil; halaman Riwayat memuat semua unggahan termasuk yang ditolak beserta alasannya; audit log untuk unggah, analisis, unduh, sanitasi, dan perubahan watchlist.

**Contoh alur:** unggah `T3_docx_remote_template.docx` (risiko 40 → 70 setelah watchlist), lalu unggah `T2_pdf_openaction_js.pdf` (70): keduanya membentuk cluster pada `evil-lab[.]example`. Buka `T5_docx_metadata_bocor.docx` (privasi 100), sanitasi, lalu unduh salinan bersih (privasi 0). Terakhir coba `T6`/`T7` untuk melihat penolakan Intake di Riwayat. Sampel dibuat dengan `python scripts/make_samples.py`.

## 3. Arsitektur

```mermaid
flowchart LR
    U[Analis] -->|HTTPS + login argon2 + CSRF| W[Web FastAPI]
    W -->|validasi + karantina| Q[(Karantina)]
    W -->|antrean job| DB[(SQLite)]
    DB -->|klaim job| A[Analyzer terisolasi]
    Q -->|baca saja :ro| A
    A -->|temuan, IOC, meta, skor| DB
    W --> IOC[IOC Hub / Watchlist / Ekspor]
    DB --> IOC
    W --> R[Laporan .md / Riwayat / Audit]
    DB --> R
```

## 4. Alur data

```mermaid
sequenceDiagram
    participant U as Analis
    participant W as Web (Intake)
    participant Q as Karantina
    participant DB as Database
    participant A as Analyzer
    U->>W: Unggah dokumen
    W->>W: Ekstensi, ukuran, magic bytes, zip safety
    alt Ditolak
        W->>DB: Audit upload.rejected + alasan
        W-->>U: Pesan penolakan (tampil di Riwayat)
    else Diterima
        W->>Q: Simpan dengan nama acak (SHA-256)
        W->>DB: Sample + Job queued + audit upload.accepted
        A->>DB: Klaim job (running)
        A->>Q: Baca berkas (read-only)
        A->>A: Parser statis + IOC + skor + watchlist
        A->>DB: Simpan temuan/IOC/cache skor, job succeeded
        U->>W: Lihat hasil / IOC Hub / unduh laporan / sanitasi
        W->>DB: Audit unduh atau sanitasi
    end
```

## 5. Stack dan alasan

| Komponen | Pilihan | Alasan |
|---|---|---|
| Web | FastAPI, Jinja2, HTMX | Ringan, cepat, halaman server tanpa bundler JS |
| Keamanan | argon2-cffi, CSRF, middleware header | Autentikasi sandi kuat dan perlindungan form POST |
| Database | SQLite + SQLAlchemy | Portabel untuk satu node, tanpa layanan tambahan |
| PDF | pikepdf | Membaca struktur PDF tanpa merender/mengeksekusi |
| OOXML | zipfile + defusedxml | Mencegah XXE/entity expansion, tanpa ekstraksi ke disk |
| OLE/VBA | oletools (olevba) | Deteksi makro/auto-exec secara statis |
| Pengujian | pytest | Cepat, satu file per modul |

## 6. Instalasi dan menjalankan

```bash
cp .env.example .env
# isi SECRET_KEY dengan nilai acak: python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up --build
```

Aplikasi: `http://localhost:8000`. Buat akun dengan `python -m app.cli init-db` lalu `python -m app.cli create-user --username user --role analyst` (kata sandi diminta interaktif; untuk demo lokal dapat memakai `12345678`, ganti untuk produksi). Variabel wajib ada di `.env`; **`.env` tidak boleh di-commit**.

```bash
python -m pytest -q        # atau: make test
python scripts/make_samples.py
```

## 7. Screenshot

- TODO: `docs/screenshots/hasil-scan.png` — halaman hasil analisis (skor, temuan, IOC defanged)
- TODO: `docs/screenshots/ioc-hub-cluster.png` — IOC Hub dengan penanda Cluster
- TODO: `docs/screenshots/sanitasi-sebelum-sesudah.png` — perbandingan sanitasi T5
- TODO: `docs/screenshots/intake-ditolak.png` — penolakan T6/T7 di Riwayat
- TODO: `docs/screenshots/laporan-md.png` — tampilan laporan `.md`

## 8. Ringkasan skenario uji

Rincian lengkap dan angka aktual ada di [`docs/testing.md`](docs/testing.md).

| No | Skenario | Hasil |
|---|---|---|
| T1 | PDF bersih | Risiko 0 |
| T2 | PDF OpenAction + JS uji + URI `evil-lab.example` | 40 → 70 setelah watchlist |
| T3 | DOCX remote template `evil-lab.example` | 40 → 70 setelah watchlist; cluster bersama T2 |
| T4 | XLSX stub `vbaProject.bin` + sheet hidden + link eksternal | Risiko 50 |
| T5 | DOCX metadata bocor | Risiko 0, privasi 100 → 0 setelah sanitasi |
| T6 | `.pdf` berisi header MZ | Ditolak Intake (`executable`) |
| T7 | OOXML rasio kompresi ekstrem | Ditolak sebelum ekstraksi (`zip_bomb`) |

## 9. Keterbatasan, etika, dan batasan

- Analisis **statis** dapat menghasilkan **false positive** dan **false negative**; dokumen terenkripsi/obfuskasi mungkin tidak terbaca penuh. Verifikasi manual tetap wajib.
- Dokumen tidak pernah dibuka, dirender, atau dieksekusi; tidak ada malware asli di repo. Semua sampel uji sintetis dan tidak berbahaya.
- IOC **tidak pernah dihubungi atau di-resolve**; tampilan default selalu defanged.
- Sanitasi hanya untuk OOXML; PDF menampilkan pesan bahwa sanitasi belum tersedia. Berkas asli tidak pernah diubah.
- Domain `evil-lab.example`, IP `203.0.113.66`, dan email `billing@evil-lab.example` adalah seed laboratorium untuk pengujian, bukan infrastruktur nyata.

## 10. Video demo

TODO: tempel tautan YouTube (Public atau Unlisted) setelah video 3–5 menit diunggah.

## Penggunaan AI

Aplikasi ini **tidak memiliki fitur AI** (AI Analyst tidak dibuat; `AI_ENABLED` di `.env.example` tidak mengaktifkan fitur apa pun). Pengembangan kode, tes, dan dokumentasi dibantu oleh **OpenCode (model Big Pickle / `opencode:big-pickle`)**. Saya sebagai pemilik proyek memahami, meninjau, dan memverifikasi seluruh kode yang dihasilkan sebelum digunakan.
