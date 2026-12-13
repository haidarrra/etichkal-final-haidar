# DocSentinel - Aturan Proyek untuk OpenCode

DocSentinel adalah aplikasi web untuk tugas final Ethical Hacking (Polines). Tema gabungan: 7 (Malware Analysis Assistant) + 11 (Threat Intelligence Platform), dengan 19 (Report Generator) sebagai pelengkap.

Fungsi: menganalisis dokumen PDF dan Office (DOCX, XLSX, PPTX, DOC, XLS) secara STATIS, mengekstrak IOC, mengkorelasikan IOC antarsampel dan dengan watchlist lokal, mendeteksi kebocoran metadata, membuat salinan dokumen bersih (CDR), lalu membuat laporan PDF/Markdown dan ekspor STIX 2.1. AI (Ollama lokal) hanya opsional.

## Acuan tampilan
`prototype/index.html` adalah prototipe UI interaktif (satu berkas HTML, analisis jalan di browser). Gunakan sebagai acuan tata letak, alur, warna, dan teks UI aplikasi nyata: halaman Analisis, hasil dengan tab (Temuan, IOC, Metadata, Sanitasi, Laporan), IOC Hub (grafik korelasi, watchlist), Riwayat (audit), Arsitektur. Logika deteksi di prototipe (fungsi scanPdf, scanOoxml, finalize, sanitizeOoxml, bobot RULES) adalah spesifikasi perilaku yang harus diport ke Python, bukan untuk disalin mentah.

## Stack
- Python 3.12, FastAPI, Pydantic v2, Jinja2, HTMX, Tailwind CSS, Chart.js, Cytoscape.js
- SQLAlchemy 2 + Alembic + SQLite (bisa PostgreSQL lewat env)
- Analyzer (container terpisah): pikepdf, oletools + olefile, zipfile + defusedxml, python-magic, Pillow + piexif, yara-python (opsional)
- stix2 (ekspor STIX 2.1), WeasyPrint (PDF), argon2-cffi, pytest
- Docker Compose: layanan web, analyzer, (opsional) ollama
- AI opsional: Ollama (qwen2.5:3b atau llama3.2:3b)

## Aturan keamanan dan etika (WAJIB, tidak boleh dilonggarkan)
1. Analisis hanya STATIS. Dokumen TIDAK PERNAH dibuka di aplikasi Office/PDF, dirender, atau dieksekusi. Makro dan JavaScript hanya dibaca sebagai teks. Dilarang membuat, menyimpan, atau menyebarkan malware asli. Sampel uji harus dibuat sendiri oleh scripts/make_samples.py dan tidak berbahaya (placeholder, JS uji `app.alert`, stub makro bertuliskan teks).
2. Analyzer berjalan di container terpisah: jaringan internal tanpa internet (`internal: true`), non-root, filesystem read-only (kecuali tmpfs kerja), batas waktu 30 detik, batas memori 512 MB. Web dan analyzer bertukar data lewat volume karantina dan tabel job di database.
3. Intake wajib memeriksa: ukuran maks 20 MB, magic bytes terhadap ekstensi (tolak jika tidak cocok atau executable), SHA-256, nama file acak di luar web root tanpa izin eksekusi. Nama asli hanya sebagai teks yang di-escape.
4. Pemeriksaan zip bomb dari central directory SEBELUM ekstraksi: entri maks 2.000, total ukuran terekstrak maks 200 MB, rasio kompresi maks 100:1 (total, dan per entri di atas 1 MB). Tolak dan catat di audit log.
5. Semua XML di-parse dengan defusedxml (cegah XXE dan entity expansion). Jangan memakai parser XML bawaan tanpa proteksi.
6. IOC tidak pernah dihubungi, di-resolve, atau di-fetch. Tampilkan dalam bentuk defanged (hxxp, [.], [at]) secara default. Sampel TIDAK diunggah ke layanan eksternal. Pencarian reputasi (opsional) hanya memakai hash.
7. Konten dokumen tidak tepercaya, termasuk bagi LLM. Kirim ke LLM hanya temuan terstruktur (rule_id, judul, severity, evidence yang dipotong dan disanitasi), TIDAK PERNAH teks mentah dokumen. System prompt melarang mengikuti instruksi dalam data. Keluaran AI diberi label "Saran AI, verifikasi manual". AI_ENABLED=false harus membuat semua fitur inti tetap berfungsi.
8. Tidak ada secret di repository. Semua konfigurasi lewat .env, sediakan .env.example. Jangan cetak secret ke log.
9. Login (argon2), session cookie, CSRF token di semua form POST, role admin dan analyst, rate limit unggahan, query hanya lewat ORM, output template di-escape, security headers pada aplikasi sendiri.
10. Audit log untuk: login, unggahan (diterima dan ditolak), analisis, unduh laporan, sanitasi, perubahan watchlist.

## Struktur repository
- app/                web FastAPI: main.py, core/ (config, auth, db, security), intake/, api/, intel/ (ioc store, watchlist, korelasi, stix), reports/, ai/, templates/, static/, models.py
- analyzer/           worker.py, parsers/ (pdf.py, ooxml.py, ole.py, metadata.py), rules/rules.yaml, ioc.py, scoring.py, sanitizer.py
- scripts/make_samples.py   pembuat sampel uji aman T1 sampai T7
- tests/              unit dan skenario uji
- docs/               diagram Mermaid, screenshot, testing.md
- prototype/index.html      acuan UI
- docker-compose.yml, .env.example, AGENTS.md, README.md

## Kontrak modul
Parser: `def analyze(path: Path) -> AnalysisResult` (findings, meta, iocs, kind, entries). Finding: rule_id, title, severity (critical|high|medium|low|info), evidence, attack (list teknik), recommendation. Semua bobot, severity, dan pemetaan ATT&CK ada di analyzer/rules/rules.yaml, BUKAN hardcode di parser. Setiap aturan dihitung SEKALI per sampel.

## Model skor risiko (0 sampai 100, dibatasi 100)
makro VBA +35 (+15 jika ada prosedur auto-exec AutoOpen/Document_Open/Workbook_Open) | remote template eksternal +40 | DDE +30 | PDF /Launch +40 | PDF JavaScript +25 | PDF /OpenAction atau /AA +15 | file tertanam (PDF /EmbeddedFile, OLE/ActiveX) +20 | nama objek disamarkan atau filter berlapis +15 | externalLinks workbook +10 | sheet hidden +5, veryHidden +10 | PDF terenkripsi +10 | IOC cocok watchlist atau feed +30 (sekali).
Tingkat: Rendah <25, Sedang 25-49, Tinggi 50-74, Kritis >=75. Jika risiko >=25 tambahkan T1566.001.
Skor paparan privasi terpisah: penulis +10, pengubah terakhir +10, perusahaan +15, versi aplikasi +5, komentar +15, tracked changes +20, GPS pada gambar +30, maks 100. Rendah <30, Sedang 30-59, Tinggi >=60.
Pemetaan ATT&CK: T1566.001 Spearphishing Attachment, T1204.002 Malicious File, T1221 Template Injection, T1137 Office Application Startup, T1059.005 Visual Basic, T1027 Obfuscated Files or Information, T1559.002 Dynamic Data Exchange.

## Sanitizer (CDR) dan verifikasi
Hapus: makro (vbaProject.bin), objek tertanam dan ActiveX, JavaScript dan aksi otomatis PDF, file tertanam, tautan eksternal (netralkan ke about:blank pada OOXML), metadata, komentar, riwayat revisi, EXIF GPS pada gambar. Salinan bersih WAJIB dianalisis ulang, dan hasil sebelum/sesudah ditampilkan. Sanitizer tidak boleh mengubah berkas asli.

## Gaya kerja
- Kerjakan SATU langkah per permintaan. Jangan menambah fitur di luar permintaan.
- Tulis tes pytest bersamaan dengan tiap modul. Jalankan tes sebelum menyatakan selesai.
- Komentar singkat Bahasa Indonesia pada logika penting (pemilik proyek harus bisa menjelaskannya saat demo). Type hints di semua fungsi.
- Jangan menambah library di luar stack tanpa bertanya.
- Sebelum menulis parser, buka referensi resmi di bawah dan ikuti spesifikasinya.
- Di akhir tiap langkah: ringkas file yang dibuat/diubah, cara menjalankan, hasil tes, dan yang belum selesai.
- README Bahasa Indonesia sesuai bab 6 dokumen tugas. Jangan membuat screenshot atau hasil uji palsu.

## Referensi (buka sebelum menulis modul terkait)
Taksonomi dan intel:
- ATT&CK T1566.001 https://attack.mitre.org/techniques/T1566/001/ | T1204.002 https://attack.mitre.org/techniques/T1204/002/ | T1221 https://attack.mitre.org/techniques/T1221/ | T1137 https://attack.mitre.org/techniques/T1137/ | T1027 https://attack.mitre.org/techniques/T1027/
- STIX 2.1 https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html | stix2 https://github.com/oasis-open/cti-python-stix2 | MISP https://www.misp-project.org/ | abuse.ch https://abuse.ch/ (feed opsional, mungkin perlu kunci API)
Format dokumen dan analisis statis:
- Didier Stevens PDF tools https://blog.didierstevens.com/programs/pdf-tools/
- oletools https://github.com/decalage2/oletools | olevba https://github.com/decalage2/oletools/wiki/olevba
- ECMA-376 https://ecma-international.org/publications-and-standards/standards/ecma-376/
- pikepdf https://pikepdf.readthedocs.io/ | YARA https://yara.readthedocs.io/ | Pillow https://pillow.readthedocs.io/
Keamanan aplikasi pengunggah:
- OWASP File Upload https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- OWASP XXE Prevention https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- defusedxml https://pypi.org/project/defusedxml/
- OWASP Top 10 for LLM Applications https://owasp.org/www-project-top-10-for-large-language-model-applications/
- OWASP Top 10:2025 https://owasp.org/Top10/2025/0x00_2025-Introduction/ | ASVS https://owasp.org/www-project-application-security-verification-standard/
Library:
- FastAPI https://fastapi.tiangolo.com/ | HTMX https://htmx.org/docs/ | Cytoscape.js https://js.cytoscape.org/ | Chart.js https://www.chartjs.org/docs/
- SQLAlchemy https://docs.sqlalchemy.org/ | WeasyPrint https://doc.courtbouillon.org/weasyprint/ | argon2-cffi https://argon2-cffi.readthedocs.io/
- Ollama API https://github.com/ollama/ollama/blob/main/docs/api.md | Mermaid https://mermaid.js.org/

## Skenario uji (acuan, dihasilkan oleh scripts/make_samples.py)
T1 PDF bersih -> risiko <25, tanpa IOC | T2 PDF dengan /OpenAction + JS uji + URI evil-lab.example -> Tinggi (JS 25 + OpenAction 15 + feed 30 = 70) | T3 DOCX remote template ke evil-lab.example -> Tinggi (40 + 30 = 70), T1221 | T4 XLSX dengan stub vbaProject.bin + sheet hidden + link eksternal ke data.contoh.example -> Tinggi (35 + 5 + 10 = 50) | T5 DOCX dengan penulis, perusahaan, komentar, tracked changes, JPEG ber-GPS -> privasi Tinggi (100), setelah sanitasi privasi 0 | T6 file .pdf berisi header MZ -> ditolak Intake | T7 OOXML dengan rasio kompresi ekstrem -> ditolak sebelum ekstraksi | T8 T2 dan T3 dianalisis berurutan -> satu cluster lewat evil-lab.example | T9 AI_ENABLED=false -> semua fitur inti jalan.
Watchlist seed: domain evil-lab.example, ip 203.0.113.66, email billing@evil-lab.example (semua contoh/dokumentasi).
