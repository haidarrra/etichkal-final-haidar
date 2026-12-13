# Panduan Prompt OpenCode - DocSentinel

Cara pakai: kerjakan urut dari Langkah 0. Jangan lompat. Setelah tiap langkah lakukan "Cek sebelum lanjut", lalu commit git. Tempel prompt dalam kotak apa adanya.

Tips umum:
- Perencanaan: mode Plan (tombol Tab di OpenCode). Menulis kode: mode Build.
- Pakai model terbaik yang Anda punya. Model lokal kecil sering gagal mulai Langkah 4.
- Satu langkah = satu sesi baru supaya konteks tidak penuh. AGENTS.md dibaca otomatis.
- Prototipe `prototype/index.html` adalah acuan perilaku dan tampilan. Minta OpenCode membacanya di langkah yang disebut.
- Jika hasil jelek, jangan lanjut. Pakai "Prompt perbaikan" di bagian akhir.

---

## Langkah 0 - Persiapan (manual)

1. Buat folder `docsentinel`, jalankan `git init`.
2. Taruh `AGENTS.md` di akar dan `prototype/index.html` di folder `prototype/`.
3. Buat repository GitHub **Private** dan undang `rofiq.fauzi@dsn.polines.ac.id` sebagai collaborator.
4. Install Docker. Opsional untuk AI: Ollama dan `ollama pull qwen2.5:3b`.
5. Buka `prototype/index.html` di browser dan coba semua sampel T1 sampai T7 supaya Anda paham alurnya.

Prompt (mode Plan):

```text
Baca AGENTS.md dan prototype/index.html sampai selesai. Ringkas dengan kata-katamu sendiri: tujuan aplikasi, 6 aturan keamanan terpenting, alasan analyzer dipisah ke container terisolasi, dan bagaimana prototipe menghitung skor risiko dan korelasi IOC. Lalu usulkan urutan 16 langkah pengerjaan beserta risiko tiap langkah. Jangan menulis kode dulu.
```

Cek: ringkasan menyebut analisis STATIS, container tanpa internet, defang IOC, dan konten dokumen tidak tepercaya bagi LLM. Koreksi jika ada yang salah.

---

## Langkah 1 - Fondasi web (Build)

```text
Baca AGENTS.md. Bangun fondasi web:
1. Struktur folder sesuai AGENTS.md, requirements.txt (versi dipin), konfigurasi pytest.
2. app/core/config.py (pydantic-settings): SECRET_KEY, DATABASE_URL, QUARANTINE_DIR, MAX_UPLOAD_MB, AI_ENABLED, OLLAMA_URL, OLLAMA_MODEL. Buat .env.example tanpa secret asli.
3. Model SQLAlchemy: User (role admin/analyst), Sample, Job, Finding, Ioc, SampleIoc, WatchlistEntry, AuditLog. Siapkan Alembic.
4. Login/logout (session cookie, argon2), CSRF token pada semua form POST, role admin dan analyst. Seed admin lewat perintah CLI, bukan password hardcode.
5. Middleware security headers (CSP ketat, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) dan rate limit pada login.
6. Layout dasar mengikuti prototype/index.html: header dengan navigasi Analisis, IOC Hub, Riwayat, Arsitektur; tema terang dan gelap lewat CSS variabel; halaman kosong untuk tiap menu.
7. Dockerfile dan docker-compose.yml untuk web.
8. Tes pytest: login berhasil/gagal, CSRF ditolak tanpa token, halaman butuh login, security headers ada.
Kerjakan hanya ini. Jalankan tes dan ringkas hasilnya.
```

Cek: `pytest` lulus, `docker compose up` jalan, bisa login. Commit.

---

## Langkah 2 - Intake, karantina, audit

```text
Baca AGENTS.md aturan 3, 4, 10 dan OWASP File Upload Cheat Sheet di Referensi. Implementasikan app/intake:
1. Endpoint dan form unggah (drag-drop seperti prototipe) dengan CSRF dan rate limit.
2. Validasi: ukuran maks MAX_UPLOAD_MB, magic bytes (python-magic) terhadap ekstensi, tolak executable (MZ, ELF) dan format tidak dikenal, hitung SHA-256, nama file acak di QUARANTINE_DIR di luar web root dengan izin tanpa eksekusi.
3. Pemeriksaan arsip OOXML dari central directory sebelum ekstraksi: entri maks 2.000, total terekstrak maks 200 MB, rasio kompresi maks 100:1 (total dan per entri di atas 1 MB). Pesan penolakan sama gaya dengan prototipe.
4. Berkas diterima membuat Sample dan Job berstatus queued. Berkas ditolak tetap dicatat (status ditolak, alasan) dan tampil di Riwayat.
5. Duplikat (SHA-256 sama) memakai ulang Sample yang ada.
6. AuditLog untuk setiap unggahan (diterima dan ditolak).
7. Tes: PDF valid diterima, .pdf berisi header MZ ditolak (T6), OOXML dengan rasio ekstrem ditolak tanpa ekstraksi (T7), ukuran berlebih ditolak, nama file berbahaya (../, karakter kontrol) tidak memengaruhi path.
Jangan membuat parser dulu.
```

Cek: T6 dan T7 tercakup tes. Coba unggah `.exe` yang diganti nama menjadi `.pdf`. Commit.

---

## Langkah 3 - Container analyzer terisolasi

```text
Baca AGENTS.md aturan 2. Buat analyzer/worker.py dan layanan analyzer di docker-compose.yml:
1. Jaringan `internal: true` (tanpa internet), user non-root, read_only: true dengan tmpfs untuk kerja, mem_limit 512m, batas waktu 30 detik per job.
2. Worker mengambil Job queued dari database, membaca berkas dari volume karantina (read-only), memanggil parser yang sesuai tipe (stub dulu yang mengembalikan hasil kosong), menyimpan AnalysisResult ke database, dan menandai Job selesai atau gagal (timeout dicatat).
3. Antarmuka parser: `def analyze(path: Path) -> AnalysisResult` dengan dataclass Finding, MetaItem, Ioc.
4. Halaman status job di web (polling HTMX) yang menampilkan antrean, berjalan, selesai.
5. Tes: job diproses end-to-end dengan parser stub, job yang melebihi waktu ditandai gagal.
Jangan menulis parser sungguhan dulu.
```

Cek: `docker compose up` menjalankan web dan analyzer, dan dari kontainer analyzer `curl https://example.com` gagal. Commit.

---

## Langkah 4 - Parser PDF

```text
Baca AGENTS.md dan fungsi scanPdf di prototype/index.html. Buka Didier Stevens PDF tools dan dokumentasi pikepdf di Referensi. Buat analyzer/parsers/pdf.py:
1. Gunakan pikepdf untuk membaca objek tanpa merender: deteksi /JS dan /JavaScript (ekstrak potongan teks skrip, tidak dijalankan), /OpenAction, /AA, /Launch, /EmbeddedFile, /URI, /Encrypt, /ObjStm, nama objek hex, filter berlapis. Tangani PDF rusak dengan aman.
2. Telusuri objek di dalam object stream (kelemahan prototipe yang hanya mencari teks).
3. Pindahkan bobot, severity, dan ATT&CK ke analyzer/rules/rules.yaml dengan loader. Sertakan aturan PDF dari tabel di AGENTS.md.
4. Ekstrak metadata PDF (Author, Creator, Producer, Title, tanggal).
5. Tes memakai PDF yang dihasilkan skrip: bersih, dengan OpenAction + JS uji, dengan file tertanam, dengan nama objek hex, terenkripsi, dan rusak.
```

Cek: hasil T1 dan T2 sama dengan prototipe (T2: JS, OpenAction, URI). Commit.

---

## Langkah 5 - Parser Office (OOXML)

```text
Baca AGENTS.md dan fungsi scanOoxml di prototype/index.html. Buka ECMA-376 dan OWASP XXE Prevention di Referensi. Buat analyzer/parsers/ooxml.py:
1. Buka dengan zipfile, parse semua XML dengan defusedxml. Jangan mengekstrak ke disk.
2. Deteksi: vbaProject.bin, objek OLE dan ActiveX di /embeddings/ dan /activeX/, relasi eksternal (attachedTemplate sebagai remote template, externalLink, hyperlink), field DDE (DDE dan DDEAUTO di instrText dan atribut instr), sheet hidden dan veryHidden di xl/workbook.xml.
3. Ekstrak teks URL, domain, IP, email dari bagian XML dan relasi (abaikan namespace seperti schemas.openxmlformats.org, purl.org, w3.org).
4. Tambahkan aturan Office ke rules.yaml.
5. Tes dengan sampel hasil skrip: DOCX bersih, DOCX remote template (T3), XLSX dengan stub vbaProject.bin + sheet hidden + link eksternal (T4), DOCX dengan DDE uji (instrText berisi teks DDE tanpa perintah nyata), arsip rusak.
```

Cek: hasil T3 dan T4 sama dengan prototipe (70 dan 50). Commit.

---

## Langkah 6 - Makro VBA dan format OLE lama

```text
Baca AGENTS.md. Buka oletools dan olevba di Referensi. Buat analyzer/parsers/ole.py:
1. Gunakan olefile dan olevba secara STATIS (tidak menjalankan apa pun). Untuk DOC dan XLS lama dan untuk vbaProject.bin di OOXML: deteksi aliran VBA, prosedur auto-exec (AutoOpen, Document_Open, Workbook_Open, Auto_Open), dan kata kunci mencurigakan (Shell, CreateObject, URLDownloadToFile, powershell) sebagai teks.
2. Tambahkan aturan: makro +35, dan +15 jika ada prosedur auto-exec, serta pemetaan T1137 dan T1059.005.
3. Ekstrak URL dan IOC dari string makro.
4. Tes memakai stub: vbaProject.bin berisi teks placeholder tanpa struktur OLE harus ditangani tanpa crash dan tetap ditandai (perilaku seperti prototipe), dan satu berkas OLE uji kecil buatan sendiri yang berisi nama prosedur Auto_Open sebagai teks. Jangan mengunduh atau membuat makro berbahaya.
```

Cek: tes lulus, tidak ada crash pada berkas rusak. Commit.

---

## Langkah 7 - Metadata Inspector

```text
Baca AGENTS.md dan bagian metadata di prototype/index.html. Buat analyzer/parsers/metadata.py:
1. OOXML: docProps/core.xml dan app.xml (penulis, pengubah terakhir, perusahaan, aplikasi dan versi, waktu, revisi), jumlah komentar, tracked changes (w:ins dan w:del), dan gambar JPEG di media/ dengan EXIF GPS (Pillow dan piexif). Hitung koordinat desimal.
2. Skor paparan privasi sesuai bobot di AGENTS.md (maks 100) dengan tingkat Rendah, Sedang, Tinggi.
3. Hasil berupa daftar MetaItem(key, label, value, points).
4. Tes: DOCX tanpa metadata (skor rendah), DOCX dengan penulis, perusahaan, komentar, tracked changes dan JPEG ber-GPS (T5, skor 100).
```

Cek: nilai T5 sama dengan prototipe. Commit.

---

## Langkah 8 - IOC Extractor

```text
Baca AGENTS.md aturan 6 dan fungsi extractIocs, defang, hostOf di prototype/index.html. Buat analyzer/ioc.py:
1. Ekstrak dan normalkan URL, domain, IP (validasi oktet), email, dan SHA-256 berkas. Huruf kecil untuk host, hapus tanda baca di ujung URL, deduplikasi.
2. Abaikan namespace dan host jinak yang umum di dokumen (schemas.openxmlformats.org, schemas.microsoft.com, purl.org, www.w3.org, ns.adobe.com).
3. Fungsi defang(value, type) untuk tampilan (hxxp, [.], [at]). Tampilan default selalu defanged, nilai asli hanya lewat tombol eksplisit.
4. IOC TIDAK PERNAH dihubungi atau di-resolve. Tambahkan tes yang gagal jika ada panggilan jaringan (monkeypatch socket).
5. Hubungkan parser PDF, OOXML, dan OLE ke ekstraktor ini.
6. Tes: URL dengan tanda baca, IP tidak valid (999.1.1.1) ditolak, namespace diabaikan, defang benar.
```

Cek: IOC T2 dan T3 sama dengan prototipe (url dan domain evil-lab.example). Commit.

---

## Langkah 9 - Scoring, ATT&CK, dan halaman hasil

```text
Baca AGENTS.md bagian Model skor dan fungsi finalize di prototype/index.html. Implementasikan analyzer/scoring.py dan halaman hasil:
1. Hitung skor risiko dari temuan (setiap aturan sekali, maks 100), tingkat risiko, daftar teknik ATT&CK (tambahkan T1566.001 jika risiko >= 25), dan skor privasi. Temuan yang ditandai false positive tidak dihitung.
2. Halaman hasil mengikuti prototipe: kartu verdict dengan dua gauge (risiko dan privasi), chip ATT&CK yang menaut ke attack.mitre.org, tab Temuan, IOC (toggle defanged/asli), Metadata, Sanitasi, Laporan.
3. Tombol Tandai false positive dengan catatan wajib, tersimpan di database, memicu perhitungan ulang, tercatat di audit log.
4. Tes: batas tingkat risiko (24, 25, 49, 50, 74, 75), skor dibatasi 100, aturan tidak dihitung dua kali, false positive dikecualikan.
```

Cek: T1 sampai T5 memberi skor 0, 70, 70, 50, dan risiko 0 dengan privasi 100. Commit.

---

## Langkah 10 - Threat Intel Hub

```text
Baca AGENTS.md dan bagian IOC Hub di prototype/index.html. Buka dokumentasi STIX 2.1, stix2, dan Cytoscape.js di Referensi. Implementasikan app/intel dan halaman IOC Hub:
1. Watchlist: tabel WatchlistEntry (type domain, ip, email; value; label; source), seed dari AGENTS.md (evil-lab.example, 203.0.113.66, billing@evil-lab.example), tambah, hapus, impor CSV (tipe,nilai,label). Pencocokan: domain termasuk subdomain, ip dan email persis.
2. Perubahan watchlist menghitung ulang skor semua sampel (aturan IOC cocok +30) dan tercatat di audit log.
3. Korelasi: IOC yang muncul di 2 sampel atau lebih membentuk cluster. Tampilkan grafik dengan Cytoscape.js (sampel di kiri, IOC di kanan, garis sorot untuk IOC bersama, klik sampel membuka hasilnya) dan tabel semua IOC dengan kolom sampel dan watchlist.
4. Ekspor STIX 2.1 (bundle berisi objek indicator dengan pattern sesuai tipe) dan CSV untuk satu sampel atau semua IOC.
5. Opsional: impor feed publik hanya jika kunci API ada di .env, dengan cache dan batas laju. Aplikasi tidak boleh bergantung pada internet saat analisis.
6. Tes: pencocokan subdomain, perubahan watchlist memicu hitung ulang, korelasi T2 dan T3 menjadi satu cluster (T8), bundle STIX lolos validasi dasar.
```

Cek: T8 terlihat di grafik. Commit.

---

## Langkah 11 - Sanitizer (CDR)

```text
Baca AGENTS.md bagian Sanitizer dan fungsi sanitizeOoxml di prototype/index.html. Buka pikepdf di Referensi. Buat analyzer/sanitizer.py:
1. OOXML: hapus vbaProject.bin dan relasi serta entri Content_Types terkait, objek embeddings dan activeX, netralkan relasi eksternal ke about:blank, kosongkan core.xml dan app.xml, kosongkan komentar, terima semua tracked changes, hapus EXIF dari gambar JPEG, tampilkan sheet hidden.
2. PDF: dengan pikepdf hapus JavaScript, /OpenAction, /AA, /Launch, file tertanam, dan metadata, lalu simpan ulang.
3. Berkas asli tidak pernah diubah. Salinan bersih disimpan di karantina dan dihitung SHA-256-nya.
4. Setelah sanitasi, SELALU analisis ulang salinan bersih dan tampilkan perbandingan sebelum dan sesudah (skor risiko, privasi, temuan aktif, jumlah IOC, ukuran) seperti tab Sanitasi di prototipe, plus daftar tindakan. Sediakan tombol unduh berkas bersih.
5. Catat di audit log.
6. Tes: T3 turun ke risiko 0, T4 turun ke 0, T5 privasi turun ke 0, salinan bersih masih bisa dibuka oleh parser (struktur valid), berkas asli tidak berubah (hash sama).
```

Cek: tab Sanitasi menampilkan perbandingan seperti prototipe. Commit.

---

## Langkah 12 - Laporan PDF dan Markdown

```text
Baca AGENTS.md dan fungsi reportMd di prototype/index.html. Buka WeasyPrint di Referensi. Buat app/reports:
1. Satu template Jinja2 untuk PDF dan Markdown: halaman judul (berkas, SHA-256, waktu, versi tool), ringkasan eksekutif (skor risiko dan privasi, teknik ATT&CK), tabel temuan terurut severity, detail temuan dengan rekomendasi, tabel IOC defanged, metadata, batasan analisis statis.
2. Tombol unduh PDF, Markdown, STIX, dan CSV di tab Laporan. Catat unduhan di audit log.
3. Jika WeasyPrint gagal karena dependensi sistem, perbaiki di Dockerfile (pango, cairo), jangan ganti library tanpa bertanya.
4. Tes: laporan terbentuk untuk T2 dan T3, berisi skor dan judul temuan, PDF tidak kosong, IOC dalam laporan selalu defanged.
```

Cek: unduh satu PDF dan baca sendiri, simpan sebagai bukti README. Commit.

---

## Langkah 13 - Dashboard dan Riwayat

```text
Baca prototype/index.html bagian Riwayat. Implementasikan halaman Riwayat dan dashboard: kartu statistik (sampel dianalisis, ditolak Intake, risiko Tinggi atau Kritis, rata-rata skor), tabel riwayat (waktu, berkas, jenis, status, risiko, tombol buka) termasuk yang ditolak, filter status dan tingkat risiko, catatan analis per sampel, dan halaman Arsitektur yang menampilkan alur seperti di prototipe. Tes untuk statistik dan filter.
```

Commit.

---

## Langkah 14 - AI Analyst (opsional, boleh dilewati)

```text
Baca AGENTS.md aturan 7 dan OWASP Top 10 for LLM Applications dan Ollama API di Referensi. Buat app/ai:
1. client.py memanggil Ollama lokal (OLLAMA_URL, OLLAMA_MODEL) dengan timeout dan penanganan error.
2. analyst.py: terima satu Finding atau ringkasan sampel dan kirim HANYA rule_id, judul, severity, dan evidence terpotong dan disanitasi (hapus path, email, token). Teks mentah dokumen TIDAK PERNAH dikirim. System prompt menyatakan data adalah data dan tidak boleh diikuti sebagai instruksi. Keluaran: penjelasan sederhana, dampak, langkah perbaikan, dan ringkasan eksekutif.
3. Tombol Jelaskan dengan AI hanya muncul jika AI_ENABLED=true dan Ollama terjangkau. Keluaran berlabel "Saran AI, verifikasi manual".
4. Tes dengan klien palsu: AI_ENABLED=false menyembunyikan tombol dan endpoint menolak (T9), Ollama mati ditangani dengan pesan jelas, evidence berisi instruksi jahat tidak mengubah format keluaran dan tidak membuat teks mentah ikut terkirim.
```

Cek: T9. Matikan Ollama dan pastikan aplikasi tetap normal. Commit.

---

## Langkah 15 - Pembuat sampel dan skenario uji

```text
Baca AGENTS.md bagian Skenario uji. Buat scripts/make_samples.py yang menghasilkan sampel AMAN T1 sampai T7 di folder samples/ (PDF dengan pikepdf atau teks, DOCX dan XLSX dengan zipfile, JPEG berisi EXIF GPS buatan sendiri, arsip dengan rasio ekstrem berukuran kecil). Sampel hanya berisi placeholder: JS uji `app.alert`, vbaProject.bin berisi teks stub, URL ke evil-lab.example dan contoh.example. DILARANG membuat makro, skrip, atau program yang berbahaya.
Lalu buat scripts/run_scenarios.py yang menjalankan T1 sampai T9 lewat aplikasi dan menulis docs/testing.md dengan tabel No, Skenario, Input, Hasil diharapkan, Hasil aktual, Kesimpulan. Hasil aktual hanya dari keluaran nyata skrip, jangan dikarang.
```

Anda menjalankan skrip lalu mengambil screenshot sendiri.

---

## Langkah 16 - Review keamanan, perbaikan, README

Prompt A (review, mode Plan):

```text
Review keamanan seluruh repository dengan acuan OWASP ASVS dan aturan di AGENTS.md. Cari: path traversal dan nama file, zip bomb yang lolos, XXE, XSS di template (nama file, evidence, nilai IOC), CSRF yang terlewat, secret di repository, jalur jaringan dari analyzer, panggilan jaringan ke IOC, data mentah dokumen yang bisa sampai ke LLM, dan race condition job. Berikan daftar temuan berurut severity beserta file dan baris. Jangan ubah kode dulu.
```

Prompt B (perbaikan): tempel daftar temuan dari A, lalu:

```text
Perbaiki temuan nomor 1 sampai N di atas satu per satu, tambahkan tes regresi untuk tiap perbaikan, jalankan seluruh tes.
```

Prompt C (README):

```text
Buat README.md Bahasa Indonesia sesuai bab 6 dokumen tugas: 1 identitas, latar belakang, tujuan, ruang lingkup (nama/NIM sebagai placeholder) | 2 fitur dan contoh penggunaan | 3 arsitektur dengan diagram Mermaid (web, analyzer terisolasi, database, intel hub, AI opsional) | 4 alur data dengan sequence diagram Mermaid | 5 stack dan alasan | 6 instalasi, .env.example, Ollama opsional | 7 tempat screenshot (placeholder TODO, jangan buat gambar palsu) | 8 ringkasan skenario uji dari docs/testing.md | 9 keterbatasan (false positive dan false negative analisis statis), etika dan batasan | 10 placeholder link video YouTube | bagian Penggunaan AI yang jujur (tools dan model yang dipakai, atau "Tidak menggunakan AI").
```

---

## Pekerjaan manual setelah Langkah 16

- [ ] Jalankan `scripts/make_samples.py` dan `scripts/run_scenarios.py`, ambil screenshot asli (hasil scan, IOC Hub dengan cluster, sanitasi sebelum/sesudah, penolakan Intake, laporan)
- [ ] Ganti placeholder TODO di README dengan screenshot dan nama/NIM
- [ ] Rekam video 3 sampai 5 menit: perkenalan masalah, arsitektur, demo (unggah T3 lalu T2, korelasi, sanitasi T5), AI (jika ada), testing, penutup
- [ ] Unggah YouTube (Public/Unlisted), tempel link di README
- [ ] Pastikan repo Private, dosen sudah menerima undangan, dan tidak ada secret atau malware asli di repository
- [ ] Isi form Google Classroom sesuai bab 10 dokumen tugas

---

## Prompt bantu (pakai kapan saja)

Prompt perbaikan:

```text
Langkah ini belum benar. Ini error atau perilaku yang saya lihat: [tempel pesan error atau jelaskan]. Jelaskan dulu penyebabnya dalam 3 kalimat, lalu perbaiki dengan perubahan sekecil mungkin, tambahkan tes yang membuktikannya, dan jalankan seluruh tes.
```

Prompt menyamakan dengan prototipe:

```text
Bandingkan halaman [nama halaman] aplikasi dengan prototype/index.html. Daftar perbedaan perilaku dan tampilan, lalu perbaiki yang relevan tanpa mengubah aturan keamanan di AGENTS.md.
```

Prompt memahami kode (persiapan demo):

```text
Jelaskan [nama modul] kepada mahasiswa semester 5: alur data input sampai output, fungsi penting, keputusan desain, dan 5 pertanyaan yang mungkin ditanyakan dosen beserta jawabannya.
```

Prompt cek kepatuhan:

```text
Periksa repository terhadap AGENTS.md dan bab 3, 6, 8 dokumen tugas (aplikasi web, minimal 3 fitur, 3 skenario uji, README lengkap, tidak ada secret, analisis statis saja, tidak ada malware asli). Daftar yang belum terpenuhi. Jangan ubah kode.
```

Prompt jika model mulai lupa aturan:

```text
Baca ulang AGENTS.md dan nyatakan 6 aturan keamanan yang tidak boleh dilanggar. Lalu lanjutkan langkah: [nama langkah].
```
