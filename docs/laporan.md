# Laporan DocSentinel

## 1. Latar Belakang

Lampiran dokumen (PDF, DOCX, XLSX, PPTX, DOC, XLS) kerap dipakai sebagai vektor phishing: remote template injection, makro VBA, JavaScript PDF, DDE, maupun tautan ke infrastruktur berbahaya. Di sisi lain, dokumen yang dibagikan sering membocorkan metadata sensitif seperti penulis, perusahaan, komentar, riwayat perubahan, dan koordinat GPS pada gambar.

Membuka dokumen mencurigakan di aplikasi perkantoran atau pembaca PDF berisiko memicu aksi otomatis. DocSentinel dirancang untuk memeriksa dokumen secara **statis** tanpa pernah membuka, merender, atau mengeksekusinya, serta menghasilkan indikator kompromi (IOC), skor risiko dan privasi, salinan bersih untuk Office, laporan Markdown, dan jejak audit.

Ruang lingkup: analisis statis PDF (pikepdf), OOXML (zipfile + defusedxml), OLE/VBA (oletools), ekstraksi IOC, watchlist dan korelasi tabel, sanitasi OOXML, serta laporan dan riwayat. Tidak ada malware asli; seluruh sampel uji dibuat sintetis dan aman. IOC tidak pernah dihubungi dan ditampilkan dalam bentuk defanged secara default.

## 2. Cara Kerja (Workflow)

### 2.1 Diagram alur utama

```mermaid
flowchart TD
    A[Analis login: argon2 + CSRF] --> B[Unggah dokumen]
    B --> C{Intake: ekstensi, <=20 MB, magic bytes, zip safety}
    C -->|Ditolak| D[Audit upload.rejected + alasan tampil di Riwayat]
    C -->|Diterima| E[Simpan di karantina dengan nama acak + SHA-256]
    E --> F[Sample + Job queued + audit upload.accepted]
    F --> G[Analyzer terisolasi klaim job: non-root, read-only, tanpa internet, 30 detik]
    G --> H[Parser statis: PDF / OOXML / OLE + metadata]
    H --> I[Ekstraksi IOC + defang + dedup]
    I --> J[Skor risiko & privasi + cocok watchlist + ATT&CK]
    J --> K[Simpan temuan, IOC, cache skor, rules_version; job succeeded]
    K --> L[Hasil: halaman analisis, IOC Hub, laporan .md]
    K --> M[Sanitasi OOXML: salinan bersih -> analisis ulang -> unduh + audit]
```

### 2.2 Diagram urutan pemrosesan

```mermaid
sequenceDiagram
    participant U as Analis
    participant W as Web FastAPI (Intake)
    participant Q as Karantina
    participant DB as Database SQLite
    participant A as Analyzer terisolasi
    U->>W: Unggah dokumen
    W->>W: Cek ekstensi, ukuran, magic bytes, rasio zip
    alt Tidak lolos
        W->>DB: Audit upload.rejected + alasan
        W-->>U: Penolakan tercatat di Riwayat
    else Lolos
        W->>Q: Simpan nama acak (SHA-256)
        W->>DB: Sample + Job queued + audit upload.accepted
        A->>DB: Klaim job (running)
        A->>Q: Baca berkas (read-only)
        A->>A: Parser statis + IOC + metadata + skor
        A->>DB: Temuan, IOC, cache skor, rules_version, job succeeded
        U->>W: Lihat hasil / IOC Hub / unduh laporan / sanitasi
        W->>DB: Audit unduh atau sanitasi
    end
```

### 2.3 Penjelasan singkat komponen

- **Intake** membatasi ukuran 20 MB, mencocokkan magic bytes dengan ekstensi, menolak tanda tangan eksekutabel, serta memeriksa jumlah entri, total ukuran, dan rasio kompresi arsip dari central directory **sebelum** ekstraksi.
- **Analyzer** berjalan di container terpisah pada jaringan internal tanpa internet, non-root, read-only dengan batas waktu 30 detik per job. XML diparse dengan `defusedxml`; dokumen tidak pernah dieksekusi.
- **IOC & skor** diekstrak menjadi URL, domain, IP, email, dan SHA-256; namespace jinak diabaikan. Skor risiko (0–100) dihitung ulang dari temuan aktif, status false positive, dan watchlist saat ini; koefisien ada di `analyzer/rules/rules.yaml`. IOC yang cocok watchlist memberi +30 sekali per sampel. Korelasi memakai domain, IP, dan email; IOC di ≥ 2 sampel ditandai "Cluster" pada tabel IOC Hub.
- **Sanitasi OOXML** membuat salinan bersih (menghapus makro/objek tertanam, menetralkan relasi eksternal, mengosongkan docProps dan komentar, menerima tracked changes, menghapus EXIF GPS, serta menghapus status sheet tersembunyi) tanpa mengubah berkas asli, lalu menganalisis ulang salinan dengan parser dan skor yang sama. Sanitasi PDF belum tersedia.
- **Laporan & audit** menyediakan unduhan `.md` (SHA-256, skor, ATT&CK, temuan terurut dengan rekomendasi, IOC defanged, metadata, batasan analisis statis) serta halaman Riwayat yang mencatat seluruh unggahan termasuk yang ditolak.

### 2.4 Bukti pengujian ringkas

| No | Skenario | Hasil aktual |
|---|---|---|
| T1 | PDF bersih | Risiko 0 |
| T2 | PDF `/OpenAction` + JS uji + URI `evil-lab.example` | 40 → 70 setelah watchlist |
| T3 | DOCX remote template `evil-lab.example` | 40 → 70 setelah watchlist; cluster bersama T2 |
| T4 | XLSX stub `vbaProject.bin` + sheet hidden + link eksternal | Risiko 50 |
| T5 | DOCX metadata bocor | Risiko 0, privasi 100 → 0 setelah sanitasi |
| T6 | `.pdf` berisi header MZ | Ditolak (`executable`) |
| T7 | OOXML rasio kompresi ekstrem | Ditolak sebelum ekstraksi (`zip_bomb`) |

Rincian lengkap: `docs/testing.md` (hasil dari `pytest tests/test_scenarios.py`, 86 tes seluruhnya lulus).

## 3. Kesimpulan Akhir

DocSentinel memenuhi tujuan analisis dokumen statis secara aman: seluruh tahapan dari Intake, karantina, analyzer terisolasi, ekstraksi IOC, perhitungan skor risiko dan privasi, korelasi tabel, sanitasi OOXML, hingga laporan Markdown dan audit log telah terimplementasi dan terverifikasi dengan 86 tes otomatis yang lulus. Tujuh skenario uji aman (T1–T7) menghasilkan angka sesuai acuan, termasuk penolakan berkas palsu dan arsip berasio ekstrem sebelum ekstraksi.

Keterbatasan yang tetap harus diinformasikan: analisis statis dapat menghasilkan false positive maupun false negative sehingga verifikasi manual tetap diperlukan; dokumen terenkripsi atau terobfuskasi mungkin tidak terbaca penuh; sanitasi hanya tersedia untuk OOXML; dan verifikasi penuh isolasi jaringan container memerlukan Docker daemon aktif pada lingkungan menjalankan. Aplikasi tidak memiliki fitur AI; pengembangan dibantu OpenCode (model Big Pickle) dan telah ditinjau serta diverifikasi pemilik.
