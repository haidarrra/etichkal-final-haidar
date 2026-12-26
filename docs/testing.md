# Bukti pengujian skenario

Sampel aman dibuat dengan `python scripts/make_samples.py` (hanya stdlib, tanpa makro atau program berbahaya) dan diuji lewat `pytest tests/test_scenarios.py`, yang menjalankan unggahan Intake lalu `analyzer.run_job.execute_job` dengan watchlist seed aktif.

| No | Skenario | Input | Hasil diharapkan | Hasil aktual | Kesimpulan |
|---|---|---|---|---|---|
| T1 | PDF bersih | `T1_pdf_bersih.pdf`, PDF teks dengan Info dasar | Risiko 0 | Risiko 0 (privasi 10, 0 temuan, 0 IOC) | Lulus |
| T2 | PDF aksi otomatis + JS uji + URI | `T2_pdf_openaction_js.pdf`, `/OpenAction`, `app.alert` uji, `http://evil-lab.example/lapor?id=1` | Risiko 40, menjadi 70 setelah watchlist | Risiko 70 (40 + 30 watchlist; temuan `pdf.js`, `pdf.openaction`, `pdf.uri`) | Lulus |
| T3 | DOCX remote template | `T3_docx_remote_template.docx`, relasi eksternal ke `http://evil-lab.example/tpl/invoice.dotm` | Risiko 40, menjadi 70 setelah watchlist | Risiko 70 (40 + 30 watchlist; temuan `off.template`) | Lulus |
| T4 | XLSX stub makro + sheet hidden + link eksternal | `T4_xlsx_stub_hidden_link.xlsx`, placeholder `vbaProject.bin`, `state="hidden"`, `http://data.contoh.example/laporan.xlsx` | Risiko 50 | Risiko 50 (`off.macro` 35 + `off.hidden` 5 + `off.extlink` 10) | Lulus |
| T5 | DOCX metadata bocor | `T5_docx_metadata_bocor.docx`, penulis, pengubah, perusahaan, aplikasi, komentar, tracked changes, EXIF GPS sintetis | Risiko 0, privasi 100 | Risiko 0, privasi 100 | Lulus |
| T6 | Berkas `.pdf` berisi header MZ | `T6_pdf_palsu_mz.pdf`, byte `MZ\x90\x00` + teks penanda uji | Ditolak Intake | Ditolak, alasan audit `executable`, tidak masuk karantina | Lulus |
| T7 | OOXML rasio kompresi ekstrem | `T7_ooxml_rasio_ekstrem.docx`, 20 MB nol terkompresi | Ditolak sebelum ekstraksi | Ditolak, alasan audit `zip_bomb`, tidak masuk karantina | Lulus |

Angka aktual di atas berasal dari keluaran nyata `pytest tests/test_scenarios.py` dan pemeriksaan parser pada sampel yang dibuat `scripts/make_samples.py`.

## Sanitasi (tambahan, `pytest tests/test_sanitizer.py`)

| Skenario | Sebelum | Sesudah sanitasi |
|---|---|---|
| T3 | Risiko 40 (tanpa watchlist) | Risiko 0 |
| T4 | Risiko 50 | Risiko 0 |
| T5 | Privasi 100 | Privasi 0 |

Berkas asli tidak diubah (SHA-256 sama sebelum dan sesudah); salinan bersih tetap dibaca ulang oleh parser yang sama.

## Menjalankan ulang

```bash
python scripts/make_samples.py
python -m pytest -q
```
