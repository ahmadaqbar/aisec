# Catatan perubahan setelah audit

Metodologi, model, ambang, dan kebijakan respons tidak berubah. Bukti historis di `results/` dan `models/` tidak diubah (`sha256sum -c HISTORICAL_SHA256SUMS`).

## Kelompok 1: fondasi repositori dan ketahanan collector

| File | Masalah awal | Solusi |
|---|---|---|
| (struktur) | GitHub hanya berisi `aisec.zip` | Isi ZIP diekstrak ke akar repositori |
| `run_all.sh` | Memindahkan bukti historis, lalu menimpa model dan metrik lama | Setiap eksperimen berjalan pada salinan di `runs/<waktu>/` |
| `src/collector.py` (C1) | Satu event rusak menghentikan deteksi | Event dilewati dan dicatat di `collector_errors.jsonl` (offset dan jenis galat saja, tanpa IP/URL) |
| `src/collector.py` (C2) | Mati bila inferensi/SIEM/SOAR putus sesaat | Dicoba lagi sampai pulih; HTTP 5xx maksimal 4 kali |
| `src/collector.py` (C3) | Restart membaca ulang seluruh `eve.json` | Posisi baca disimpan di `collector_state.json`; jendela fitur dibangun ulang tanpa mengirim apa pun |
| `src/features.py` | Waktu tanpa mikrodetik memicu galat | Format cadangan; hasil untuk data Suricata biasa tidak berubah |
| `tests/test_collector.py`, `tests/test_artifacts.py`, `pytest.ini`, `requirements-dev.txt` | Tidak ada tes otomatis tanpa root | 17 tes |
| `.gitignore`, `HISTORICAL_SHA256SUMS`, `README.md` | Belum ada / belum sesuai | Ditambahkan / diperbarui |

Risiko tersisa:
- Selama SIEM putus, collector menunggu, sehingga blokir oleh SOAR juga tertunda.
- Bila proses mati tepat di antara aksi SOAR dan penyimpanan posisi, satu event dapat terkirim dua kali.
- Bila SIEM/SOAR menerima permintaan tetapi tidak membalas dalam 10 detik, event dicatat di `collector_errors.jsonl` dan tidak diulang.
- Belum ada pengawas yang menjalankan ulang collector secara otomatis.
- Event yang terbit saat collector mati dan `eve.json` dirotasi tidak terbaca.
- Kapasitas collector sekitar 250 event/s (serial). Saat SYN flood terbentuk antrean 8-14 s; ini sifat kode asli dan belum diubah.

Hasil uji: `replications/README.md`.
