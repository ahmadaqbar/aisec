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

## Kelompok 2: SOAR dan keamanan

Ambang, syarat tiga event, TTL, whitelist, dan alur HITL tidak berubah.

| File | Masalah awal | Solusi |
|---|---|---|
| `src/soar.py` (C4) | Aturan DROP tertinggal selamanya bila SOAR mati | Blokir dan tiket disimpan di `soar_state.json` (izin 600). Aturan diberi tanda `aisec-soar` dan dicocokkan saat start; aturan lain tidak disentuh |
| `src/soar.py` (C5) | Hasil iptables diabaikan | Kode keluar diperiksa; `block_failed`/`rollback_failed` dicatat dan dicoba lagi |
| `src/soar.py`, `src/collector.py` (S2) | API tanpa autentikasi; akun korban dapat memblokir IP pilihan | `SOAR_TOKEN` wajib di semua endpoint; collector menunggu bila token ditolak |
| `src/common.py` (S3) | Kunci pseudonim bawaan ada di kode publik | Tidak ada nilai bawaan; layanan menolak start |
| `lab/env.sh` | Belum ada pengelolaan rahasia | Membuat `.env` acak berizin 600, tidak dilacak git |
| `lab/new_run.sh`, `lab/capture.py`, `lab/live.py`, `tests/test_hitl.py` | Uji live atau demo di akar repositori menimpa bukti historis | Dijalankan pada salinan `runs/`; skrip menolak berjalan di akar repositori |
| `tests/test_soar.py`, `tests/test_collector.py` | SOAR belum punya tes tanpa root | 17 tes SOAR dan 4 tes collector baru |

Risiko tersisa:
- Selama SOAR mati, aturan tetap terpasang sampai SOAR dijalankan lagi. Belum ada pengawas proses.
- API SIEM (9001) dan inferensi (9000) belum memakai token; akun lokal di korban dapat menyisipkan alert palsu atau membaca dasbor.
- Satu token dipakai collector dan analis, jadi audit log belum membedakan identitas analis.
- Pseudonim pada bukti historis tetap dapat dibalik karena kunci lamanya sudah publik.
- Blokir berbasis IP tetap rentan terhadap sumber palsu (S1).

## Kelompok 3: Docker, versi dependency, dan README

| File | Masalah awal | Solusi |
|---|---|---|
| `Dockerfile`, `compose.yaml`, `.dockerignore` | Luaran Docker belum ada | Satu image berisi seluruh lab; base image dikunci dengan digest; berjalan tanpa jaringan luar |
| `requirements.txt`, `requirements.lock` | Versi tidak dikunci | Dependency langsung dikunci; seluruh turunannya di lock. FastAPI 0.168.4 sesuai Tabel II paper. `pandas` tidak lagi didaftarkan langsung karena hanya dipakai oleh SHAP |
| `lab/teardown.sh` | Tidak ada pembersihan; akun `labuser` tertinggal | Menghapus namespace dan bridge; akun dihapus dengan `--hapus-user` |
| `README.md` | Paket `curl`/`ethtool` tidak tercantum, status uji lama | Ditulis ulang |

Risiko tersisa:
- `SYS_ADMIN` adalah hak besar; container ini bukan batas keamanan untuk kode yang tidak dipercaya.
- Versi paket apt (Suricata, Nmap, dan lainnya) mengikuti repositori Ubuntu 24.04 dan tidak dikunci.
- `apparmor=unconfined` ditetapkan berdasarkan perilaku profil bawaan Docker; host pengujian tidak memakai AppArmor.

## Kelompok 4: koreksi paper

Tidak ada angka hasil utama yang diubah. Naskah sebelum koreksi ada di riwayat git (commit `50958d6`).

| Bagian | Masalah awal | Koreksi |
|---|---|---|
| Abstrak, III-B, IV-A | Duplikasi URL latih-uji tidak disebut | 1.827/1.827 URL benign dan 87/101 URL SQLi uji ada di data latih; dinyatakan sebagai batasan skor HTTP |
| III-C | "Setiap eskalasi membuat tiket" | Hanya eskalasi pertama per sumber |
| IV-A | 3 flow SQLi yang memicu alert tidak dijelaskan; MTTD dianggap hanya karena sensor | Selisih 13.989 dan 13.986 dijelaskan; antrean collector sampai 8,1 s disebut |
| IV-D | "Satu sumber SYN flood" salah kelas; dampak blokir tidak dirinci | Enam dari enam sumber, 73% event; blokir terlambat untuk port scan dan sebagian besar brute force cepat |
| IV-F (baru) | Kestabilan hasil belum diuji | Tabel IX: lima uji ulang, termasuk satu false positive |
| IV-G, IV-H, V | Keterbatasan belum lengkap | Kunci lama yang publik, API tanpa token, muatan HTTP yang tidak diperiksa, status perbaikan |

Masih harus diisi penulis: nama dan NIM, universitas, tautan video.

## Kelompok 5: tiket analis dan SIEM

Ambang, syarat tiga event dalam 30 detik, TTL, dan whitelist tidak diubah. Pemutaran ulang 19.109 event historis memberi urutan aksi SOAR yang identik pada kode lama dan baru.

| File | Masalah awal | Solusi |
|---|---|---|
| `src/soar.py` (C6) | Setelah analis menolak, satu event berikutnya langsung memblokir lagi | Penolakan mengosongkan hitungan; blokir ulang butuh tiga event baru |
| `src/soar.py` (C7) | Satu IP hanya mendapat satu tiket selamanya | Satu tiket terbuka per (IP, jenis serangan); tiket baru dibuat setelah tiket lama selesai |
| `src/soar.py` (C8) | Tiket tetap `pending` walau sudah diblokir otomatis | Status `auto_blocked`, lalu `released` saat blokir berakhir; state lama tetap terbaca |
| `src/siem.py` (C9) | Permintaan paralel kehilangan hitungan | Baca-ubah-tulis dikunci |
| `src/siem.py` (C10) | Dasbor hanya menampilkan 14 alert | Semua alert ditampilkan |
| `src/siem.py` (S5) | Teks alert dirender sebagai HTML | Seluruh teks di-escape; alert cacat ditolak dengan 422 |
| `lab/live.py` | Uji live menunggu 6 detik tetap; pada container yang baru menyala, inferensi belum siap dan MTTD satu port scan ikut naik | Menunggu ketiga layanan menjawab sebelum trafik dimulai |
| `tests/test_siem.py`, `tests/test_soar.py`, `tests/test_hitl.py` | Perilaku di atas belum diuji | 15 tes baru dan satu pemeriksaan HITL dengan iptables nyata |

Risiko tersisa:
- Penolakan bukan pengecualian permanen: sumber yang terus mengirim event berskor tinggi akan diblokir lagi setelah tiga event.
- Tiket mencatat keputusan, tetapi bukan identitas analis; semua analis memakai satu token.
- SIEM dan inferensi masih tanpa token dan hanya terikat pada localhost.

## Persiapan demo

| File | Masalah awal | Solusi |
|---|---|---|
| `lab/setup.sh` | Dengan umask 0000 (misalnya lewat `docker exec`), sshd korban menolak start sehingga brute force tidak muncul | Izin `/run/sshd` ditetapkan 755 |
| `.gitattributes` | Clone di Windows dapat mengubah akhir baris; skrip `.sh` rusak dan checksum bukti berubah | Konversi akhir baris dimatikan |
| `paper/paper.tex`, `paper/paper.pdf` | Universitas masih placeholder | Diisi |
