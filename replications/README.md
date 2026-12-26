# Hasil eksperimen ulang

Disimpan terpisah dari `results/` (bukti historis paper) dan tidak menggantikannya. Lingkungan: container Ubuntu 24.04, 4 vCPU. Setiap replikasi melatih ulang model dari rekaman baru, kecuali Kelompok 5 yang memakai model historis.

| Sumber | TP/FP/FN | F1 | FPR | MTTD port scan / brute force / DoS / SQLi (s) | Blokir/rollback |
|---|---|---|---|---|---|
| Historis (paper) | 13986/0/6 | 0.9998 | 0.0000 | 2.07 / 9.06 / 1.89 / 1.29 | 23/23 |
| Replikasi, kode lama | 14008/1/1 | 0.9999 | 0.0002 | 2.17 / 8.32 / 2.00 / 1.13 | 23/23 |
| Kelompok 1, versi awal | 13940/0/1 | 0.99996 | 0.0000 | 3.25 / 7.68 / 2.06 / 1.92 | 23/23 |
| Kelompok 1, versi final | 13921/0/1 | 0.99996 | 0.0000 | 2.68 / 7.90 / 2.24 / 1.31 | 22/22 |
| Kelompok 2 | 14007/0/1 | 0.99996 | 0.0000 | 2.23 / 6.13 / 2.02 / 1.38 | 23/23 |
| Kelompok 3 (Docker) | 14008/0/1 | 0.99996 | 0.0000 | 1.98 / 6.01 / 2.27 / 1.21 | 23/23 |
| Kelompok 5, uji pertama | 13893/0/5 | 0.9998 | 0.0000 | 2.90 / 8.15 / 1.89 / 0.91 | 23/23 |
| Kelompok 5, uji ulang | 13976/0/6 | 0.9998 | 0.0000 | 1.92 / 9.02 / 2.09 / 1.12 | 23/23 |

"Versi awal" menulis posisi baca dengan rename per event (throughput turun sekitar 10%); versi final memakai satu `pwrite`. Uji live versi final memakai model dan rekaman yang sama dengan versi awal.
Pada versi final satu episode brute force cepat (10.10.0.134) hanya dieskalasi: empat dari enam event berskor 0,81, di bawah ambang blokir 0,9.
Kenaikan MTTD port scan berasal dari satu episode setelah SYN flood, ketika collector masih menghabiskan antrean. Antrean ini juga ada pada data historis (maksimum 8,1 s) dan kode lama (11,8 s).
Kelompok 5 memakai model historis. Pada uji pertama, inferensi belum siap saat trafik dimulai sehingga satu event tertunda 6,2 s dan MTTD port scan naik; uji ulang memakai `lab/live.py` yang menunggu layanan siap.
