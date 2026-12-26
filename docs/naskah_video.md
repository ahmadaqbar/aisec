# Naskah video demo (target 8-9 menit, unggah unlisted)
| Waktu | Tampilan | Narasi pokok | Pembicara |
|---|---|---|---|
|0:00-0:45|Judul + Gambar 1 paper|Masalah alert fatigue, tujuan, 5 lapisan|Anggota 1|
|0:45-2:00|Langkah README "Demo" sampai `source lab/env.sh`, lalu `ip netns list`. Jangan tampilkan isi `.env`|Lab terisolasi tanpa rute keluar|Anggota 1|
|2:00-3:00|Jalankan `PYTHONPATH=lab python3 lab/live.py`; `tail -f results/live/events.jsonl`|Trafik normal: tidak ada blokir|Anggota 2|
|3:00-5:30|`tail -f results/live/soar.jsonl`; `ip netns exec victim iptables -L -n -v`|Port scan, brute force, SYN flood, SQLi: eskalasi, blokir, rollback TTL|Anggota 2|
|5:30-6:30|Dasbor SIEM|Korelasi, MITRE ATT&CK, kontributor SHAP|Anggota 3|
|6:30-7:15|`ip netns exec victim python3 tests/test_hitl.py`|HITL dan whitelist|Anggota 3|
|7:15-8:45|Tabel VII, VIII, dan IX|Hasil jujur: brute force lambat lolos, blokir terlambat untuk port scan, satu false positive saat uji ulang, evasion padding, SQLi tanpa kutip, UU PDP|Semua|
