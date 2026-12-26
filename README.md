# AI Intrusion Detection & Response (Tugas 4 PJ065 Cyber Security)
Pipeline: Suricata -> fitur (Python) -> Random Forest ONNX + SHAP -> SIEM ringan (MITRE ATT&CK) -> SOAR (graduated response, whitelist, HITL, TTL).

**Peringatan:** berisi aplikasi sengaja rentan dan skrip serangan. Hanya untuk network namespace lab milik sendiri.

## Instalasi (Ubuntu 24.04, root; VM disarankan, bukan container tanpa privilese)
    apt-get update
    apt-get install -y suricata nmap hydra hping3 openssh-server sshpass iproute2 iptables netcat-openbsd iputils-ping wkhtmltopdf python3-pip
    pip install --break-system-packages -r requirements.txt

## Menjalankan
    sudo ./run_all.sh        # perkiraan +- 30 menit
Keluaran ditulis ke `runs/<waktu>/` (tidak dilacak git). `results/` dan `models/` adalah bukti historis yang dirujuk paper dan tidak ditimpa; periksa dengan `sha256sum -c HISTORICAL_SHA256SUMS`.
Angka ulangan dapat sedikit berbeda karena pewaktuan jaringan tidak deterministik.

## Pengujian (tanpa root)
    pip install -r requirements-dev.txt
    pytest                   # memakai port lokal 9000-9002
Dockerfile/compose tidak disertakan (registry tidak dapat diakses saat pengembangan).

Dasbor saat uji live: di dalam namespace victim, port 9001 (`ip netns exec victim curl localhost:9001/dashboard`).
API HITL (port 9002, wajib token): `GET /tickets`, `POST /tickets/{id}/approve|reject`.

## Demo dan uji live tanpa merekam ulang
    sudo -i; cd <repositori>
    cd "$(bash lab/new_run.sh)"     # salinan kerja, memakai model terlatih
    bash lab/setup.sh
    ip netns exec victim python3 lab/victim_web.py &
    source lab/env.sh               # membuat/memuat .env (PSEUDO_KEY dan SOAR_TOKEN acak)
    PYTHONPATH=lab python3 lab/live.py

Contoh persetujuan analis (token lewat stdin agar tidak tampak di daftar proses):

    printf 'header = "Authorization: Bearer %s"\n' "$SOAR_TOKEN" | \
      ip netns exec victim curl -s -K - -X POST localhost:9002/tickets/1/approve

Tidak ada kunci bawaan. Bukti historis di `results/` dibuat dengan kunci lama yang sudah publik, sehingga pseudonimnya dapat dibalik; isinya hanya IP lab sintetis. Untuk menganalisis ulang: `PSEUDO_KEY=ganti-kunci-lab`.

## Struktur
- `lab/`   topologi, generator trafik, perekaman, uji live, analisis
- `src/`   fitur, pelatihan, inferensi, SIEM, SOAR, collector, adversarial
- `tests/` uji ketahanan collector, keutuhan bukti, dan HITL/whitelist/rollback (`test_hitl.py` butuh root, dijalankan `run_all.sh`)
- `docs/PERUBAHAN.md` alasan dan dampak setiap perbaikan setelah audit
- `models/`, `results/` model dan bukti (EVE JSON, log SOAR, metrik, dasbor)
- `replications/` hasil eksperimen ulang, terpisah dari bukti historis
- `paper/` sumber LaTeX (`IEEEtran.cls` disertakan) dan `paper.pdf`

## Keterbatasan
Data sintetis lab; skor sempurna offline TIDAK berarti siap produksi. Lihat bagian Keterbatasan pada paper.
